using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Security.Cryptography;
using System.Xml.Linq;
using System.Xml;

namespace KeePassXC.Kdbx;

internal class KdbxXmlWriter
{

    private readonly KdbxDatabase _db;
    private readonly PreservedContent _preserved;
    private readonly ProtectedStream _ps;
    private readonly bool _isV4;
    private readonly CancellationToken _ct;
    private readonly byte[]? _headerHash;
    private readonly List<(bool IsProtected, byte[] Data)> _binaryPool;
    private readonly Dictionary<(bool IsProtected, byte[] Data), int> _binaryIndices = new();

    // Exposed for KdbxWriter.WriteV4 so it can write binaries to the inner header
    // before calling WriteTo(). Pool is built eagerly in the constructor.
    public IReadOnlyList<(bool IsProtected, byte[] Data)> BinaryPool => _binaryPool;

    public KdbxXmlWriter(KdbxDatabase db, ProtectedStream ps, bool isV4, CancellationToken ct = default, byte[]? headerHash = null, PreservedContent? preserved = null)
    {
        _db = db;
        _preserved = preserved ?? db.Preserved;
        _ps = ps;
        _isV4 = isV4;
        _ct = ct;
        _headerHash = headerHash;
        _binaryPool = BuildBinaryPool();
    }

    public void WriteTo(Stream stream, KdbxResourceLimits? limits = null, CancellationToken ct = default)
    {
        limits ??= _db.ResourceLimits.Snapshot();
        ct.ThrowIfCancellationRequested();
        // Sparse legacy IDs cannot exceed the same address bound enforced on read.
        if (_binaryPool.Count > limits.MaxBinaries) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX binary address limit exceeded.");
        using var text = new StreamWriter(stream, new UTF8Encoding(false, true), 16 * 1024, leaveOpen: true);
        using var bounded = new BudgetTextWriter(text, limits.MaxXmlCharacters, ct);
        using var writer = XmlWriter.Create(bounded, new XmlWriterSettings { CloseOutput = false, Indent = false, NewLineHandling = NewLineHandling.Entitize });
        int depth = 0;
        long nodes = 0;
        Charge(0); // XML declaration
        writer.WriteStartDocument();
        Start("KeePassFile");
        _preserved.WriteAttributes(_preserved.Document, writer);
        EmitOrdered(_preserved.Document, [("Meta", MetaTo), ("Root", RootTo)]);
        End();
        writer.WriteEndDocument();
        writer.Flush();
        bounded.Flush();

        void Charge(int nodeDepth)
        {
            ct.ThrowIfCancellationRequested();
            if (++nodes > limits.MaxXmlNodes || nodeDepth > limits.MaxXmlDepth)
                throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX XML complexity limit exceeded.");
        }
        void Start(string name) { Charge(depth); writer.WriteStartElement(name); depth++; }
        void End() { depth--; Charge(depth); writer.WriteFullEndElement(); }
        void Emit(XElement fragment)
        {
            using var scan = fragment.CreateReader();
            while (scan.Read()) Charge(depth + scan.Depth);
            fragment.WriteTo(writer);
        }
        void EmitOrdered(object owner, List<(string Token, Action Emit)> fields)
        {
            var layout = _preserved.Layout(owner);
            if (layout is null)
            {
                foreach (var field in fields) field.Emit();
                return;
            }
            var pending = new Dictionary<string, Queue<int>>(StringComparer.Ordinal);
            for (int i = 0; i < fields.Count; i++)
            {
                ct.ThrowIfCancellationRequested();
                if (!pending.TryGetValue(fields[i].Token, out var indices)) pending.Add(fields[i].Token, indices = new());
                indices.Enqueue(i);
            }
            var emitted = new bool[fields.Count];
            using var extensions = _preserved.Write(owner, _ps, ct).GetEnumerator();
            foreach (var slot in layout)
            {
                ct.ThrowIfCancellationRequested();
                if (slot is null)
                {
                    if (!extensions.MoveNext()) throw new InvalidOperationException("Missing opaque XML fragment.");
                    Emit(extensions.Current);
                }
                else if (pending.TryGetValue(slot, out var indices) && indices.TryDequeue(out int index))
                {
                    fields[index].Emit();
                    emitted[index] = true;
                }
            }
            if (extensions.MoveNext()) throw new InvalidOperationException("Unplaced opaque XML fragment.");
            // Newly created model fields have no source slot; emit them in normal writer order.
            for (int i = 0; i < fields.Count; i++)
                if (!emitted[i]) fields[i].Emit();
        }
        void MetaTo()
        {
            Start("Meta");
            _preserved.WriteAttributes(_db.Metadata, writer);
            var fields = new List<(string Token, Action Emit)>();
            var metadataFields = WriteMeta(_db.Metadata);
            _preserved.EnsureNestedFields(_db.Metadata, metadataFields, _isV4);
            foreach (var field in metadataFields.Elements()) fields.Add((field.Name.LocalName, () => EmitNested(_db.Metadata, field)));
            if (!_isV4 && (_binaryPool.Count != 0 || _preserved.WasPresent(_db.Metadata, "Binaries")))
                fields.Add(("Binaries", BinariesTo));
            EmitOrdered(_db.Metadata, fields);
            End();
        }
        void BinariesTo()
        {
            Start("Binaries");
            for (int i = 0; i < _binaryPool.Count; i++)
            {
                ct.ThrowIfCancellationRequested();
                if (_preserved.IsBinaryHole(i)) continue;
                Start("Binary");
                writer.WriteAttributeString("ID", i.ToString(System.Globalization.CultureInfo.InvariantCulture));
                writer.WriteAttributeString("Compressed", "True");
                Charge(depth); // base64 text node
                using (var target = new XmlBinaryWriteStream(writer, ct))
                using (var gzip = new GZipStream(target, CompressionMode.Compress, leaveOpen: true))
                {
                    byte[] data = _binaryPool[i].Data;
                    int offset = 0;
                    do
                    {
                        ct.ThrowIfCancellationRequested();
                        int count = Math.Min(64 * 1024, data.Length - offset);
                        gzip.Write(data, offset, count);
                        offset += count;
                    } while (offset < data.Length);
                }
                End(); // completes base64 padding before the next binary
            }
            End();
        }
        void RootTo()
        {
            Start("Root");
            _preserved.WriteAttributes(_preserved.Root, writer);
            var fields = new List<(string Token, Action Emit)> { ("Group", () => GroupTo(_db.RootGroup)) };
            if (_db.DeletedObjects.Count != 0 || _preserved.WasPresent(_preserved.Root, "DeletedObjects")) fields.Add(("DeletedObjects", DeletedTo));
            EmitOrdered(_preserved.Root, fields);
            End();
        }
        void DeletedTo()
        {
            var deleted = new XElement("DeletedObjects");
            foreach (var item in _db.DeletedObjects)
            {
                ct.ThrowIfCancellationRequested();
                deleted.Add(new XElement("DeletedObject", new XElement("UUID", GuidToBase64(item.Uuid)),
                    new XElement("DeletionTime", FormatDate(item.DeletionTime))));
            }
            EmitNested(_preserved.Root, deleted);
        }
        void GroupTo(Group group)
        {
            Start("Group");
            _preserved.WriteAttributes(group, writer);
            var fields = new List<(string Token, Action Emit)>();
            var groupFields = WriteGroup(group);
            _preserved.EnsureNestedFields(group, groupFields, _isV4);
            foreach (var field in groupFields.Elements()) fields.Add((field.Name.LocalName, () => EmitNested(group, field)));
            foreach (var child in group.Children)
            {
                if (child is Entry entry) fields.Add(("#child", () => EntryTo(entry)));
                else fields.Add(("#child", () => GroupTo((Group)child)));
            }
            EmitOrdered(group, fields);
            End();
        }
        void EntryTo(Entry entry)
        {
            Start("Entry");
            _preserved.WriteAttributes(entry, writer);
            var fields = new List<(string Token, Action Emit)>();
            var entryFields = WriteEntry(entry);
            _preserved.EnsureNestedFields(entry, entryFields, _isV4);
            foreach (var field in entryFields.Elements())
            {
                string token = field.Name.LocalName;
                if (token is "String" or "Binary") token += ":" + (field.Element("Key")?.Value ?? "");
                fields.Add((token, () => { _preserved.ApplyNested(entry, field, _ps, ct, child => EncryptEntryValue(field, child)); Emit(field); }));
            }
            if (entry.History.Count != 0 || _preserved.WasPresent(entry, "History")) fields.Add(("History", () =>
            {
                Start("History");
                if (_preserved.GetHistoryOwner(entry) is { } owner)
                {
                    _preserved.WriteAttributes(owner, writer);
                    EmitOrdered(owner, entry.History.Select(item => ("Entry", (Action)(() => EntryTo(item)))).ToList());
                }
                else foreach (var item in entry.History) EntryTo(item);
                End();
            }));
            EmitOrdered(entry, fields);
            End();
        }
        void EmitNested(object owner, XElement field)
        {
            _preserved.ApplyNested(owner, field, _ps, ct);
            Emit(field);
        }
        void EncryptEntryValue(XElement field, XElement value)
        {
            // Called in actual nested sibling order, including opaque slots.
            if (field.Name == "String" && value.Name == "Value" && (string?)value.Attribute("Protected") == "True")
            {
                byte[] plain = StrictText.Encode(value.Value);
                try
                {
                    byte[] cipher = _ps.Process(plain);
                    try { value.Value = Convert.ToBase64String(cipher); }
                    finally { CryptographicOperations.ZeroMemory(cipher); }
                }
                finally { CryptographicOperations.ZeroMemory(plain); }
            }
        }
    }

    // ── Meta ──────────────────────────────────────────────────────────────────

    private XElement WriteMeta(Metadata meta)
    {
        var el = new XElement("Meta",
            new XElement("DatabaseName", meta.Name),
            new XElement("DatabaseDescription", meta.Description),
            new XElement("DefaultUserName", meta.DefaultUserName),
            new XElement("RecycleBinEnabled", meta.RecycleBinEnabled ? "True" : "False"),
            new XElement("RecycleBinUUID", GuidToBase64(meta.RecycleBinUuid)),
            new XElement("HistoryMaxItems", meta.HistoryMaxItems),
            new XElement("HistoryMaxSize", meta.HistoryMaxSize),
            new XElement("MemoryProtection",
                new XElement("ProtectPassword", meta.ProtectPassword ? "True" : "False")
            )
        );

        if (meta.Generator is { } generatorValue) el.Add(new XElement("Generator", generatorValue));
        if (meta.SettingsChanged is { } settingsChangedValue) el.Add(new XElement("SettingsChanged", FormatDate(settingsChangedValue)));
        if (meta.NameChanged is { } nameChangedValue) el.Add(new XElement("DatabaseNameChanged", FormatDate(nameChangedValue)));
        if (meta.DescriptionChanged is { } descriptionChangedValue) el.Add(new XElement("DatabaseDescriptionChanged", FormatDate(descriptionChangedValue)));
        if (meta.DefaultUserNameChanged is { } defaultUserNameChangedValue) el.Add(new XElement("DefaultUserNameChanged", FormatDate(defaultUserNameChangedValue)));
        if (meta.MaintenanceHistoryDays32 is { } maintenanceHistoryDaysValue) el.Add(new XElement("MaintenanceHistoryDays", maintenanceHistoryDaysValue));
        if (meta.Color is { } colorValue) el.Add(new XElement("Color", colorValue));
        if (meta.MasterKeyChanged is { } masterKeyChangedValue) el.Add(new XElement("MasterKeyChanged", FormatDate(masterKeyChangedValue)));
        if (meta.MasterKeyChangeRec is { } masterKeyChangeRecValue) el.Add(new XElement("MasterKeyChangeRec", masterKeyChangeRecValue));
        if (meta.MasterKeyChangeForce is { } masterKeyChangeForceValue) el.Add(new XElement("MasterKeyChangeForce", masterKeyChangeForceValue));
        if (meta.MasterKeyChangeForceOnce is { } masterKeyChangeForceOnceValue) el.Add(new XElement("MasterKeyChangeForceOnce", masterKeyChangeForceOnceValue ? "True" : "False"));
        if (meta.RecycleBinChanged is { } recycleBinChangedValue) el.Add(new XElement("RecycleBinChanged", FormatDate(recycleBinChangedValue)));
        if (meta.EntryTemplatesGroup is { } entryTemplatesGroupValue) el.Add(new XElement("EntryTemplatesGroup", GuidToBase64(entryTemplatesGroupValue)));
        if (meta.EntryTemplatesGroupChanged is { } entryTemplatesGroupChangedValue) el.Add(new XElement("EntryTemplatesGroupChanged", FormatDate(entryTemplatesGroupChangedValue)));
        if (meta.LastSelectedGroup is { } lastSelectedGroupValue) el.Add(new XElement("LastSelectedGroup", GuidToBase64(lastSelectedGroupValue)));
        if (meta.LastTopVisibleGroup is { } lastTopVisibleGroupValue) el.Add(new XElement("LastTopVisibleGroup", GuidToBase64(lastTopVisibleGroupValue)));
        if (meta.CustomData.Count != 0) el.Add(WriteCustomData(meta.CustomData));
        if (meta.ProtectTitle is { } protectTitleValue) el.Element("MemoryProtection")!.Add(new XElement("ProtectTitle", protectTitleValue ? "True" : "False"));
        if (meta.ProtectUserName is { } protectUserNameValue) el.Element("MemoryProtection")!.Add(new XElement("ProtectUserName", protectUserNameValue ? "True" : "False"));
        if (meta.ProtectUrl is { } protectUrlValue) el.Element("MemoryProtection")!.Add(new XElement("ProtectURL", protectUrlValue ? "True" : "False"));
        if (meta.ProtectNotes is { } protectNotesValue) el.Element("MemoryProtection")!.Add(new XElement("ProtectNotes", protectNotesValue ? "True" : "False"));
        if (_preserved.WasAbsent(meta, "MemoryProtection") && meta.ProtectPassword && meta.ProtectTitle is null &&
            meta.ProtectUserName is null && meta.ProtectUrl is null && meta.ProtectNotes is null)
            el.Element("MemoryProtection")!.Remove();
        if (!_isV4 && _headerHash is not null)
            el.AddFirst(new XElement("HeaderHash", Convert.ToBase64String(_headerHash)));

        if (meta.CustomIcons.Count > 0)
        {
            var iconsEl = new XElement("CustomIcons");
            foreach (var icon in meta.CustomIcons)
            {
                _ct.ThrowIfCancellationRequested();
                var iconEl = new XElement("Icon",
                    new XElement("UUID", GuidToBase64(icon.Uuid)),
                    new XElement("Data", Convert.ToBase64String(icon.Data))
                );
                if (!string.IsNullOrEmpty(icon.Name))
                    iconEl.Add(new XElement("Name", icon.Name));
                if (icon.LastModificationTime.HasValue)
                    iconEl.Add(new XElement("LastModificationTime",
                        FormatDate(icon.LastModificationTime.Value)));
                iconsEl.Add(iconEl);
            }
            el.Add(iconsEl);
        }

        return el;
    }

    // ── Group (recursive, entries before sub-groups) ──────────────────────────

    private XElement WriteGroup(Group group)
    {
        _ct.ThrowIfCancellationRequested();
        var el = new XElement("Group",
            new XElement("UUID", GuidToBase64(group.Uuid)),
            new XElement("Name", group.Name),
            new XElement("Notes", group.Notes),
            new XElement("IconID", group.IconId),
            new XElement("IsExpanded", group.IsExpanded ? "True" : "False"),
            WriteTimes(group.Times)
        );
        if (group.DefaultAutoTypeSequence is { } defaultAutoTypeSequenceValue) el.Add(new XElement("DefaultAutoTypeSequence", defaultAutoTypeSequenceValue));
        if (group.LastTopVisibleEntry is { } lastTopVisibleEntryValue) el.Add(new XElement("LastTopVisibleEntry", GuidToBase64(lastTopVisibleEntryValue)));
        if (group.PreviousParentGroup is { } previousParentGroupValue) el.Add(new XElement("PreviousParentGroup", GuidToBase64(previousParentGroupValue)));
        if (group.Tags is { } tagsValue) el.Add(new XElement("Tags", tagsValue));
        if (group.CustomData.Count != 0) el.Add(WriteCustomData(group.CustomData));
        if (group.CustomIconUuid != Guid.Empty)
            el.Add(new XElement("CustomIconUUID", GuidToBase64(group.CustomIconUuid)));
        if (group.EnableAutoType.HasValue)
            el.Add(new XElement("EnableAutoType", group.EnableAutoType.Value ? "True" : "False"));
        if (group.EnableSearching.HasValue)
            el.Add(new XElement("EnableSearching", group.EnableSearching.Value ? "True" : "False"));

        return el;
    }

    // ── Entry ─────────────────────────────────────────────────────────────────

    private XElement WriteEntry(Entry entry)
    {
        _ct.ThrowIfCancellationRequested();
        var el = new XElement("Entry",
            new XElement("UUID", GuidToBase64(entry.Uuid)),
            new XElement("IconID", entry.IconId),
            new XElement("ForegroundColor", entry.ForegroundColor),
            new XElement("BackgroundColor", entry.BackgroundColor),
            new XElement("OverrideURL", entry.OverrideUrl),
            new XElement("Tags", entry.Tags),
            WriteTimes(entry.Times)
        );
        if (entry.QualityCheck is { } qualityCheckValue) el.Add(new XElement("QualityCheck", qualityCheckValue ? "True" : "False"));
        if (entry.PreviousParentGroup is { } previousParentGroupValue) el.Add(new XElement("PreviousParentGroup", GuidToBase64(previousParentGroupValue)));
        if (entry.CustomData.Count != 0) el.Add(WriteCustomData(entry.CustomData));
        if (entry.CustomIconUuid != Guid.Empty)
            el.Add(new XElement("CustomIconUUID", GuidToBase64(entry.CustomIconUuid)));

        foreach (var (key, entryStr) in entry.Strings)
        {
            _ct.ThrowIfCancellationRequested();
            var valEl = new XElement("Value", entryStr.Value);
            if (entryStr.Protected) valEl.SetAttributeValue("Protected", "True");

            el.Add(new XElement("String",
                new XElement("Key", key),
                valEl
            ));
        }

        // Binaries — write pool index as <Value Ref="N"/>
        foreach (var bin in entry.Binaries)
        {
            _ct.ThrowIfCancellationRequested();
            int idx = GetBinaryIndex(bin.Data, bin.IsProtected);
            if (idx < 0) throw new InvalidOperationException("Attachment is missing from the binary pool.");
            el.Add(new XElement("Binary",
                new XElement("Key", bin.Name),
                new XElement("Value", new XAttribute("Ref", idx))
            ));
        }

        if (!_preserved.WasAbsent(entry, "AutoType") || !entry.AutoType.Enabled || entry.AutoType.DataTransferObfuscation != 0 ||
            !string.IsNullOrEmpty(entry.AutoType.DefaultSequence) || entry.AutoType.Associations.Count != 0)
            el.Add(WriteAutoType(entry.AutoType));

        return el;
    }

    // ── AutoType ──────────────────────────────────────────────────────────────

    private static XElement WriteAutoType(AutoType at)
    {
        var el = new XElement("AutoType",
            new XElement("Enabled", at.Enabled ? "True" : "False"),
            new XElement("DataTransferObfuscation", at.DataTransferObfuscation),
            new XElement("DefaultSequence", at.DefaultSequence)
        );
        foreach (var assoc in at.Associations)
        {
            el.Add(new XElement("Association",
                new XElement("Window", assoc.Window),
                new XElement("KeystrokeSequence", assoc.Sequence)
            ));
        }
        return el;
    }

    // ── Times ─────────────────────────────────────────────────────────────────

    private XElement? WriteTimes(Times times)
    {
        if (times.ContainerAbsent) return null;
        var el = new XElement("Times",
            new XElement("CreationTime", FormatDate(times.CreationTime)),
            new XElement("LastModificationTime", FormatDate(times.LastModificationTime)),
            new XElement("LastAccessTime", FormatDate(times.LastAccessTime)),
            new XElement("ExpiryTime", FormatDate(times.ExpiryTime)),
            new XElement("Expires", times.Expires ? "True" : "False"),
            new XElement("UsageCount", times.UsageCount64),
            new XElement("LocationChanged", FormatDate(times.LocationChanged))
        );
        if (times.PresentFields is { } fields)
            el.Elements().Where(child => !fields.Contains(child.Name.LocalName)).Remove();
        return el;
    }

    private XElement WriteCustomData(List<CustomDataItem> items)
    {
        var result = new XElement("CustomData");
        foreach (var item in items)
        {
            _ct.ThrowIfCancellationRequested();
            var el = new XElement("Item", new XElement("Key", item.Key), new XElement("Value", item.Value));
            if (item.LastModificationTime is { } modified) el.Add(new XElement("LastModificationTime", FormatDate(modified)));
            result.Add(el);
        }
        return result;
    }

    // ── Binary pool ───────────────────────────────────────────────────────────

    // Pre-scan all entries (including history) to collect unique binary data.
    // Deduplication is by value and protection flag; order = first occurrence.
    private List<(bool IsProtected, byte[] Data)> BuildBinaryPool()
    {
        var pool = new List<(bool IsProtected, byte[] Data)>(_preserved.PinnedBinaries);
        // This index is operation-local and discarded once the pool is built.
        var candidates = new Dictionary<BinaryFingerprint, List<int>>();
        for (int i = 0; i < pool.Count; i++)
        {
            _ct.ThrowIfCancellationRequested();
            if (_preserved.IsBinaryHole(i)) continue;
            var key = Fingerprint(pool[i].Data, pool[i].IsProtected);
            if (!candidates.TryGetValue(key, out var bucket)) candidates.Add(key, bucket = []);
            bucket.Add(i);
        }
        if (_db.RootGroup != null)
            CollectGroupBinaries(_db.RootGroup, pool, candidates);
        // Keep orphan objects distinct even when byte-identical to referenced data.
        pool.AddRange(_preserved.OrphanBinaries);
        return pool;
    }

    private void CollectGroupBinaries(Group group, List<(bool IsProtected, byte[] Data)> pool,
        Dictionary<BinaryFingerprint, List<int>> candidates)
    {
        _ct.ThrowIfCancellationRequested();
        foreach (var entry in group.Entries)
        {
            CollectEntryBinaries(entry, pool, candidates);
        }
        foreach (var sub in group.Groups)
            CollectGroupBinaries(sub, pool, candidates);
    }

    private void CollectEntryBinaries(Entry entry, List<(bool IsProtected, byte[] Data)> pool,
        Dictionary<BinaryFingerprint, List<int>> candidates)
    {
        _ct.ThrowIfCancellationRequested();
        foreach (var bin in entry.Binaries)
        {
            _ct.ThrowIfCancellationRequested();
            var key = (bin.IsProtected, bin.Data);
            // The reference-identity cache avoids rehashing the very same array.
            if (_binaryIndices.ContainsKey(key)) continue;
            var fingerprint = Fingerprint(bin.Data, bin.IsProtected);
            if (!candidates.TryGetValue(fingerprint, out var bucket)) candidates.Add(fingerprint, bucket = []);
            int index = FindBinaryIndex(pool, bucket, bin.Data);
            if (index < 0)
            {
                index = pool.Count;
                pool.Add(key);
                bucket.Add(index);
            }
            _binaryIndices.Add(key, index);
        }
        foreach (var hist in entry.History) CollectEntryBinaries(hist, pool, candidates);
    }

    private int GetBinaryIndex(byte[] data, bool isProtected) =>
        _binaryIndices.GetValueOrDefault((isProtected, data), -1);

    private int FindBinaryIndex(List<(bool IsProtected, byte[] Data)> pool, List<int> bucket, byte[] data)
    {
        // Never rely on hash equality alone. Buckets preserve the original pool
        // order, so pinned IDs and the first identical object retain precedence.
        foreach (int index in bucket)
        {
            _ct.ThrowIfCancellationRequested();
            if (pool[index].Data.AsSpan().SequenceEqual(data)) return index;
        }
        return -1;
    }

    private readonly record struct BinaryFingerprint(bool IsProtected, int Length, ulong A, ulong B, ulong C, ulong D);

    private BinaryFingerprint Fingerprint(byte[] data, bool isProtected)
    {
        _ct.ThrowIfCancellationRequested();
        Span<byte> digest = stackalloc byte[32];
        try
        {
            SHA256.HashData(data, digest);
            _ct.ThrowIfCancellationRequested();
            return new BinaryFingerprint(isProtected, data.Length,
                BinaryPrimitives.ReadUInt64LittleEndian(digest), BinaryPrimitives.ReadUInt64LittleEndian(digest[8..]),
                BinaryPrimitives.ReadUInt64LittleEndian(digest[16..]), BinaryPrimitives.ReadUInt64LittleEndian(digest[24..]));
        }
        finally { CryptographicOperations.ZeroMemory(digest); }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static readonly DateTime KdbxV4Epoch = new(1, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private string FormatDate(DateTime dt)
    {
        if (_isV4)
        {
            long seconds = (dt.ToUniversalTime().Ticks - KdbxV4Epoch.Ticks) / TimeSpan.TicksPerSecond;
            byte[] buf = new byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(buf, seconds);
            return Convert.ToBase64String(buf);
        }
        return dt.ToUniversalTime().ToString("O");
    }

    private static string GuidToBase64(Guid g) =>
        Convert.ToBase64String(g.ToByteArray());

}
