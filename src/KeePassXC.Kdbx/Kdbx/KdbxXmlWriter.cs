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
    private readonly ProtectedStream _ps;
    private readonly bool _isV4;
    private readonly CancellationToken _ct;
    private readonly byte[]? _headerHash;
    private readonly List<(bool IsProtected, byte[] Data)> _binaryPool;

    // Exposed for KdbxWriter.WriteV4 so it can write binaries to the inner header
    // before calling WriteTo(). Pool is built eagerly in the constructor.
    public IReadOnlyList<(bool IsProtected, byte[] Data)> BinaryPool => _binaryPool;

    public KdbxXmlWriter(KdbxDatabase db, ProtectedStream ps, bool isV4, CancellationToken ct = default, byte[]? headerHash = null)
    {
        _db = db;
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
        using var text = new StreamWriter(stream, new UTF8Encoding(false, true), 4096, leaveOpen: true);
        using var bounded = new BudgetTextWriter(text, limits.MaxXmlCharacters, ct);
        using var writer = XmlWriter.Create(bounded, new XmlWriterSettings { CloseOutput = false, Indent = false });
        int depth = 0;
        long nodes = 0;
        Charge(0); // XML declaration
        writer.WriteStartDocument();
        Start("KeePassFile");
        Emit(WriteMeta(_db.Metadata));
        Start("Root");
        GroupTo(_db.RootGroup);
        if (_db.DeletedObjects.Count != 0)
        {
            Start("DeletedObjects");
            foreach (var item in _db.DeletedObjects)
                Emit(new XElement("DeletedObject", new XElement("UUID", GuidToBase64(item.Uuid)),
                    new XElement("DeletionTime", FormatDate(item.DeletionTime))));
            End();
        }
        End();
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
        void GroupTo(Group group)
        {
            Start("Group");
            foreach (var field in WriteGroup(group).Elements()) Emit(field);
            foreach (var child in group.Children)
            {
                if (child is Entry entry) EntryTo(entry);
                else GroupTo((Group)child);
            }
            End();
        }
        void EntryTo(Entry entry)
        {
            Start("Entry");
            foreach (var field in WriteEntry(entry).Elements()) Emit(field);
            if (entry.History.Count != 0)
            {
                Start("History");
                foreach (var item in entry.History) EntryTo(item);
                End();
            }
            End();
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

        // V3: binary pool lives in <Meta><Binaries>; V4: it goes in the inner header
        if (!_isV4 && _binaryPool.Count > 0)
        {
            var binariesEl = new XElement("Binaries");
            for (int i = 0; i < _binaryPool.Count; i++)
            {
                _ct.ThrowIfCancellationRequested();
                byte[] compressed = CompressGzip(_binaryPool[i].Data);
                binariesEl.Add(new XElement("Binary",
                    new XAttribute("ID", i),
                    new XAttribute("Compressed", "True"),
                    Convert.ToBase64String(compressed)
                ));
            }
            el.Add(binariesEl);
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
            XElement valEl;
            if (entryStr.Protected)
            {
                byte[] plain = Encoding.UTF8.GetBytes(entryStr.Value);
                try
                {
                    byte[] cipher = _ps.Process(plain);
                    try { valEl = new XElement("Value", Convert.ToBase64String(cipher)); }
                    finally { CryptographicOperations.ZeroMemory(cipher); }
                }
                finally { CryptographicOperations.ZeroMemory(plain); }
                valEl.SetAttributeValue("Protected", "True");
            }
            else
            {
                valEl = new XElement("Value", entryStr.Value);
            }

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
        var pool = new List<(bool IsProtected, byte[] Data)>();
        if (_db.RootGroup != null)
            CollectGroupBinaries(_db.RootGroup, pool);
        return pool;
    }

    private void CollectGroupBinaries(Group group, List<(bool IsProtected, byte[] Data)> pool)
    {
        _ct.ThrowIfCancellationRequested();
        foreach (var entry in group.Entries)
        {
            CollectEntryBinaries(entry, pool);
        }
        foreach (var sub in group.Groups)
            CollectGroupBinaries(sub, pool);
    }

    private void CollectEntryBinaries(Entry entry, List<(bool IsProtected, byte[] Data)> pool)
    {
        _ct.ThrowIfCancellationRequested();
        foreach (var bin in entry.Binaries)
            if (!pool.Any(p => p.IsProtected == bin.IsProtected && p.Data.SequenceEqual(bin.Data)))
                pool.Add((bin.IsProtected, bin.Data));
        foreach (var hist in entry.History) CollectEntryBinaries(hist, pool);
    }

    private int GetBinaryIndex(byte[] data, bool isProtected)
    {
        for (int i = 0; i < _binaryPool.Count; i++)
            if (_binaryPool[i].IsProtected == isProtected && _binaryPool[i].Data.SequenceEqual(data)) return i;
        return -1;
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

    private static byte[] CompressGzip(byte[] data)
    {
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionMode.Compress, leaveOpen: true))
        {
            gzip.Write(data);
        }
        return output.ToArray();
    }
}
