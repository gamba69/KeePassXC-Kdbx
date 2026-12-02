using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Xml.Linq;
using System.Xml;
using System.Security.Cryptography;

namespace KeePassXC.Kdbx;

internal class KdbxXmlReader
{

    private readonly KdbxDatabase _db;
    private readonly ProtectedStream _ps;
    private readonly bool _isV4;
    private readonly KdbxResourceLimits _limits;
    private readonly CancellationToken _ct;
    private readonly byte[]? _expectedHeaderHash;
    private long _binaryBytes;
    private int _binaryCount;
    private readonly HashSet<int> _presentIds = new();
    private readonly HashSet<int> _referencedIds = new();
    private readonly Queue<XElement> _protectedValues = new();
    private readonly IReadOnlyList<(bool IsProtected, byte[] Data)> _binaryPool; // V4: from inner header

    // _pool is set in ReadFrom: either _binaryPool (V4) or parsed from <Meta><Binaries> (V3)
    private List<(bool IsProtected, byte[] Data)> _pool = [];

    public KdbxXmlReader(KdbxDatabase db, ProtectedStream ps, bool isV4,
                         IReadOnlyList<(bool IsProtected, byte[] Data)>? binaryPool = null,
                         KdbxResourceLimits? limits = null, CancellationToken ct = default, byte[]? expectedHeaderHash = null)
    {
        _db = db;
        _ps = ps;
        _isV4 = isV4;
        _binaryPool = binaryPool ?? [];
        _limits = limits ?? db.ResourceLimits.Snapshot();
        _ct = ct;
        _expectedHeaderHash = expectedHeaderHash;
    }

    public void ReadFrom(Stream stream, Action? verifyEnd = null)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = _limits.MaxXmlCharacters,
            CloseInput = false
        };
        using var reader = new GuardedXmlReader(XmlReader.Create(stream, settings), _limits, _ct);
        if (reader.MoveToContent() != XmlNodeType.Element || reader.Name != "KeePassFile" || reader.NamespaceURI.Length != 0)
            throw new InvalidDataException("Invalid KDBX XML root.");
        if (_isV4)
        {
            _pool = [.. _binaryPool];
            for (int i = 0; i < _pool.Count; i++)
            {
                _ct.ThrowIfCancellationRequested();
                ChargeBinary(_pool[i].Data.Length);
                _presentIds.Add(i);
            }
        }
        Metadata? meta = null;
        Group? root = null;
        bool rootSeen = false;
        var deleted = new List<DeletedObject>();
        ReadContainer(reader, () =>
        {
            if (Is(reader, "Meta") && meta is null && !rootSeen)
            {
                var element = ReadFragment(reader);
                Inspect(element);
                VerifyHeaderHash(element);
                if (!_isV4) _pool = ParseMetaBinaries(element);
                meta = ParseMeta(element);
            }
            else if (Is(reader, "Root") && !rootSeen)
            {
                rootSeen = true;
                if (!_isV4 && meta is null) VerifyHeaderHash(null);
                bool deletedSeen = false;
                ReadContainer(reader, () =>
                {
                    if (Is(reader, "Group") && root is null) root = ReadGroup(reader);
                    else if (Is(reader, "DeletedObjects") && !deletedSeen)
                    {
                        deletedSeen = true;
                        var element = ReadFragment(reader);
                        Inspect(element);
                        foreach (var item in element.Elements("DeletedObject"))
                        {
                            _ct.ThrowIfCancellationRequested();
                            if (item.Element("UUID") is { } uuid && item.Element("DeletionTime") is { } time)
                                deleted.Add(new DeletedObject { Uuid = ParseUuid(uuid.Value), DeletionTime = ParseDate(time.Value) });
                        }
                    }
                    else IgnoreUnsupported(reader);
                });
            }
            else IgnoreUnsupported(reader);
        });
        while (!reader.EOF) reader.Read();
        // Never publish a partially authenticated model, including at the terminal block.
        verifyEnd?.Invoke();
        if (root is null) throw new InvalidDataException("Missing <Root><Group> element.");
        if (!_presentIds.SetEquals(_referencedIds)) _db.MarkUnsupportedContent();
        var data = new DatabaseData(meta ?? new Metadata(), root);
        data.DeletedObjects.AddRange(deleted);
        _db.SetupLoadedData(data);
    }

    private static bool Is(XmlReader reader, string name) => reader.Name == name && reader.NamespaceURI.Length == 0;

    // Container traversal always advances the guarded reader. Only individual XML
    // fragments are buffered, not the complete document or recursive group tree.
    private void ReadContainer(XmlReader reader, Action readChild)
    {
        if (reader.HasAttributes)
        {
            if (string.Equals(reader.GetAttribute("Protected"), "True", StringComparison.OrdinalIgnoreCase))
                throw new NotSupportedException("Unsupported protected KDBX XML element.");
            _db.MarkUnsupportedContent();
        }
        bool empty = reader.IsEmptyElement;
        reader.Read();
        if (empty) return;
        while (reader.MoveToContent() != XmlNodeType.EndElement)
        {
            _ct.ThrowIfCancellationRequested();
            if (reader.NodeType == XmlNodeType.Element) readChild();
            else if (reader.EOF) throw new InvalidDataException("Incomplete KDBX XML container.");
            else { if (!string.IsNullOrWhiteSpace(reader.Value)) _db.MarkUnsupportedContent(); reader.Read(); }
        }
        reader.Read();
    }

    private static XElement ReadFragment(XmlReader reader) => (XElement)XNode.ReadFrom(reader);

    private void IgnoreUnsupported(XmlReader reader)
    {
        var element = ReadFragment(reader);
        InspectProtected(element, false);
        _db.MarkUnsupportedContent();
    }

    private void Inspect(XElement element, bool allowProtected = false)
    {
        InspectProtected(element, allowProtected);
        if (XmlLossGuard.HasUnsupportedContent(element, _isV4, _ct)) _db.MarkUnsupportedContent();
    }

    private void InspectProtected(XElement fragment, bool allowProtected)
    {
        foreach (var element in fragment.DescendantsAndSelf())
        {
            _ct.ThrowIfCancellationRequested();
            if (!string.Equals((string?)element.Attribute("Protected"), "True", StringComparison.OrdinalIgnoreCase)) continue;
            if (!allowProtected || element.Name != "Value" || element.Parent?.Name != "String" || element.Parent?.Parent?.Name != "Entry")
                throw new NotSupportedException("Unsupported protected KDBX XML element.");
            _protectedValues.Enqueue(element);
        }
    }

    private void VerifyHeaderHash(XElement? meta)
    {
        if (_isV4 || _expectedHeaderHash is null) return;
        var hashes = meta?.Elements("HeaderHash").Take(2).ToArray() ?? [];
        if (hashes.Length == 0) { _db.MarkUnsupportedContent(); return; }
        Span<byte> hash = stackalloc byte[32];
        if (hashes.Length != 1 || !Convert.TryFromBase64String(hashes[0].Value, hash, out int count) || count != 32 ||
            !CryptographicOperations.FixedTimeEquals(hash, _expectedHeaderHash))
            throw KdbxFailure.Mark(KdbxErrorCode.Integrity, "KDBX 3 header hash mismatch.");
    }

    private Group ReadGroup(XmlReader reader)
    {
        var fields = new XElement("Group");
        var children = new List<object>();
        ReadContainer(reader, () =>
        {
            if (Is(reader, "Group")) children.Add(ReadGroup(reader));
            else if (Is(reader, "Entry")) children.Add(ReadEntry(reader));
            else fields.Add(ReadFragment(reader));
        });
        Inspect(fields);
        var group = ParseGroup(fields);
        foreach (var child in children)
        {
            if (child is Entry entry) group.AddEntry(entry);
            else group.AddGroup((Group)child);
        }
        return group;
    }

    // ── Meta ─────────────────────────────────────────────────────────────────

    private Metadata ParseMeta(XElement? el)
    {
        if (el == null) return new Metadata();
        return new Metadata
        {
            Generator = el.Element("Generator")?.Value,
            SettingsChanged = ParseDateNullable(el.Element("SettingsChanged")?.Value),
            NameChanged = ParseDateNullable(el.Element("DatabaseNameChanged")?.Value),
            DescriptionChanged = ParseDateNullable(el.Element("DatabaseDescriptionChanged")?.Value),
            DefaultUserNameChanged = ParseDateNullable(el.Element("DefaultUserNameChanged")?.Value),
            MaintenanceHistoryDays32 = ParseOptionalUInt(el.Element("MaintenanceHistoryDays")?.Value),
            Color = el.Element("Color")?.Value,
            MasterKeyChanged = ParseDateNullable(el.Element("MasterKeyChanged")?.Value),
            MasterKeyChangeRec = ParseOptionalLong(el.Element("MasterKeyChangeRec")?.Value),
            MasterKeyChangeForce = ParseOptionalLong(el.Element("MasterKeyChangeForce")?.Value),
            MasterKeyChangeForceOnce = ParseBoolNullable(el.Element("MasterKeyChangeForceOnce")?.Value),
            RecycleBinChanged = ParseDateNullable(el.Element("RecycleBinChanged")?.Value),
            EntryTemplatesGroup = ParseOptionalUuid(el.Element("EntryTemplatesGroup")?.Value),
            EntryTemplatesGroupChanged = ParseDateNullable(el.Element("EntryTemplatesGroupChanged")?.Value),
            LastSelectedGroup = ParseOptionalUuid(el.Element("LastSelectedGroup")?.Value),
            LastTopVisibleGroup = ParseOptionalUuid(el.Element("LastTopVisibleGroup")?.Value),
            CustomData = ParseCustomData(el.Element("CustomData")),
            Name = el.Element("DatabaseName")?.Value ?? "",
            Description = el.Element("DatabaseDescription")?.Value ?? "",
            DefaultUserName = el.Element("DefaultUserName")?.Value ?? "",
            RecycleBinEnabled = ParseBool(el.Element("RecycleBinEnabled")?.Value, true),
            RecycleBinUuid = ParseUuid(el.Element("RecycleBinUUID")?.Value),
            HistoryMaxItems = ParseInt(el.Element("HistoryMaxItems")?.Value, 10),
            HistoryMaxSize = ParseLong(el.Element("HistoryMaxSize")?.Value, 6_291_456),
            ProtectTitle = ParseBoolNullable(el.Element("MemoryProtection")?.Element("ProtectTitle")?.Value),
            ProtectUserName = ParseBoolNullable(el.Element("MemoryProtection")?.Element("ProtectUserName")?.Value),
            ProtectUrl = ParseBoolNullable(el.Element("MemoryProtection")?.Element("ProtectURL")?.Value),
            ProtectNotes = ParseBoolNullable(el.Element("MemoryProtection")?.Element("ProtectNotes")?.Value),
            ProtectPassword = ParseBool(
                el.Element("MemoryProtection")?.Element("ProtectPassword")?.Value, true),
            CustomIcons = ParseCustomIcons(el.Element("CustomIcons")),
        };
    }

    // ── Custom icons ──────────────────────────────────────────────────────────
    // <CustomIcons><Icon><UUID>…</UUID><Name>…</Name><Data>…</Data></Icon></CustomIcons>

    private List<CustomIcon> ParseCustomIcons(XElement? el)
    {
        var list = new List<CustomIcon>();
        if (el == null) return list;
        foreach (var iconEl in el.Elements("Icon"))
        {
            var uuid = ParseUuid(iconEl.Element("UUID")?.Value);
            var data = iconEl.Element("Data")?.Value;
            if (data == null) continue;
            list.Add(new CustomIcon
            {
                Uuid = uuid,
                Data = DecodeBinary(data),
                Name = iconEl.Element("Name")?.Value ?? "",
                LastModificationTime = ParseDateNullable(iconEl.Element("LastModificationTime")?.Value),
            });
        }
        return list;
    }

    // ── Binary pool (KDBX 3.x) ───────────────────────────────────────────────
    // <Meta><Binaries><Binary ID="N" Compressed="True/False">base64data</Binary></Binaries></Meta>
    // V3 has no in-memory protection flag for binaries → IsProtected = false.

    private List<(bool IsProtected, byte[] Data)> ParseMetaBinaries(XElement? metaEl)
    {
        var pool = new List<(bool IsProtected, byte[] Data)>();
        var binariesEl = metaEl?.Element("Binaries");
        if (binariesEl == null) return pool;

        foreach (var el in binariesEl.Elements("Binary"))
        {
            var idAttr = el.Attribute("ID");
            if (idAttr == null || !int.TryParse(idAttr.Value, out int id) || id < 0 || id >= _limits.MaxBinaries || !_presentIds.Add(id))
                throw new InvalidDataException("Invalid or duplicate KDBX binary ID.");

            byte[] data = DecodeBase64Bounded(el.Value);

            bool compressed = el.Attribute("Compressed")?.Value
                .Equals("True", StringComparison.OrdinalIgnoreCase) ?? false;
            if (compressed)
            {
                byte[] encoded = data;
                try { data = Decompress(encoded); }
                finally { CryptographicOperations.ZeroMemory(encoded); }
            }
            ChargeBinary(data.Length);

            // Ensure pool has enough slots (IDs may not be contiguous in theory)
            while (pool.Count <= id) pool.Add((false, []));
            pool[id] = (false, data);
        }

        return pool;
    }

    // ── Group (recursive, document order) ────────────────────────────────────

    private Group ParseGroup(XElement el)
    {
        _ct.ThrowIfCancellationRequested();
        var group = new Group
        {
            DefaultAutoTypeSequence = el.Element("DefaultAutoTypeSequence")?.Value,
            LastTopVisibleEntry = ParseOptionalUuid(el.Element("LastTopVisibleEntry")?.Value),
            PreviousParentGroup = ParseOptionalUuid(el.Element("PreviousParentGroup")?.Value),
            Tags = el.Element("Tags")?.Value,
            CustomData = ParseCustomData(el.Element("CustomData")),
            Uuid = ParseUuid(el.Element("UUID")?.Value),
            Name = el.Element("Name")?.Value ?? "",
            Notes = el.Element("Notes")?.Value ?? "",
            IconId = ParseInt(el.Element("IconID")?.Value, 0),
            CustomIconUuid = ParseUuid(el.Element("CustomIconUUID")?.Value),
            IsExpanded = ParseBool(el.Element("IsExpanded")?.Value, true),
            EnableAutoType = ParseBoolNullable(el.Element("EnableAutoType")?.Value),
            EnableSearching = ParseBoolNullable(el.Element("EnableSearching")?.Value),
            Times = ParseTimes(el.Element("Times")),
        };

        return group;
    }

    // ── Entry ─────────────────────────────────────────────────────────────────

    private Entry ReadEntry(XmlReader reader)
    {
        var fields = new XElement("Entry");
        var strings = new Dictionary<string, EntryString>(StringComparer.Ordinal);
        var binaries = new List<EntryBinary>();
        var history = new List<Entry>();
        bool historySeen = false;
        ReadContainer(reader, () =>
        {
            if (Is(reader, "String"))
            {
                var fragment = ReadFragment(reader);
                Inspect(new XElement("Entry", fragment), true);
                ReadString(fragment, strings);
                if (_protectedValues.Count != 0) throw new InvalidDataException("Unprocessed protected KDBX fields.");
            }
            else if (Is(reader, "Binary"))
            {
                var fragment = ReadFragment(reader);
                Inspect(new XElement("Entry", fragment));
                ReadBinary(fragment, binaries);
            }
            else if (Is(reader, "History") && !historySeen)
            {
                historySeen = true;
                ReadContainer(reader, () =>
                {
                    if (Is(reader, "Entry")) history.Add(ReadEntry(reader));
                    else IgnoreUnsupported(reader);
                });
            }
            else if (Is(reader, "History")) IgnoreUnsupported(reader);
            else fields.Add(ReadFragment(reader));
        });
        Inspect(fields);
        var entry = ParseEntryFields(fields);
        entry.Strings = strings;
        entry.Binaries = binaries;
        entry.History = history;
        return entry;
    }

    private Entry ParseEntryFields(XElement el)
    {
        _ct.ThrowIfCancellationRequested();
        var entry = new Entry
        {
            QualityCheck = ParseBoolNullable(el.Element("QualityCheck")?.Value),
            PreviousParentGroup = ParseOptionalUuid(el.Element("PreviousParentGroup")?.Value),
            CustomData = ParseCustomData(el.Element("CustomData")),
            Uuid = ParseUuid(el.Element("UUID")?.Value),
            IconId = ParseInt(el.Element("IconID")?.Value, 0),
            CustomIconUuid = ParseUuid(el.Element("CustomIconUUID")?.Value),
            ForegroundColor = el.Element("ForegroundColor")?.Value ?? "",
            BackgroundColor = el.Element("BackgroundColor")?.Value ?? "",
            OverrideUrl = el.Element("OverrideURL")?.Value ?? "",
            Tags = el.Element("Tags")?.Value ?? "",
            Times = ParseTimes(el.Element("Times")),
            AutoType = ParseAutoType(el.Element("AutoType")),
        };

        return entry;
    }

    private void ReadString(XElement strEl, Dictionary<string, EntryString> strings)
    {
        var key = strEl.Element("Key")?.Value ?? "";
        var valEl = strEl.Element("Value");
        if (valEl is null) return;
        bool isProtected = string.Equals((string?)valEl.Attribute("Protected"), "True", StringComparison.OrdinalIgnoreCase);
        string value;
        if (isProtected)
        {
            if (!_protectedValues.TryDequeue(out var expected) || !ReferenceEquals(expected, valEl))
                throw new InvalidDataException("Unsupported protected field order.");
            byte[] cipher = Convert.FromBase64String(valEl.Value);
            try
            {
                byte[] plain = _ps.Process(cipher);
                try { value = new UTF8Encoding(false, true).GetString(plain); }
                finally { CryptographicOperations.ZeroMemory(plain); }
            }
            finally { CryptographicOperations.ZeroMemory(cipher); }
        }
        else value = valEl.Value;
        if (!strings.TryAdd(key, new EntryString { Value = value, Protected = isProtected }))
            throw new InvalidDataException("Duplicate KDBX entry field.");
    }

    private void ReadBinary(XElement binEl, List<EntryBinary> binaries)
    {
        var key = binEl.Element("Key")?.Value ?? "";
        var valEl = binEl.Element("Value");
        if (valEl is null) return;
        var refAttr = valEl.Attribute("Ref");
        if (refAttr is null)
        {
            binaries.Add(new EntryBinary { Name = key, Data = DecodeBinary(valEl.Value) });
            return;
        }
        if (!int.TryParse(refAttr.Value, out int idx) || !_presentIds.Contains(idx))
            throw new InvalidDataException("Invalid KDBX binary reference.");
        _referencedIds.Add(idx);
        var (isProtected, data) = _pool[idx];
        binaries.Add(new EntryBinary { Name = key, Data = data, IsProtected = isProtected });
    }

    // ── AutoType ──────────────────────────────────────────────────────────────

    private static AutoType ParseAutoType(XElement? el)
    {
        if (el == null) return new AutoType();
        var at = new AutoType
        {
            Enabled = ParseBool(el.Element("Enabled")?.Value, true),
            DataTransferObfuscation = ParseInt(el.Element("DataTransferObfuscation")?.Value, 0),
            DefaultSequence = el.Element("DefaultSequence")?.Value ?? "",
        };
        foreach (var assoc in el.Elements("Association"))
        {
            at.Associations.Add(new AutoTypeAssociation
            {
                Window = assoc.Element("Window")?.Value ?? "",
                Sequence = assoc.Element("KeystrokeSequence")?.Value ?? "",
            });
        }
        return at;
    }

    // ── Times ─────────────────────────────────────────────────────────────────

    private Times ParseTimes(XElement? el)
    {
        if (el == null) return new Times { PresentFields = new HashSet<string>(StringComparer.Ordinal), ContainerAbsent = true };
        return new Times
        {
            CreationTime = ParseDate(el.Element("CreationTime")?.Value),
            LastModificationTime = ParseDate(el.Element("LastModificationTime")?.Value),
            LastAccessTime = ParseDate(el.Element("LastAccessTime")?.Value),
            ExpiryTime = ParseDate(el.Element("ExpiryTime")?.Value),
            Expires = ParseBool(el.Element("Expires")?.Value, false),
            UsageCount64 = ulong.TryParse(el.Element("UsageCount")?.Value, NumberStyles.None, CultureInfo.InvariantCulture, out ulong usage) ? usage : 0,
            LocationChanged = ParseDate(el.Element("LocationChanged")?.Value),
            PresentFields = el.Elements().Select(child => child.Name.LocalName).ToHashSet(StringComparer.Ordinal),
        };
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static readonly DateTime KdbxV4Epoch = new(1, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private DateTime? ParseDateNullable(string? value)
    {
        if (string.IsNullOrEmpty(value)) return null;
        return ParseDate(value);
    }

    private DateTime ParseDate(string? value)
    {
        if (string.IsNullOrEmpty(value)) return DateTime.MinValue;
        if (_isV4)
        {
            byte[] bytes = Convert.FromBase64String(value);
            if (bytes.Length != 8) throw new InvalidDataException("Invalid KDBX 4 timestamp size.");
            long seconds = BinaryPrimitives.ReadInt64LittleEndian(bytes);
            return KdbxV4Epoch.AddTicks(checked(seconds * TimeSpan.TicksPerSecond));
        }
        return DateTime.Parse(value, null, DateTimeStyles.RoundtripKind);
    }

    private static Guid ParseUuid(string? value)
    {
        if (string.IsNullOrEmpty(value)) return Guid.Empty;
        try
        {
            return new Guid(Convert.FromBase64String(value));
        }
        catch
        {
            return Guid.Empty;
        }
    }

    private static bool ParseBool(string? value, bool defaultValue)
    {
        if (string.IsNullOrEmpty(value)) return defaultValue;
        return value.Equals("True", StringComparison.OrdinalIgnoreCase);
    }

    private static bool? ParseBoolNullable(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Equals("null", StringComparison.OrdinalIgnoreCase)) return null;
        return value.Equals("True", StringComparison.OrdinalIgnoreCase);
    }

    private static uint? ParseOptionalUInt(string? value) => uint.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out uint n) ? n : null;
    private static long? ParseOptionalLong(string? value) => long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long n) ? n : null;
    private static Guid? ParseOptionalUuid(string? value) => value is null ? null : ParseUuid(value);

    private List<CustomDataItem> ParseCustomData(XElement? el)
    {
        var result = new List<CustomDataItem>();
        if (el is null) return result;
        foreach (var item in el.Elements("Item"))
        {
            _ct.ThrowIfCancellationRequested();
            if (item.Element("Key") is not { } key || item.Element("Value") is not { } value) continue;
            result.Add(new CustomDataItem { Key = key.Value, Value = value.Value,
                LastModificationTime = ParseDateNullable(item.Element("LastModificationTime")?.Value) });
        }
        return result;
    }

    private static int ParseInt(string? value, int defaultValue) =>
        int.TryParse(value, out int n) ? n : defaultValue;

    private static long ParseLong(string? value, long defaultValue) =>
        long.TryParse(value, out long n) ? n : defaultValue;

    private void ChargeBinary(int count)
    {
        _ct.ThrowIfCancellationRequested();
        if (++_binaryCount > _limits.MaxBinaries || (_binaryBytes += count) > _limits.MaxBinaryBytes)
            throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX decoded binary budget exceeded.");
    }

    private byte[] DecodeBase64Bounded(string value)
    {
        long symbols = 0;
        foreach (char c in value) if (!char.IsWhiteSpace(c)) symbols++;
        // Up to two padding bytes can reduce the decoded length.
        if ((symbols / 4) * 3 > (long)_limits.MaxBinaryBytes + 2)
            throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX binary exceeds its size limit.");
        return Convert.FromBase64String(value);
    }

    private byte[] DecodeBinary(string value)
    {
        byte[] data = DecodeBase64Bounded(value);
        try { ChargeBinary(data.Length); return data; }
        catch { CryptographicOperations.ZeroMemory(data); throw; }
    }

    private byte[] Decompress(byte[] data)
    {
        using var input = new MemoryStream(data);
        using var gzip = new GZipStream(input, CompressionMode.Decompress);
        using var output = new SensitiveMemoryStream();
        BoundedInput.Copy(gzip, output, checked((int)(_limits.MaxBinaryBytes - _binaryBytes)), _ct);
        return output.ToArray();
    }

}
