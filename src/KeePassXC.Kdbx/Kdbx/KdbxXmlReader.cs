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
                         KdbxResourceLimits? limits = null, CancellationToken ct = default)
    {
        _db = db;
        _ps = ps;
        _isV4 = isV4;
        _binaryPool = binaryPool ?? [];
        _limits = limits ?? db.ResourceLimits.Snapshot();
        _ct = ct;
    }

    public void ReadFrom(Stream stream)
    {
        if (!stream.CanSeek) throw new NotSupportedException("XML input must be seekable.");
        long start = stream.Position;
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = _limits.MaxXmlCharacters,
            CloseInput = false
        };
        using (var scan = XmlReader.Create(stream, settings))
        {
            int nodes = 0;
            while (scan.Read())
            {
                _ct.ThrowIfCancellationRequested();
                if (scan.Depth > _limits.MaxXmlDepth || ++nodes > _limits.MaxXmlNodes)
                    throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX XML complexity limit exceeded.");
            }
        }
        stream.Position = start;
        using var reader = XmlReader.Create(stream, settings);
        var xml = XDocument.Load(reader);
        var keePassFile = xml.Root
            ?? throw new InvalidDataException("Missing root XML element.");

        if (keePassFile.Name != "KeePassFile") throw new InvalidDataException("Invalid KDBX XML root.");
        foreach (var element in keePassFile.Descendants())
        {
            if (!string.Equals((string?)element.Attribute("Protected"), "True", StringComparison.OrdinalIgnoreCase)) continue;
            if (element.Name != "Value" || element.Parent?.Name != "String" || element.Parent?.Parent?.Name != "Entry")
                throw new NotSupportedException("Unsupported protected KDBX XML element.");
            _protectedValues.Enqueue(element);
        }
        if (_isV4)
        {
            _pool = [.. _binaryPool];
            for (int i = 0; i < _pool.Count; i++)
            {
                ChargeBinary(_pool[i].Data.Length);
                _presentIds.Add(i);
            }
        }
        else
        {
            // V3: binary pool is stored in <Meta><Binaries>
            _pool = ParseMetaBinaries(keePassFile.Element("Meta"));
        }

        _ct.ThrowIfCancellationRequested();
        var meta = ParseMeta(keePassFile.Element("Meta"));

        var rootGroupEl = keePassFile.Element("Root")?.Element("Group")
            ?? throw new InvalidDataException("Missing <Root><Group> element.");

        var root = ParseGroup(rootGroupEl);
        if (_protectedValues.Count != 0) throw new InvalidDataException("Unprocessed protected KDBX fields.");
        _ct.ThrowIfCancellationRequested();
        if (XmlLossGuard.HasUnsupportedContent(keePassFile, _isV4, _ct) || !_presentIds.SetEquals(_referencedIds))
            _db.MarkUnsupportedContent();
        _db.SetupLoadedData(new DatabaseData(meta, root));
    }

    // ── Meta ─────────────────────────────────────────────────────────────────

    private Metadata ParseMeta(XElement? el)
    {
        if (el == null) return new Metadata();
        return new Metadata
        {
            Name = el.Element("DatabaseName")?.Value ?? "",
            Description = el.Element("DatabaseDescription")?.Value ?? "",
            DefaultUserName = el.Element("DefaultUserName")?.Value ?? "",
            RecycleBinEnabled = ParseBool(el.Element("RecycleBinEnabled")?.Value, true),
            RecycleBinUuid = ParseUuid(el.Element("RecycleBinUUID")?.Value),
            HistoryMaxItems = ParseInt(el.Element("HistoryMaxItems")?.Value, 10),
            HistoryMaxSize = ParseLong(el.Element("HistoryMaxSize")?.Value, 6_291_456),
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

        // Iterate children in document order so ProtectedStream position stays consistent
        foreach (var child in el.Elements())
        {
            if (child.Name == "Entry")
                group.AddEntry(ParseEntry(child));
            else if (child.Name == "Group")
                group.AddGroup(ParseGroup(child));
        }

        return group;
    }

    // ── Entry ─────────────────────────────────────────────────────────────────

    private Entry ParseEntry(XElement el)
    {
        _ct.ThrowIfCancellationRequested();
        var entry = new Entry
        {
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

        var seenFields = new HashSet<string>(StringComparer.Ordinal);
        foreach (var strEl in el.Elements("String"))
        {
            var key = strEl.Element("Key")?.Value ?? "";
            var valEl = strEl.Element("Value");
            if (valEl == null) continue;

            bool isProtected = valEl.Attribute("Protected")?.Value
                .Equals("True", StringComparison.OrdinalIgnoreCase) ?? false;

            string value;
            if (isProtected)
            {
                if (!_protectedValues.TryDequeue(out var expected) || !ReferenceEquals(expected, valEl))
                    throw new InvalidDataException("Unsupported protected field order.");
                byte[] cipher = Convert.FromBase64String(valEl.Value);
                byte[] plain = _ps.Process(cipher);
                try { value = Encoding.UTF8.GetString(plain); }
                finally { CryptographicOperations.ZeroMemory(plain); }
            }
            else
            {
                value = valEl.Value;
            }

            if (!seenFields.Add(key)) throw new InvalidDataException("Duplicate KDBX entry field.");
            entry.Strings[key] = new EntryString { Value = value, Protected = isProtected };
        }

        // Binaries — resolve pool index from <Value Ref="N"/>
        foreach (var binEl in el.Elements("Binary"))
        {
            var key = binEl.Element("Key")?.Value ?? "";
            var valEl = binEl.Element("Value");
            if (valEl == null) continue;

            var refAttr = valEl.Attribute("Ref");
            if (refAttr == null || !int.TryParse(refAttr.Value, out int idx) || !_presentIds.Contains(idx))
                throw new InvalidDataException("Invalid KDBX binary reference.");

            _referencedIds.Add(idx);
            var (isProtected, data) = _pool[idx];
            entry.Binaries.Add(new EntryBinary { Name = key, Data = data, IsProtected = isProtected });
        }

        // History — parsed after current entry's strings so the ProtectedStream
        // advances through current-entry fields before historical ones, preserving
        // document order and preventing keystream desynchronisation.
        var historyEl = el.Element("History");
        if (historyEl != null)
        {
            foreach (var histEntry in historyEl.Elements("Entry"))
                entry.History.Add(ParseEntry(histEntry));
        }

        return entry;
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
        if (el == null) return new Times();
        return new Times
        {
            CreationTime = ParseDate(el.Element("CreationTime")?.Value),
            LastModificationTime = ParseDate(el.Element("LastModificationTime")?.Value),
            LastAccessTime = ParseDate(el.Element("LastAccessTime")?.Value),
            ExpiryTime = ParseDate(el.Element("ExpiryTime")?.Value),
            Expires = ParseBool(el.Element("Expires")?.Value, false),
            UsageCount = ParseInt(el.Element("UsageCount")?.Value, 0),
            LocationChanged = ParseDate(el.Element("LocationChanged")?.Value),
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
            long seconds = BinaryPrimitives.ReadInt64LittleEndian(bytes);
            return KdbxV4Epoch.AddSeconds(seconds);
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
        if (string.IsNullOrEmpty(value)) return null;
        return value.Equals("True", StringComparison.OrdinalIgnoreCase);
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
