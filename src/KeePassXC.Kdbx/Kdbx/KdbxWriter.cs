using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace KeePassXC.Kdbx;

internal class KdbxWriter
{

    private readonly KdbxDatabase _db;
    private readonly PreservedContent _preserved;

    public KdbxWriter(KdbxDatabase db, PreservedContent? projection = null)
    {
        _db = db;
        _preserved = projection ?? db.Preserved;
    }

    public void WriteTo(Stream stream, CancellationToken ct = default, KdbxVersion? selectedVersion = null)
    {
        ct.ThrowIfCancellationRequested();
        var limits = _db.ResourceLimits.Snapshot();
        stream = new BudgetWriteStream(stream, limits.MaxFileBytes, ct, bytes => _db.ReportProgress(KdbxOperationStage.WriteFile, bytes));
        var assessment = KdbxFormatCapabilities.Assess(_db, limits, ct, _preserved);
        var target = assessment.Target;
        if (selectedVersion is not null && selectedVersion != target)
            throw new KdbxException(KdbxErrorCode.Conflict);
        if (assessment.Issues.Contains("Content.Unsupported")) throw new KdbxException(KdbxErrorCode.DataLossRisk);
        if (assessment.Issues.Contains("Version.NotWritable")) throw new NotSupportedException("Unsupported output version.");
        // Preserve the existing InvalidOperationException contract for invalid KDF/generation combinations.
        if (assessment.Issues.Contains("Kdf.RequiresV4")) throw new InvalidOperationException("KDBX 3 requires AES-KDF.");
        if (assessment.Issues.Any(issue => issue.EndsWith(".Unsupported", StringComparison.Ordinal)))
            throw new NotSupportedException("Unsupported cryptographic setting.");
        if (assessment.Issues.Length != 0) throw new KdbxException(KdbxErrorCode.DataLossRisk);
        var header = _db.Settings.ToHeader(limits, target);
        WriteModelValidation.Validate(_db, limits, ct, target, _preserved);
        var psKey = RandomNumberGenerator.GetBytes(_db.Settings.InnerStreamAlgorithm == ProtectedStreamAlgorithm.Salsa20 ? 32 : 64);
        try
        {
            var ps = new ProtectedStream(_db.Settings.InnerStreamAlgorithm, psKey);
            var kdf = header.CreateKdf(limits);
            using var derived = DerivedKey.Derive(_db.Key, kdf, ct, _db.ReportProgress, header.IsVersion4 ? null : header.MasterSeed);
            ct.ThrowIfCancellationRequested();
            using var encKey = new EncryptionKey(header.MasterSeed, derived);
            if (header.IsVersion4) WriteV4(stream, header, encKey, ps, limits, ct);
            else WriteV3(stream, header, encKey, ps, limits, ct);
            ct.ThrowIfCancellationRequested();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psKey);
            if (header.ProtectedStreamKey is { } key) CryptographicOperations.ZeroMemory(key);
            if (header.StreamStartBytes is { } start) CryptographicOperations.ZeroMemory(start);
        }
    }

    // ── KDBX 3.x ─────────────────────────────────────────────────────────────
    // File: [Header][SymmetricCipher([StreamStartBytes(32)][HashedBlockStream][XML])]

    private void WriteV3(Stream stream, IHeader header, EncryptionKey encKey, ProtectedStream ps,
        KdbxResourceLimits limits, CancellationToken ct)
    {
        header.SetInnerStream(ps.Algorithm, ps.Key);
        using var headerBuffer = new MemoryStream();
        header.Write(headerBuffer);
        byte[] headerBytes = headerBuffer.ToArray();
        byte[] headerHash;
        try
        {
            headerHash = SHA256.HashData(headerBytes);
            stream.Write(headerBytes);
        }
        finally { CryptographicOperations.ZeroMemory(headerBytes); }
        var cipher = header.CreateCipher(encKey.GetKey());
        using var encrypted = cipher.CreateEncryptingStream(new LeaveOpenWriteStream(stream));
        encrypted.Write(header.StreamStartBytes!);
        using var blocks = new BlockWriteStream(encrypted, null, limits, ct);
        var xmlWriter = new KdbxXmlWriter(_db, ps, isV4: false, ct, headerHash, _preserved);
        WritePayload(blocks, header.IsCompressed, limits, ct, payload => xmlWriter.WriteTo(payload, limits, ct));
        blocks.Complete();
    }

    private void WriteV4(Stream stream, IHeader header, EncryptionKey encKey, ProtectedStream ps,
        KdbxResourceLimits limits, CancellationToken ct)
    {
        using var headerMs = new MemoryStream();
        using (var headerWriter = new BinaryWriter(headerMs, Encoding.UTF8, leaveOpen: true))
        {
            header.Write(headerWriter);
            headerWriter.Flush();
        }
        byte[] headerBytes = headerMs.ToArray();
        stream.Write(headerBytes);
        stream.Write(SHA256.HashData(headerBytes));
        stream.Write(BlockAuthentication.Header(headerBytes, encKey.GetHmacKey()));
        var xmlWriter = new KdbxXmlWriter(_db, ps, isV4: true, ct, preserved: _preserved);
        using var blocks = new BlockWriteStream(stream, encKey.GetHmacKey(), limits, ct);
        var cipher = header.CreateCipher(encKey.GetKey());
        using (var encrypted = cipher.CreateEncryptingStream(new LeaveOpenWriteStream(blocks)))
        {
            WritePayload(encrypted, header.IsCompressed, limits, ct, payload =>
            {
                WriteInnerHeader(payload, ps.Algorithm, ps.Key, xmlWriter.BinaryPool, ct);
                xmlWriter.WriteTo(payload, limits, ct);
            });
        }
        // Final cipher padding must reach the blocks before authenticating the terminator.
        blocks.Complete();
    }

    private void WritePayload(Stream destination, bool compress, KdbxResourceLimits limits,
        CancellationToken ct, Action<Stream> write)
    {
        _db.ReportProgress(KdbxOperationStage.WritePayload, 0);
        Action<long> progress = bytes => _db.ReportProgress(KdbxOperationStage.WritePayload, bytes);
        if (compress)
        {
            using var gzip = new GZipStream(destination, CompressionMode.Compress, leaveOpen: true);
            write(new BudgetWriteStream(gzip, limits.MaxPayloadBytes, ct, progress));
        }
        else write(new BudgetWriteStream(destination, limits.MaxPayloadBytes, ct, progress));
    }

    // ── Inner header (KDBX 4.x) ──────────────────────────────────────────────
    // Field: [ID (1)][Length (4 LE)][Data]
    // 0x01 = InnerRandomStreamId
    // 0x02 = InnerRandomStreamKey
    // 0x03 = Binary  →  [flags (1)][data]  (flags bit0 = isProtected, we write 0x00)
    // 0x00 = EndOfHeader

    private static void WriteInnerHeader(Stream output, ProtectedStreamAlgorithm algo, byte[] key, IReadOnlyList<(bool IsProtected, byte[] Data)> binaries, CancellationToken ct)
    {
        var writer = new BinaryWriter(output, Encoding.UTF8, leaveOpen: true);

        // 0x01: InnerRandomStreamId
        var algoBytes = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(algoBytes, (uint)algo);
        writer.Write((byte)0x01);
        writer.Write((uint)algoBytes.Length);
        writer.Write(algoBytes);

        // 0x02: InnerRandomStreamKey
        writer.Write((byte)0x02);
        writer.Write((uint)key.Length);
        writer.Write(key);

        // 0x03: Binaries (one entry per pool item)
        // Format: [flags (1)][data]  —  flags bit0 = isProtected
        foreach (var (isProtected, data) in binaries)
        {
            writer.Write((byte)0x03);
            writer.Write(checked((uint)data.Length + 1));
            writer.Write(isProtected ? (byte)0x01 : (byte)0x00);
            for (int offset = 0; offset < data.Length;)
            {
                ct.ThrowIfCancellationRequested();
                int count = Math.Min(64 * 1024, data.Length - offset);
                writer.Write(data, offset, count);
                offset += count;
            }
        }

        // 0x00: EndOfHeader
        writer.Write((byte)0x00);
        writer.Write((uint)0);
        writer.Flush();
    }

}
