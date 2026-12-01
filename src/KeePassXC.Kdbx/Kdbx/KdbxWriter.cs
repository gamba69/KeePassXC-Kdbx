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

    private const int BlockSize = 1024 * 1024; // 1 MiB

    private readonly KdbxDatabase _db;

    public KdbxWriter(KdbxDatabase db)
    {
        _db = db;
    }

    public void WriteTo(Stream stream, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        var limits = _db.ResourceLimits.Snapshot();
        var header = _db.Settings.ToHeader(limits);
        WriteModelValidation.Validate(_db, limits, ct);
        var psKey = RandomNumberGenerator.GetBytes(64);
        try
        {
            var ps = new ProtectedStream(_db.Settings.InnerStreamAlgorithm, psKey);
            var kdf = header.CreateKdf(limits);
            using var derived = DerivedKey.Derive(_db.Key, kdf);
            ct.ThrowIfCancellationRequested();
            using var encKey = new EncryptionKey(header.MasterSeed, derived);
            if (header.IsVersion4) WriteV4(stream, header, encKey, ps);
            else WriteV3(stream, header, encKey, ps);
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

    private void WriteV3(Stream stream, IHeader header, EncryptionKey encKey, ProtectedStream ps)
    {
        // Patch inner-stream fields into the header before writing it
        header.SetInnerStream(ps.Algorithm, ps.Key);

        var headerWriter = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true);
        header.Write(headerWriter);
        headerWriter.Flush();

        using var xmlMs = new SensitiveMemoryStream();
        // V3: binary pool is written into <Meta><Binaries> by KdbxXmlWriter
        new KdbxXmlWriter(_db, ps, isV4: false).WriteTo(xmlMs);
        using var plainMem = new SensitiveMemoryStream();
        plainMem.Write(header.StreamStartBytes!);
        byte[] xml = xmlMs.ToArray();
        try
        {
            if (header.IsCompressed)
            {
                byte[] original = xml;
                try { xml = CompressGzip(original); }
                finally { CryptographicOperations.ZeroMemory(original); }
            }
            WriteHashedBlocks(plainMem, xml);
        }
        finally { CryptographicOperations.ZeroMemory(xml); }
        var cipher = header.CreateCipher(encKey.GetKey());
        using var cipherMem = new MemoryStream();
        using (var encStream = cipher.CreateEncryptingStream(cipherMem))
        {
            encStream.Write(plainMem.GetBuffer(), 0, checked((int)plainMem.Length));
        }
        stream.Write(cipherMem.ToArray());
    }

    // ── KDBX 4.x ─────────────────────────────────────────────────────────────
    // File: [Header][SHA256(32)][HMAC(32)][HmacBlockStream([SymmetricCipher([InnerHeader][XML])])]

    private void WriteV4(Stream stream, IHeader header, EncryptionKey encKey, ProtectedStream ps)
    {
        // Serialize outer header to capture bytes for SHA256 / HMAC
        using var headerMs = new MemoryStream();
        var headerWriter = new BinaryWriter(headerMs, Encoding.UTF8, leaveOpen: true);
        header.Write(headerWriter);
        headerWriter.Flush();
        byte[] headerBytes = headerMs.ToArray();

        stream.Write(headerBytes);
        stream.Write(SHA256.HashData(headerBytes));

        stream.Write(BlockAuthentication.Header(headerBytes, encKey.GetHmacKey()));

        // Build payload: [InnerHeader][XML], then optionally compress
        // The XML writer pre-scans all entries to build the binary pool first,
        // so we can write the inner header (which includes binaries) before the XML.
        var xmlWriter = new KdbxXmlWriter(_db, ps, isV4: true);

        using var payloadMs = new SensitiveMemoryStream();
        WriteInnerHeader(payloadMs, ps.Algorithm, ps.Key, xmlWriter.BinaryPool);
        xmlWriter.WriteTo(payloadMs);
        byte[] payload = payloadMs.ToArray();
        try
        {
            if (header.IsCompressed)
            {
                byte[] original = payload;
                try { payload = CompressGzip(original); }
                finally { CryptographicOperations.ZeroMemory(original); }
            }
            var cipher = header.CreateCipher(encKey.GetKey());
            using var cipherMs = new MemoryStream();
            using (var encStream = cipher.CreateEncryptingStream(cipherMs))
                encStream.Write(payload, 0, payload.Length);
            WriteHmacBlocks(stream, cipherMs.ToArray(), encKey.GetHmacKey());
        }
        finally { CryptographicOperations.ZeroMemory(payload); }
    }

    // ── HashedBlockStream (KDBX 3.x) ─────────────────────────────────────────
    // Block: [Index (4 LE)][SHA256 (32)][Size (4 LE)][Data]
    // Terminates with a block of Size == 0.

    private static void WriteHashedBlocks(Stream output, byte[] data)
    {
        var writer = new BinaryWriter(output, Encoding.UTF8, leaveOpen: true);
        int blockIndex = 0;
        int offset = 0;

        while (offset < data.Length)
        {
            int size = Math.Min(BlockSize, data.Length - offset);
            var block = data.AsSpan(offset, size);

            writer.Write((uint)blockIndex);
            writer.Write(SHA256.HashData(block));
            writer.Write((uint)size);
            writer.Write(block);

            offset += size;
            blockIndex++;
        }

        // Terminator block (size = 0, zero hash)
        writer.Write((uint)blockIndex);
        writer.Write(new byte[32]);
        writer.Write((uint)0);
        writer.Flush();
    }

    // ── HmacBlockStream (KDBX 4.x) ───────────────────────────────────────────
    // Block: [HMAC-SHA256 (32)][Size (4 LE signed)][Data]
    // Last block (Size == 0) is also HMAC-verified.

    private static void WriteHmacBlocks(Stream output, byte[] data, byte[] hmacKey64)
    {
        var writer = new BinaryWriter(output, Encoding.UTF8, leaveOpen: true);
        ulong blockIndex = 0;
        int offset = 0;

        while (offset < data.Length)
        {
            int size = Math.Min(BlockSize, data.Length - offset);
            var block = data.AsSpan(offset, size);
            byte[] hmac = BlockAuthentication.Compute(blockIndex, block, hmacKey64);

            writer.Write(hmac);
            writer.Write(size);
            writer.Write(block);

            offset += size;
            blockIndex++;
        }

        // Terminator block (HMAC-verified empty block)
        byte[] termHmac = BlockAuthentication.Compute(blockIndex, ReadOnlySpan<byte>.Empty, hmacKey64);
        writer.Write(termHmac);
        writer.Write(0); // size = 0
        writer.Flush();
    }

    // ── Inner header (KDBX 4.x) ──────────────────────────────────────────────
    // Field: [ID (1)][Length (4 LE)][Data]
    // 0x01 = InnerRandomStreamId
    // 0x02 = InnerRandomStreamKey
    // 0x03 = Binary  →  [flags (1)][data]  (flags bit0 = isProtected, we write 0x00)
    // 0x00 = EndOfHeader

    private static void WriteInnerHeader(Stream output, ProtectedStreamAlgorithm algo, byte[] key, IReadOnlyList<(bool IsProtected, byte[] Data)> binaries)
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
            writer.Write(data);
        }

        // 0x00: EndOfHeader
        writer.Write((byte)0x00);
        writer.Write((uint)0);
        writer.Flush();
    }

    // ── Utilities ─────────────────────────────────────────────────────────────

    private static byte[] CompressGzip(byte[] data)
    {
        using var output = new SensitiveMemoryStream();
        using (var gzip = new GZipStream(output, CompressionMode.Compress, leaveOpen: true))
        {
            gzip.Write(data);
        }
        return output.ToArray();
    }
}
