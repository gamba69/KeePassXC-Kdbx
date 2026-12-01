using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;

namespace KeePassXC.Kdbx;

internal class KdbxReader
{

    private readonly KdbxDatabase _db;
    private readonly KdbxResourceLimits _limits;
    private readonly CancellationToken _ct;

    public KdbxReader(KdbxDatabase db, CancellationToken ct = default)
    {
        _db = db;
        _limits = db.ResourceLimits.Snapshot();
        _ct = ct;
    }

    public void ReadFrom(Stream stream)
    {
        _ct.ThrowIfCancellationRequested();
        // All supported public file opens are seekable. Reject oversized files before any KDF.
        if (!stream.CanSeek) throw new NotSupportedException("KDBX input must be seekable.");
        if (stream.Length - stream.Position > _limits.MaxFileBytes)
            throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX file exceeds its size limit.");
        using var recording = new RecordingStream(stream);
        var header = KdbxHeader.Read(new BinaryReader(recording));
        byte[] headerBytes = recording.GetRecordedBytes();
        try
        {
            if (header.IsVersion4)
            {
                using var reader = new BinaryReader(stream, System.Text.Encoding.UTF8, leaveOpen: true);
                byte[] sha = BoundedInput.ReadExactly(reader, 32, 32);
                if (!CryptographicOperations.FixedTimeEquals(sha, SHA256.HashData(headerBytes)))
                    throw KdbxFailure.Mark(KdbxErrorCode.Integrity, "Header SHA256 verification failed.");
            }
            IKdf kdf;
            try { kdf = header.CreateKdf(_limits); }
            catch (Exception ex) when (ex is ArgumentException or OverflowException or InvalidCastException or KeyNotFoundException or InvalidOperationException)
            {
                throw new InvalidDataException("Invalid or excessive KDBX key derivation parameters.", ex);
            }
            using var derived = DerivedKey.Derive(_db.Key, kdf);
            _ct.ThrowIfCancellationRequested();
            using var encKey = new EncryptionKey(header.MasterSeed, derived);
            if (header.IsVersion4) ReadV4(header, encKey, headerBytes, stream);
            else ReadV3(header, encKey, stream);
            _db.Version = header.Version;
            if (header.HasUnsupportedContent) _db.MarkUnsupportedContent();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(headerBytes);
            if (header.ProtectedStreamKey is { } key) CryptographicOperations.ZeroMemory(key);
            if (header.StreamStartBytes is { } start) CryptographicOperations.ZeroMemory(start);
        }
    }

    // ── KDBX 3.x ────────────────────────────────────────────────────────────────
    // File: [Header][SymmetricCipher([StreamStartBytes(32)][HashedBlockStream][XML])]

    private void ReadV3(KdbxHeader header, EncryptionKey encKey, Stream stream)
    {
        var cipher = header.CreateCipher(encKey.GetKey());
        using var decrypted = cipher.CreateDecryptingStream(stream);
        var reader = new BinaryReader(decrypted);

        byte[] startBytes = BoundedInput.ReadExactly(reader, 32, 32);
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(startBytes, header.StreamStartBytes!))
                throw KdbxFailure.Mark(KdbxErrorCode.Authentication, "StreamStartBytes verification failed.");
        }
        finally { CryptographicOperations.ZeroMemory(startBytes); }

        using var blocks = ReadHashedBlocks(reader);
        // Force the cipher to finish and validate padding, and reject appended plaintext.
        if (decrypted.ReadByte() != -1) throw new InvalidDataException("Trailing KDBX 3 payload.");
        using var plain = new SensitiveMemoryStream();
        if (header.IsCompressed)
        {
            using var gzip = new GZipStream(blocks, CompressionMode.Decompress, leaveOpen: true);
            BoundedInput.Copy(gzip, plain, _limits.MaxPayloadBytes, _ct);
        }
        else BoundedInput.Copy(blocks, plain, _limits.MaxPayloadBytes, _ct);
        plain.Position = 0;
        var settings = KdbxSettings.FromHeader(header, header.InnerRandomStreamId, _limits);
        var ps = new ProtectedStream(header.InnerRandomStreamId, header.ProtectedStreamKey!);
        new KdbxXmlReader(_db, ps, isV4: false, limits: _limits, ct: _ct).ReadFrom(plain);
        _db.Settings = settings;
    }

    // ── KDBX 4.x ────────────────────────────────────────────────────────────────
    // File: [Header][SHA256(32)][HMAC(32)][HmacBlockStream([SymmetricCipher([InnerHeader][XML])])]

    private void ReadV4(KdbxHeader header, EncryptionKey encKey, byte[] headerBytes, Stream stream)
    {
        using var fileReader = new BinaryReader(stream, System.Text.Encoding.UTF8, leaveOpen: true);
        byte[] headerHmac = BoundedInput.ReadExactly(fileReader, 32, 32);
        if (!CryptographicOperations.FixedTimeEquals(headerHmac, BlockAuthentication.Header(headerBytes, encKey.GetHmacKey())))
            throw KdbxFailure.Mark(KdbxErrorCode.Authentication, "Header HMAC verification failed.");

        using var ciphertext = ReadHmacBlocks(fileReader, encKey.GetHmacKey());
        if (stream.ReadByte() != -1) throw new InvalidDataException("Trailing KDBX 4 data.");
        var cipher = header.CreateCipher(encKey.GetKey());
        using var decryptedStream = cipher.CreateDecryptingStream(ciphertext);
        using var plainStream = new SensitiveMemoryStream();
        if (header.IsCompressed)
        {
            using var gzip = new GZipStream(decryptedStream, CompressionMode.Decompress, leaveOpen: true);
            BoundedInput.Copy(gzip, plainStream, _limits.MaxPayloadBytes, _ct);
        }
        else BoundedInput.Copy(decryptedStream, plainStream, _limits.MaxPayloadBytes, _ct);
        if (decryptedStream.ReadByte() != -1) throw new InvalidDataException("Trailing decrypted data.");
        plainStream.Position = 0;

        using var innerReader = new BinaryReader(plainStream, System.Text.Encoding.UTF8, leaveOpen: true);
        var (algo, innerKey, binaries) = ReadInnerHeader(innerReader);
        try
        {
            var settings = KdbxSettings.FromHeader(header, algo, _limits);
            var ps = new ProtectedStream(algo, innerKey);
            new KdbxXmlReader(_db, ps, isV4: true, binaries, _limits, _ct).ReadFrom(plainStream);
            _db.Settings = settings;
        }
        catch
        {
            foreach (var binary in binaries) CryptographicOperations.ZeroMemory(binary.Data);
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(innerKey); }
    }

    // ── HashedBlockStream (KDBX 3.x) ────────────────────────────────────────────
    // Block: [Index (4 LE)][SHA256 (32)][Size (4 LE)][Data]
    // Terminates when Size == 0.

    private SensitiveMemoryStream ReadHashedBlocks(BinaryReader reader)
    {
        var result = new SensitiveMemoryStream();
        try
        {
            for (uint index = 0; index < _limits.MaxBlocks; index++)
            {
                _ct.ThrowIfCancellationRequested();
                if (reader.ReadUInt32() != index) throw new InvalidDataException("Invalid KDBX 3 block index.");
                byte[] hash = BoundedInput.ReadExactly(reader, 32, 32);
                uint encodedSize = reader.ReadUInt32();
                if (encodedSize > _limits.MaxBlockBytes) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX block size limit exceeded.");
                int size = (int)encodedSize;
                if (size == 0)
                {
                    if (!hash.AsSpan().SequenceEqual(new byte[32])) throw new InvalidDataException("Invalid KDBX 3 terminator.");
                    result.Position = 0;
                    return result;
                }
                if ((long)size + result.Length > _limits.MaxPayloadBytes) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX block budget exceeded.");
                byte[] data = BoundedInput.ReadExactly(reader, size, _limits.MaxBlockBytes);
                try
                {
                    if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(data), hash))
                        throw KdbxFailure.Mark(KdbxErrorCode.Integrity, "Block hash verification failed.");
                    result.Write(data);
                }
                finally { CryptographicOperations.ZeroMemory(data); }
            }
            throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX block count limit exceeded.");
        }
        catch { result.Dispose(); throw; }
    }

    // V4: authenticate each block including the empty terminator before using its data.
    private SensitiveMemoryStream ReadHmacBlocks(BinaryReader reader, byte[] hmacKey64)
    {
        var result = new SensitiveMemoryStream();
        try
        {
            for (ulong index = 0; index < (ulong)_limits.MaxBlocks; index++)
            {
                _ct.ThrowIfCancellationRequested();
                byte[] hmac = BoundedInput.ReadExactly(reader, 32, 32);
                int size = reader.ReadInt32();
                if (size < 0 || (long)size + result.Length > _limits.MaxFileBytes)
                    throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX block budget exceeded.");
                byte[] data = BoundedInput.ReadExactly(reader, size, _limits.MaxBlockBytes);
                if (!CryptographicOperations.FixedTimeEquals(hmac, BlockAuthentication.Compute(index, data, hmacKey64)))
                    throw KdbxFailure.Mark(KdbxErrorCode.Integrity, "Block HMAC verification failed.");
                if (size == 0) { result.Position = 0; return result; }
                result.Write(data);
            }
            throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX block count limit exceeded.");
        }
        catch { result.Dispose(); throw; }
    }

    // ── Inner header (KDBX 4.x, inside the decrypted payload) ───────────────────
    // Field: [ID (1)][Length (4 LE)][Data]
    // 0x00 = EndOfHeader
    // 0x01 = InnerRandomStreamId
    // 0x02 = InnerRandomStreamKey
    // 0x03 = Binary  →  [flags (1)][data]  (flags bit0 = isProtected, ignored on read)

    private (ProtectedStreamAlgorithm algo, byte[] key, List<(bool IsProtected, byte[] Data)> binaries) ReadInnerHeader(BinaryReader reader)
    {
        ProtectedStreamAlgorithm? algo = null;
        byte[]? key = null;
        var binaries = new List<(bool IsProtected, byte[] Data)>();
        long total = 0;
        try
        {
            for (int fields = 0; fields < (long)_limits.MaxBinaries + 16; fields++)
            {
                _ct.ThrowIfCancellationRequested();
                byte id = reader.ReadByte();
                uint encodedLength = reader.ReadUInt32();
                if (encodedLength > int.MaxValue) throw new InvalidDataException("Invalid inner header length.");
                int len = (int)encodedLength;
                if (id == 0)
                {
                    if (len != 0 || algo is null || key is null) throw new InvalidDataException("Invalid inner header terminator or missing fields.");
                    return (algo.Value, key, binaries);
                }
                if (id == 1)
                {
                    if (len != 4 || algo is not null) throw new InvalidDataException("Invalid inner stream algorithm field.");
                    algo = (ProtectedStreamAlgorithm)reader.ReadUInt32();
                }
                else if (id == 2)
                {
                    if (len is < 1 or > 1024 || key is not null) throw new InvalidDataException("Invalid inner stream key field.");
                    key = BoundedInput.ReadExactly(reader, len, 1024);
                }
                else if (id == 3)
                {
                    if (len < 1 || binaries.Count >= _limits.MaxBinaries || (total += len - 1L) > _limits.MaxBinaryBytes)
                        throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX binary pool limit exceeded.");
                    byte flags = reader.ReadByte();
                    if ((flags & ~1) != 0) throw new NotSupportedException("Unsupported binary protection flags.");
                    binaries.Add(((flags & 1) != 0, BoundedInput.ReadExactly(reader, len - 1, _limits.MaxBinaryBytes)));
                }
                else throw new NotSupportedException("Unsupported KDBX inner header field.");
            }
            throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX inner header field count limit exceeded.");
        }
        catch
        {
            if (key is not null) CryptographicOperations.ZeroMemory(key);
            foreach (var binary in binaries) CryptographicOperations.ZeroMemory(binary.Data);
            throw;
        }
    }

    // ── RecordingStream ──────────────────────────────────────────────────────────
    // Wraps a stream and records every byte read through it.
    // Does NOT dispose the inner stream.

    private sealed class RecordingStream : Stream
    {

        private readonly Stream _inner;
        private readonly SensitiveMemoryStream _buffer = new();

        public RecordingStream(Stream inner) => _inner = inner;

        public byte[] GetRecordedBytes() => _buffer.ToArray();

        public override bool CanRead => _inner.CanRead;
        public override bool CanWrite => false;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = _inner.Read(buffer, offset, count);
            _buffer.Write(buffer, offset, n);
            return n;
        }

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Flush() => _inner.Flush();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing) _buffer.Dispose();
            base.Dispose(disposing); // intentionally does NOT dispose _inner
        }
    }
}
