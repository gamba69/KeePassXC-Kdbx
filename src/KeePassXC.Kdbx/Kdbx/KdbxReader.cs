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
            using var derived = DerivedKey.Derive(_db.Key, kdf, _ct, _db.ReportProgress, header.IsVersion4 ? null : header.MasterSeed);
            _ct.ThrowIfCancellationRequested();
            _db.ReportProgress(KdbxOperationStage.ReadPayload, 0);
            using var encKey = new EncryptionKey(header.MasterSeed, derived);
            if (header.IsVersion4) ReadV4(header, encKey, headerBytes, stream);
            else ReadV3(header, encKey, stream, SHA256.HashData(headerBytes));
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

    private void ReadV3(KdbxHeader header, EncryptionKey encKey, Stream stream, byte[] headerHash)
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

        using var blocks = new BlockReadStream(decrypted, null, _limits, _ct);
        using var gzip = header.IsCompressed ? new GZipStream(blocks, CompressionMode.Decompress, leaveOpen: true) : null;
        using var plain = new BudgetReadStream(gzip is null ? blocks : gzip, _limits.MaxPayloadBytes, _ct,
            bytes => _db.ReportProgress(KdbxOperationStage.ReadPayload, bytes));
        var settings = KdbxSettings.FromHeader(header, header.InnerRandomStreamId, _limits);
        var ps = new ProtectedStream(header.InnerRandomStreamId, header.ProtectedStreamKey!);
        new KdbxXmlReader(_db, ps, isV4: false, limits: _limits, ct: _ct, expectedHeaderHash: headerHash).ReadFrom(plain, blocks.RequireEnd);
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

        using var ciphertext = new BlockReadStream(stream, encKey.GetHmacKey(), _limits, _ct);
        var cipher = header.CreateCipher(encKey.GetKey());
        using var decryptedStream = cipher.CreateDecryptingStream(ciphertext);
        using var gzip = header.IsCompressed ? new GZipStream(decryptedStream, CompressionMode.Decompress, leaveOpen: true) : null;
        using var plainStream = new BudgetReadStream(gzip is null ? decryptedStream : gzip, _limits.MaxPayloadBytes, _ct,
            bytes => _db.ReportProgress(KdbxOperationStage.ReadPayload, bytes));

        using var innerReader = new BinaryReader(plainStream, System.Text.Encoding.UTF8, leaveOpen: true);
        var (algo, innerKey, binaries) = ReadInnerHeader(innerReader);
        try
        {
            var settings = KdbxSettings.FromHeader(header, algo, _limits);
            var ps = new ProtectedStream(algo, innerKey);
            new KdbxXmlReader(_db, ps, isV4: true, binaries, _limits, _ct).ReadFrom(plainStream, () =>
            {
                if (decryptedStream.ReadByte() != -1) throw new InvalidDataException("Trailing decrypted data.");
                ciphertext.RequireEnd();
            });
            _db.Settings = settings;
        }
        catch
        {
            foreach (var binary in binaries) CryptographicOperations.ZeroMemory(binary.Data);
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(innerKey); }
    }

    // ── Inner header (KDBX 4.x, inside the decrypted payload) ───────────────────
    // Field: [ID (1)][Length (4 LE)][Data]
    // 0x00 = EndOfHeader
    // 0x01 = InnerRandomStreamId
    // 0x02 = InnerRandomStreamKey
    // 0x03 = Binary  →  [flags (1)][data]  (flags bit0 = isProtected, ignored on read)

    internal (ProtectedStreamAlgorithm algo, byte[] key, List<(bool IsProtected, byte[] Data)> binaries) ReadInnerHeader(BinaryReader reader)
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
                    if (algo is not (ProtectedStreamAlgorithm.Salsa20 or ProtectedStreamAlgorithm.ChaCha20))
                        throw new NotSupportedException("Unsupported inner stream algorithm.");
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
