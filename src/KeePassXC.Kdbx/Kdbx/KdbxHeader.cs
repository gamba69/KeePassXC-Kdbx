using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace KeePassXC.Kdbx;

internal class KdbxHeader : IHeader
{

    public static readonly Signature ValidSignature = new(0x9AA2D903, 0xB54BFB67);

    private enum FieldId : byte
    {
        EndOfHeader = 0x00,
        Comment = 0x01,
        CipherId = 0x02,
        CompressionFlags = 0x03,
        MasterSeed = 0x04,
        TransformSeed = 0x05,
        TransformRounds = 0x06,
        EncryptionIV = 0x07,
        ProtectedStreamKey = 0x08,
        StreamStartBytes = 0x09,
        InnerRandomStreamId = 0x0A,
        KdfParameters = 0x0B,
        PublicCustomData = 0x0C,
    }

    public Signature Signature { get; private set; } = new();
    public KdbxVersion Version { get; private set; } = new();
    public bool IsVersion4 => Version.Major == 4;
    internal bool HasUnsupportedContent { get; private set; }

    public Guid CipherId { get; private set; }
    public bool IsCompressed { get; private set; }
    public byte[] MasterSeed { get; private set; } = [];
    public byte[] EncryptionIV { get; private set; } = [];

    // KDBX 3.x fields (also used by AES-KDF in 4.x via KdfParameters)
    public byte[]? TransformSeed { get; private set; }
    public ulong TransformRounds { get; private set; }

    // KDBX 3.x inner stream (replaced by inner header in 4.x)
    public byte[]? ProtectedStreamKey { get; private set; }
    public byte[]? StreamStartBytes { get; private set; }
    public ProtectedStreamAlgorithm InnerRandomStreamId { get; private set; }

    // KDBX 4.x
    public VariantMap? KdfParameters { get; private set; }
    internal byte[]? PublicCustomData { get; private set; }
    internal byte[]? LegacyComment { get; private set; }

    private KdbxHeader() { }

    // ── Factories ─────────────────────────────────────────────────────────────

    internal static KdbxHeader CreateNewV3(CipherAlgorithm cipher, ProtectedStreamAlgorithm algo, ulong rounds, bool compress, byte[]? legacyComment = null)
    {
        var h = new KdbxHeader();
        h.Signature = ValidSignature;
        h.Version = new(3, 1);
        h.LegacyComment = legacyComment?.ToArray();
        h.CipherId = SymmetricCipher.UuidFromAlgorithm(cipher);
        h.IsCompressed = compress;
        h.MasterSeed = RandomBytes(32);
        h.EncryptionIV = RandomBytes(ProtectedStream.GetIvSize(cipher));
        h.TransformSeed = RandomBytes(32);
        h.TransformRounds = rounds;
        h.StreamStartBytes = RandomBytes(32);
        h.InnerRandomStreamId = algo;
        h.ProtectedStreamKey = RandomBytes(32);
        return h;
    }

    internal static KdbxHeader CreateNewV4(CipherAlgorithm cipher, IKdf? kdf, bool compress, KdbxResourceLimits? limits = null, KdbxVersion? version = null, byte[]? publicCustomData = null)
    {
        limits ??= new KdbxResourceLimits();
        var h = new KdbxHeader();
        h.Signature = ValidSignature;
        h.Version = version ?? KdbxFormatCapabilities.Latest;
        if (!KdbxFormatCapabilities.SupportsV4Features(h.Version)) throw new NotSupportedException("Unsupported KDBX 4 output version.");
        h.PublicCustomData = publicCustomData?.ToArray();
        h.CipherId = SymmetricCipher.UuidFromAlgorithm(cipher);
        h.IsCompressed = compress;
        h.MasterSeed = RandomBytes(32);
        h.EncryptionIV = RandomBytes(ProtectedStream.GetIvSize(cipher));
        h.KdfParameters = kdf switch
        {
            AesKdf aesKdf => new AesKdf(RandomBytes(32), aesKdf.Rounds, limits).Parameters(),
            Argon2Kdf argon2Kdf => new Argon2Kdf(RandomBytes(32), argon2Kdf.Parallelism, argon2Kdf.MemoryKib, argon2Kdf.Iterations, argon2Kdf.Type, argon2Kdf.Version, limits).Parameters(),
            null => new VariantMap(new Dictionary<string, object>
            {
                ["$UUID"] = GuidRfc4122.ToBytes(Argon2Kdf.Argon2idUuid),
                ["S"] = RandomBytes(32),
                ["P"] = (uint)2,
                ["M"] = (ulong)(64 * 1024 * 1024),
                ["I"] = (ulong)2,
                ["V"] = (uint)0x13,
            }),
            _ => throw new NotSupportedException($"Unsupported KDF type: {kdf.GetType().Name}"),
        };
        return h;
    }

    public static KdbxHeader CreateNew(
        bool v4 = true,
        CipherAlgorithm cipher = CipherAlgorithm.ChaCha20,
        bool compress = true,
        ProtectedStreamAlgorithm innerAlgo = ProtectedStreamAlgorithm.ChaCha20)
    {

        return v4
            ? CreateNewV4(cipher, kdf: null, compress)
            : CreateNewV3(cipher, innerAlgo, rounds: 6000, compress);
    }

    // ── Deserialization ───────────────────────────────────────────────────────

    public static KdbxHeader Read(BinaryReader reader)
    {
        var h = new KdbxHeader();
        try { return ReadCore(reader, h); }
        catch { h.ClearLegacyMaterial(); throw; }
    }

    private static KdbxHeader ReadCore(BinaryReader reader, KdbxHeader h)
    {
        h.Signature = Signature.Read(reader);
        if (h.Signature != ValidSignature)
            throw new FormatException("Invalid KDBX file signatures.");

        h.Version = KdbxVersion.Read(reader);
        if (!KdbxFormatCapabilities.CanRead(h.Version))
            throw new NotSupportedException($"Unsupported KDBX version: {h.Version}");

        bool v4 = h.Version.Major == 4;
        long total = 12;
        var fields = new HashSet<FieldId>();
        while (true)
        {
            var fieldId = (FieldId)reader.ReadByte();
            uint length = v4 ? reader.ReadUInt32() : reader.ReadUInt16();
            total += (v4 ? 5L : 3L) + length;
            if (length > 4 * 1024 * 1024 || total > 16 * 1024 * 1024)
                throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX outer header exceeds the supported size limit.");
            if (!fields.Add(fieldId)) throw new InvalidDataException("Duplicate KDBX header field.");
            byte[] data = BoundedInput.ReadExactly(reader, (int)length, 4 * 1024 * 1024);

            int expected = fieldId switch
            {
                FieldId.CipherId => 16,
                FieldId.CompressionFlags or FieldId.InnerRandomStreamId => 4,
                FieldId.MasterSeed or FieldId.TransformSeed or FieldId.StreamStartBytes => 32,
                FieldId.TransformRounds => 8,
                _ => -1
            };
            if (expected >= 0 && data.Length != expected)
                throw new InvalidDataException("Invalid KDBX header field size.");
            if (fieldId == FieldId.CompressionFlags && BinaryPrimitives.ReadUInt32LittleEndian(data) > 1)
                throw new NotSupportedException("Unsupported compression algorithm.");
            switch (fieldId)
            {
                case FieldId.EndOfHeader:
                    if (!data.AsSpan().SequenceEqual(new byte[] { 13, 10, 13, 10 }))
                        throw new InvalidDataException("Invalid outer header terminator.");
                    h.Validate(fields);
                    if (!KdbxFormatCapabilities.CanWrite(h.Version) || (v4 && fields.Any(f => f is FieldId.TransformSeed or FieldId.TransformRounds or FieldId.ProtectedStreamKey or FieldId.StreamStartBytes or FieldId.InnerRandomStreamId)) ||
                        (!v4 && fields.Contains(FieldId.KdfParameters))) h.HasUnsupportedContent = true;
                    return h;
                case FieldId.Comment when !v4: h.LegacyComment = data; break;
                case FieldId.CipherId: h.CipherId = GuidRfc4122.FromBytes(data); break;
                case FieldId.CompressionFlags: h.IsCompressed = BinaryPrimitives.ReadUInt32LittleEndian(data) != 0; break;
                case FieldId.MasterSeed: h.MasterSeed = data; break;
                case FieldId.TransformSeed: h.TransformSeed = data; break;
                case FieldId.TransformRounds: h.TransformRounds = BinaryPrimitives.ReadUInt64LittleEndian(data); break;
                case FieldId.EncryptionIV: h.EncryptionIV = data; break;
                case FieldId.ProtectedStreamKey: h.ProtectedStreamKey = data; break;
                case FieldId.StreamStartBytes: h.StreamStartBytes = data; break;
                case FieldId.InnerRandomStreamId: h.InnerRandomStreamId = (ProtectedStreamAlgorithm)BinaryPrimitives.ReadUInt32LittleEndian(data); break;
                case FieldId.KdfParameters:
                    h.KdfParameters = VariantMap.Read(data);
                    if (h.KdfParameters.Version != 0x0100) h.HasUnsupportedContent = true;
                    break;
                case FieldId.PublicCustomData when v4:
                    _ = VariantMap.Read(data);
                    h.PublicCustomData = data;
                    break;
                default: h.HasUnsupportedContent = true; break; // unknown, comment or public custom data
            }
        }
    }

    private void Validate(HashSet<FieldId> fields)
    {
        if (!fields.Contains(FieldId.CipherId) || !fields.Contains(FieldId.CompressionFlags) ||
            MasterSeed.Length != 32 || EncryptionIV.Length != ProtectedStream.GetIvSize(SymmetricCipher.FromUuid(CipherId)))
            throw new InvalidDataException("Missing or invalid required KDBX header field.");
        if (IsVersion4 ? KdfParameters is null :
            TransformSeed is null || !fields.Contains(FieldId.TransformRounds) || StreamStartBytes is null ||
            ProtectedStreamKey is not { Length: > 0 } || !fields.Contains(FieldId.InnerRandomStreamId))
            throw new InvalidDataException("Missing required KDBX cryptographic parameter.");
        // Reject an unsupported legacy stream before expensive key derivation or hardware access.
        if (!IsVersion4 && InnerRandomStreamId is not (ProtectedStreamAlgorithm.Salsa20 or ProtectedStreamAlgorithm.ChaCha20))
            throw new NotSupportedException("Unsupported inner stream algorithm.");
    }

    // ── IHeader ───────────────────────────────────────────────────────────────

    public IKdf CreateKdf(KdbxResourceLimits? limits = null)
    {
        limits ??= new KdbxResourceLimits();
        if (!IsVersion4)
        {
            if (TransformSeed == null)
                throw new InvalidOperationException("TransformSeed missing from header.");
            if (TransformRounds > limits.MaxAesRounds) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "AES-KDF work limit exceeded.");
            return new AesKdf(TransformSeed, TransformRounds, limits);
        }

        if (KdfParameters == null || !KdfParameters.TryGetValue("$UUID", out var uuidBytes))
            throw new InvalidOperationException("KdfParameters missing or has no $UUID.");

        var kdfId = GuidRfc4122.FromBytes((byte[])uuidBytes!);

        if (kdfId == Argon2Kdf.Argon2dUuid || kdfId == Argon2Kdf.Argon2idUuid)
        {
            var salt = (byte[])KdfParameters["S"];
            var lanes = (uint)KdfParameters["P"];
            var passes = (ulong)KdfParameters["I"];
            var memoryBytes = (ulong)KdfParameters["M"];
            if (memoryBytes % 1024 != 0) throw new InvalidDataException("Invalid Argon2 memory alignment.");
            if (memoryBytes / 1024 > (ulong)limits.MaxArgon2MemoryKib || passes > (ulong)limits.MaxArgon2Iterations ||
                lanes > (uint)limits.MaxArgon2Parallelism)
                throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "Argon2 work limit exceeded.");
            var memoryKib = checked((int)(memoryBytes / 1024));
            var iterations = checked((int)passes);
            var parallelism = checked((int)lanes);
            if ((long)memoryKib * iterations > limits.MaxArgon2Work)
                throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "Argon2 work limit exceeded.");
            if (KdfParameters.HasOtherKeys("$UUID", "S", "P", "M", "I", "V")) HasUnsupportedContent = true;
            uint version = (uint)KdfParameters["V"];
            if (version is not (0x10 or 0x13))
                throw new NotSupportedException("Unsupported Argon2 version.");
            if (KdfParameters.TryGetValue("K", out _) || KdfParameters.TryGetValue("A", out _))
                throw new NotSupportedException("Argon2 secret and associated data are not supported.");
            var type = kdfId == Argon2Kdf.Argon2idUuid ? Argon2Type.Id : Argon2Type.D;
            return new Argon2Kdf(salt, parallelism, memoryKib, iterations, type, version, limits);
        }

        if (kdfId == AesKdf.UuidKdbx3 || kdfId == AesKdf.UuidKdbx4)
        {
            var seed = (byte[])KdfParameters["S"];
            var rounds = (ulong)KdfParameters["R"];
            if (rounds > limits.MaxAesRounds) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "AES-KDF work limit exceeded.");
            if (KdfParameters.HasOtherKeys("$UUID", "S", "R")) HasUnsupportedContent = true;
            return new AesKdf(seed, rounds, limits);
        }

        throw new NotSupportedException($"Unknown KDF UUID: {kdfId}");
    }

    public SymmetricCipher CreateCipher(byte[] key)
        => new SymmetricCipher(SymmetricCipher.FromUuid(CipherId), key, EncryptionIV);

    public ProtectedStreamAlgorithm InnerStreamAlgorithm
        => IsVersion4 ? ProtectedStreamAlgorithm.ChaCha20 : InnerRandomStreamId;

    // Updates the V3 outer-header inner-stream fields to match the ProtectedStream
    // that will be used for the XML payload. Must be called before Write() when
    // reusing an existing header with a freshly generated ProtectedStream.
    public void SetInnerStream(ProtectedStreamAlgorithm algorithm, byte[] key)
    {
        InnerRandomStreamId = algorithm;
        if (ProtectedStreamKey is { } previous && !ReferenceEquals(previous, key))
            CryptographicOperations.ZeroMemory(previous);
        ProtectedStreamKey = key;
    }

    internal void ClearLegacyMaterial()
    {
        if (ProtectedStreamKey is { } key) CryptographicOperations.ZeroMemory(key);
        if (StreamStartBytes is { } start) CryptographicOperations.ZeroMemory(start);
    }

    // ── Serialization ─────────────────────────────────────────────────────────

    public void Write(BinaryWriter writer)
    {
        bool v4 = IsVersion4;

        Signature.Write(writer);
        Version.Write(writer);

        if (!v4 && LegacyComment is { } comment) WriteField(writer, FieldId.Comment, comment, v4);
        WriteField(writer, FieldId.CipherId, GuidRfc4122.ToBytes(CipherId), v4);
        WriteField(writer, FieldId.CompressionFlags, GetUInt32LE(IsCompressed ? 1u : 0u), v4);
        WriteField(writer, FieldId.MasterSeed, MasterSeed, v4);

        if (!v4)
        {
            WriteField(writer, FieldId.TransformSeed, TransformSeed!, v4);
            WriteField(writer, FieldId.TransformRounds, GetUInt64LE(TransformRounds), v4);
            WriteField(writer, FieldId.EncryptionIV, EncryptionIV, v4);
            WriteField(writer, FieldId.ProtectedStreamKey, ProtectedStreamKey!, v4);
            WriteField(writer, FieldId.StreamStartBytes, StreamStartBytes!, v4);
            WriteField(writer, FieldId.InnerRandomStreamId, GetUInt32LE((uint)InnerRandomStreamId), v4);
        }
        else
        {
            WriteField(writer, FieldId.EncryptionIV, EncryptionIV, v4);
            WriteField(writer, FieldId.KdfParameters, KdfParameters!.Serialize(), v4);
            if (PublicCustomData is { } data) WriteField(writer, FieldId.PublicCustomData, data, v4);
        }

        WriteField(writer, FieldId.EndOfHeader, [0x0D, 0x0A, 0x0D, 0x0A], v4);
    }

    public void Write(Stream stream)
    {
        using var writer = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true);
        Write(writer);
    }

    // ── Private helpers ───────────────────────────────────────────────────────

    private static void WriteField(BinaryWriter w, FieldId id, byte[] data, bool v4)
    {
        if (!v4 && data.Length > ushort.MaxValue) throw new InvalidDataException("KDBX 3 header field is too large.");
        w.Write((byte)id);
        if (v4) w.Write((uint)data.Length);
        else w.Write((ushort)data.Length);
        w.Write(data);
    }

    private static byte[] GetUInt32LE(uint value)
    {
        var b = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(b, value);
        return b;
    }

    private static byte[] GetUInt64LE(ulong value)
    {
        var b = new byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(b, value);
        return b;
    }

    private static byte[] RandomBytes(int count)
    {
        var b = new byte[count];
        RandomNumberGenerator.Fill(b);
        return b;
    }
}
