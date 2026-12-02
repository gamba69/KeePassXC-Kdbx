using System;
using System.Security.Cryptography;

namespace KeePassXC.Kdbx;

/// <summary>
/// Configures the format and cryptographic algorithms used when saving a KDBX database.
/// </summary>
public class KdbxSettings
{

    /// <summary>
    /// Initializes settings with KDBX 4, ChaCha20, compression, and Argon2id defaults.
    /// </summary>
    public KdbxSettings() { }

    /// <summary>
    /// Gets or sets the KDBX format generation.
    /// </summary>
    public KdbxFormat Format { get; set; } = KdbxFormat.Kdbx4;

    /// <summary>
    /// Gets or sets the database content cipher.
    /// </summary>
    public CipherAlgorithm Cipher { get; set; } = CipherAlgorithm.ChaCha20;

    /// <summary>
    /// Gets or sets a value indicating whether database content is compressed.
    /// </summary>
    public bool IsCompressed { get; set; } = true;

    /// <summary>
    /// Gets or sets the cipher used for protected XML values.
    /// </summary>
    /// <remarks>KDBX 4.x stores the selected algorithm in its inner header.</remarks>
    public ProtectedStreamAlgorithm InnerStreamAlgorithm { get; set; } = ProtectedStreamAlgorithm.ChaCha20;

    /// <summary>
    /// Gets or sets the key derivation function.
    /// </summary>
    /// <remarks>KDBX 3.x requires an <see cref="AesKdf"/> instance.</remarks>
    public IKdf Kdf { get; set; } = DefaultArgon2id();

    /// <summary>Gets or sets the wire-version selection policy. Preserve is the default.</summary>
    public KdbxSaveVersionMode SaveVersionMode { get; set; }

    /// <summary>Gets or sets the exact output version for Explicit mode.</summary>
    public KdbxVersion? TargetVersion { get; set; }

    /// <summary>Gets or sets the compatibility policy. Strict is the default.</summary>
    public KdbxCompatibilityPolicy CompatibilityPolicy { get; set; }

    /// <summary>Gets the explicitly registered trusted extension compatibility declarations.</summary>
    public List<IKdbxExtensionHandler> ExtensionHandlers { get; } = [];

    private byte[]? _publicCustomData;

    /// <summary>Gets or sets a defensive copy of the encoded public header Variant Dictionary (KDBX 4 only).
    /// This data is authenticated but NOT encrypted. Never store secrets here.</summary>
    public byte[]? PublicCustomData
    {
        get => _publicCustomData?.ToArray();
        set
        {
            if (value is not null)
            {
                if (value.Length > 4 * 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(value));
                _ = VariantMap.Read(value);
            }
            _publicCustomData = value?.ToArray();
        }
    }

    private byte[]? _legacyHeaderComment;

    /// <summary>Gets or sets the opaque KDBX 3 header comment. This field is not encrypted.</summary>
    public byte[]? LegacyHeaderComment
    {
        get => _legacyHeaderComment?.ToArray();
        set
        {
            if (value is { Length: > ushort.MaxValue }) throw new ArgumentOutOfRangeException(nameof(value));
            _legacyHeaderComment = value?.ToArray();
        }
    }

    internal bool HasLegacyHeaderComment => _legacyHeaderComment is not null;
    internal bool HasPublicCustomData => _publicCustomData is not null;
    internal bool HasUnsupportedHeaderContent { get; private set; }

    // ── Internal helpers ──────────────────────────────────────────────────────

    internal static KdbxSettings FromHeader(IHeader header, ProtectedStreamAlgorithm innerAlgo, KdbxResourceLimits? limits = null) =>
        new()
        {
            Format = header.IsVersion4 ? KdbxFormat.Kdbx4 : KdbxFormat.Kdbx3,
            Cipher = SymmetricCipher.FromUuid(header.CipherId),
            IsCompressed = header.IsCompressed,
            InnerStreamAlgorithm = innerAlgo,
            Kdf = header.CreateKdf(limits),
            PublicCustomData = (header as KdbxHeader)?.PublicCustomData,
            LegacyHeaderComment = (header as KdbxHeader)?.LegacyComment,
            HasUnsupportedHeaderContent = (header as KdbxHeader)?.HasUnsupportedContent == true,
        };

    // Validates the settings and builds a fresh KdbxHeader (new random MasterSeed, IV, etc.).
    // Throws InvalidOperationException if the configuration is invalid (e.g. Argon2 with V3).
    internal KdbxHeader ToHeader(KdbxResourceLimits? limits = null, KdbxVersion? target = null)
    {
        target ??= KdbxFormatCapabilities.ForGeneration(Format);
        if (!KdbxFormatCapabilities.CanWrite(target)) throw new NotSupportedException("Unsupported output version.");
        if (target.Major == 4)
        {
            if (HasLegacyHeaderComment) throw new KdbxException(KdbxErrorCode.DataLossRisk);
            return KdbxHeader.CreateNewV4(Cipher, Kdf, IsCompressed, limits, target, _publicCustomData);
        }
        if (HasPublicCustomData) throw new KdbxException(KdbxErrorCode.DataLossRisk);

        if (Kdf is not AesKdf aesKdf)
            throw new InvalidOperationException(
                "KDBX 3.x only supports AES-KDF. Set Kdf to an AesKdf instance.");

        return KdbxHeader.CreateNewV3(Cipher, InnerStreamAlgorithm, aesKdf.Rounds, IsCompressed, _legacyHeaderComment);
    }

    internal static Argon2Kdf DefaultArgon2id() => new(
        salt: RandomNumberGenerator.GetBytes(32),
        parallelism: 2,
        memoryKib: 64 * 1024,
        iterations: 2,
        type: Argon2Type.Id
    );
}
