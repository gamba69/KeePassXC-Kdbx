using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace KeePassXC.Kdbx;

/// <summary>
/// Implements the AES-based key derivation function used by KDBX.
/// </summary>
public class AesKdf : IKdf
{

    // Standard AES-KDF identifier used in KDBX 4 variant dictionaries.
    internal static readonly Guid UuidKdbx3 = new("c9d9f39a-628a-4460-bf74-0d08c18a4fea");
    // Legacy KeePassXC alternate identifier accepted on read only.
    internal static readonly Guid UuidKdbx4 = new("7c02bb82-79a7-4ac0-927d-114a00648238");

    private readonly byte[] _seed;

    /// <summary>Gets a defensive copy of the KDF seed.</summary>
    public byte[] Seed => _seed.ToArray();

    /// <summary>
    /// Gets the number of AES transformation rounds.
    /// </summary>
    public ulong Rounds { get; }

    /// <summary>
    /// Initializes an AES key derivation function.
    /// </summary>
    /// <param name="seed">The AES key used to transform the composite key.</param>
    /// <param name="rounds">The number of transformation rounds.</param>
    public AesKdf(byte[] seed, ulong rounds)
        : this(seed, rounds, new KdbxResourceLimits()) { }

    /// <summary>Creates a KDF with explicit resource limits.</summary>
    public AesKdf(byte[] seed, ulong rounds, KdbxResourceLimits limits)
    {
        ArgumentNullException.ThrowIfNull(limits);
        limits = limits.Snapshot();
        ArgumentNullException.ThrowIfNull(seed);
        if (seed.Length != 32) throw new ArgumentException("AES-KDF seed must be 32 bytes.", nameof(seed));
        if (rounds > limits.MaxAesRounds) throw new ArgumentOutOfRangeException(nameof(rounds));
        _seed = seed.ToArray();
        Rounds = rounds;
    }

    // DerivedKey = SHA256(ECB(left, seed, rounds) ∥ ECB(right, seed, rounds))
    // where left = rawKey[0..16], right = rawKey[16..32]
    /// <inheritdoc/>
    public byte[] Transform(byte[] rawKey) => Transform(rawKey, CancellationToken.None);

    /// <summary>Transforms the key with cancellable admission and computation.</summary>
    public byte[] Transform(byte[] rawKey, CancellationToken ct)
    {
        using var lease = ResourceAdmission.EnterKdf(this, ct);
        return TransformCore(rawKey, ct);
    }

    internal byte[] TransformCore(byte[] rawKey, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(rawKey);
        if (rawKey.Length != 32) throw new ArgumentException("AES-KDF input must be 32 bytes.", nameof(rawKey));
        using var aes = Aes.Create();
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        aes.Key = _seed;

        var left = rawKey[..16];
        var right = rawKey[16..];
        var leftBuf = new byte[16];
        var rightBuf = new byte[16];

        var combined = new byte[32];
        try
        {
            using var encryptor = aes.CreateEncryptor();
            for (ulong i = 0; i < Rounds; i++)
            {
                if ((i & 1023UL) == 0) ct.ThrowIfCancellationRequested();
                encryptor.TransformBlock(left, 0, 16, leftBuf, 0);
                encryptor.TransformBlock(right, 0, 16, rightBuf, 0);
                (left, leftBuf) = (leftBuf, left);
                (right, rightBuf) = (rightBuf, right);
            }
            ct.ThrowIfCancellationRequested();
            left.CopyTo(combined, 0);
            right.CopyTo(combined, 16);
            return SHA256.HashData(combined);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(combined);
            CryptographicOperations.ZeroMemory(left);
            CryptographicOperations.ZeroMemory(right);
            CryptographicOperations.ZeroMemory(leftBuf);
            CryptographicOperations.ZeroMemory(rightBuf);
        }
    }

    internal VariantMap Parameters() => new(new Dictionary<string, object>
    {
        ["$UUID"] = GuidRfc4122.ToBytes(UuidKdbx3),
        ["S"] = Seed,
        ["R"] = Rounds,
    });
}
