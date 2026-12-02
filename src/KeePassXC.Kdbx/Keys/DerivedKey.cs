namespace KeePassXC.Kdbx;

internal sealed class DerivedKey : IDisposable
{

    private readonly byte[] _key;

    private readonly byte[] _legacyChallenge;

    private DerivedKey(byte[] key, byte[] legacyChallenge)
    {
        _key = key;
        _legacyChallenge = legacyChallenge;
    }

    internal ReadOnlySpan<byte> LegacyChallenge => _legacyChallenge;

    public static DerivedKey Derive(CompositeKey compositeKey, IKdf kdf, CancellationToken ct = default,
        Action<KdbxOperationStage, long>? progress = null, byte[]? legacyMasterSeed = null)
    {
        ct.ThrowIfCancellationRequested();
        progress?.Invoke(KdbxOperationStage.WaitForKdf, 0);
        using var lease = ResourceAdmission.EnterKdf(kdf, ct);
        progress?.Invoke(KdbxOperationStage.DeriveKey, 0);
        ct.ThrowIfCancellationRequested();
        byte[]? raw = null;
        byte[]? challenge = null;
        byte[]? result = null;
        try
        {
            var seed = legacyMasterSeed ?? (kdf switch
            {
                AesKdf aes => aes.Seed,
                Argon2Kdf argon => argon.Salt,
                _ => Array.Empty<byte>()
            });
            challenge = compositeKey.GetChallengeHash(seed, ct);
            raw = legacyMasterSeed is null ? compositeKey.GetRawKey(challenge) : compositeKey.GetRawKey();
            result = kdf switch
            {
                AesKdf aes => aes.TransformCore(raw, ct),
                Argon2Kdf argon => argon.TransformCore(raw),
                _ => kdf.Transform(raw)
            };
            if (result is null || result.Length != 32) throw new KdbxException(KdbxErrorCode.Credential);
            if (ReferenceEquals(result, raw)) result = result.ToArray();
            // BouncyCastle Argon2 does not support cooperative cancellation. Keep the
            // slot until it really returns, then discard the key if cancellation won.
            ct.ThrowIfCancellationRequested();
            var derived = new DerivedKey(result, legacyMasterSeed is null ? [] : challenge);
            if (legacyMasterSeed is not null) challenge = null;
            result = null;
            return derived;
        }
        finally
        {
            if (raw is not null) System.Security.Cryptography.CryptographicOperations.ZeroMemory(raw);
            if (challenge is not null) System.Security.Cryptography.CryptographicOperations.ZeroMemory(challenge);
            if (result is not null) System.Security.Cryptography.CryptographicOperations.ZeroMemory(result);
        }
    }

    public void Dispose()
    {
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(_key);
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(_legacyChallenge);
    }

    public byte[] GetRawKey() => _key;
}
