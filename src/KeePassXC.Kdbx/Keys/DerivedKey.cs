namespace KeePassXC.Kdbx;

internal sealed class DerivedKey : IDisposable
{

    private readonly byte[] _key;

    private DerivedKey(byte[] key) => _key = key;

    public static DerivedKey Derive(CompositeKey compositeKey, IKdf kdf, CancellationToken ct = default,
        Action<KdbxOperationStage, long>? progress = null)
    {
        ct.ThrowIfCancellationRequested();
        progress?.Invoke(KdbxOperationStage.WaitForKdf, 0);
        using var lease = ResourceAdmission.EnterKdf(kdf, ct);
        progress?.Invoke(KdbxOperationStage.DeriveKey, 0);
        ct.ThrowIfCancellationRequested();
        byte[] raw = compositeKey.GetRawKey();
        byte[]? result = null;
        try
        {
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
            var derived = new DerivedKey(result);
            result = null;
            return derived;
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(raw);
            if (result is not null) System.Security.Cryptography.CryptographicOperations.ZeroMemory(result);
        }
    }

    public void Dispose() => System.Security.Cryptography.CryptographicOperations.ZeroMemory(_key);

    public byte[] GetRawKey() => _key;
}
