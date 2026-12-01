namespace KeePassXC.Kdbx;

internal sealed class DerivedKey : IDisposable
{

    private readonly byte[] _key;

    private DerivedKey(byte[] key) => _key = key;

    // At most one library database KDF is active per process. Waiting is cancellable.
    private static readonly SemaphoreSlim Gate = new(1, 1);
    [ThreadStatic] private static bool _inKdf;

    public static DerivedKey Derive(CompositeKey compositeKey, IKdf kdf, CancellationToken ct = default,
        Action<KdbxOperationStage, long>? progress = null)
    {
        if (_inKdf) throw new KdbxException(KdbxErrorCode.Conflict);
        ct.ThrowIfCancellationRequested();
        progress?.Invoke(KdbxOperationStage.WaitForKdf, 0);
        Gate.Wait(ct);
        _inKdf = true;
        try
        {
            progress?.Invoke(KdbxOperationStage.DeriveKey, 0);
            ct.ThrowIfCancellationRequested();
            byte[] raw = compositeKey.GetRawKey();
            byte[]? result = null;
            try
            {
                result = kdf is AesKdf aes ? aes.Transform(raw, ct) : kdf.Transform(raw);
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
        finally { _inKdf = false; Gate.Release(); }
    }

    public void Dispose() => System.Security.Cryptography.CryptographicOperations.ZeroMemory(_key);

    public byte[] GetRawKey() => _key;
}
