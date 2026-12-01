namespace KeePassXC.Kdbx;

internal sealed class DerivedKey : IDisposable
{

    private readonly byte[] _key;

    private DerivedKey(byte[] key) => _key = key;

    public static DerivedKey Derive(CompositeKey compositeKey, IKdf kdf)
    {
        byte[] raw = compositeKey.GetRawKey();
        try { return new(kdf.Transform(raw)); }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(raw); }
    }

    public void Dispose() => System.Security.Cryptography.CryptographicOperations.ZeroMemory(_key);

    public byte[] GetRawKey() => _key;
}
