using System;
using System.Security.Cryptography;

namespace KeePassXC.Kdbx;

internal sealed class EncryptionKey : IDisposable
{

    private readonly byte[] _key;
    private readonly byte[] _hmacKey;

    public EncryptionKey(byte[] masterSeed, DerivedKey derivedKey)
    {
        var derived = derivedKey.GetRawKey();

        // KDBX3 inserts the legacy challenge digest; KDBX4 includes it before KDF.
        var challenge = derivedKey.LegacyChallenge;
        var buf = new byte[masterSeed.Length + challenge.Length + derived.Length];
        masterSeed.CopyTo(buf, 0);
        challenge.CopyTo(buf.AsSpan(masterSeed.Length));
        derived.CopyTo(buf, masterSeed.Length + challenge.Length);
        try { _key = SHA256.HashData(buf); }
        finally { CryptographicOperations.ZeroMemory(buf); }

        // SHA512(masterSeed ∥ derivedKey ∥ 0x01)  — KDBX 4
        var bufHmac = new byte[masterSeed.Length + derived.Length + 1];
        masterSeed.CopyTo(bufHmac, 0);
        derived.CopyTo(bufHmac, masterSeed.Length);
        bufHmac[^1] = 0x01;
        try { _hmacKey = SHA512.HashData(bufHmac); }
        catch { CryptographicOperations.ZeroMemory(_key); throw; }
        finally { CryptographicOperations.ZeroMemory(bufHmac); }
    }

    // 32-byte key used to encrypt/decrypt the payload (AES-CBC, ChaCha20, Twofish)
    public byte[] GetKey() => _key;

    // 64-byte key used for HMAC-SHA512 block integrity (KDBX 4 only)
    public byte[] GetHmacKey() => _hmacKey;

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_key);
        CryptographicOperations.ZeroMemory(_hmacKey);
    }
}
