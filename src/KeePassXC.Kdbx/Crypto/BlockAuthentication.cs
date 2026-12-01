using System.Buffers.Binary;
using System.Security.Cryptography;

namespace KeePassXC.Kdbx;

internal static class BlockAuthentication
{
    internal static byte[] DeriveKey(ulong index, byte[] hmacKey)
    {
        if (hmacKey.Length != 64) throw new ArgumentException("Invalid KDBX HMAC key length.", nameof(hmacKey));
        Span<byte> input = stackalloc byte[72];
        BinaryPrimitives.WriteUInt64LittleEndian(input, index);
        hmacKey.AsSpan().CopyTo(input[8..]);
        try { return SHA512.HashData(input); }
        finally { CryptographicOperations.ZeroMemory(input); }
    }

    internal static byte[] Compute(ulong index, ReadOnlySpan<byte> data, byte[] hmacKey)
    {
        byte[] key = DeriveKey(index, hmacKey);
        try
        {
            Span<byte> prefix = stackalloc byte[12];
            BinaryPrimitives.WriteUInt64LittleEndian(prefix, index);
            BinaryPrimitives.WriteInt32LittleEndian(prefix[8..], data.Length);
            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
            hmac.AppendData(prefix);
            hmac.AppendData(data);
            return hmac.GetHashAndReset();
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    internal static byte[] Header(ReadOnlySpan<byte> data, byte[] hmacKey)
    {
        byte[] key = DeriveKey(ulong.MaxValue, hmacKey);
        try { return HMACSHA256.HashData(key, data); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
}
