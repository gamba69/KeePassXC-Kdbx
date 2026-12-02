using System;
using System.IO;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Paddings;
using Org.BouncyCastle.Crypto.Parameters;

namespace KeePassXC.Kdbx;

/// <summary>
/// Identifies a cipher used to encrypt KDBX database content.
/// </summary>
public enum CipherAlgorithm
{
    /// <summary>
    /// AES-128 in CBC mode.
    /// </summary>
    Aes128Cbc,

    /// <summary>
    /// AES-256 in CBC mode.
    /// </summary>
    Aes256Cbc,

    /// <summary>
    /// ChaCha20.
    /// </summary>
    ChaCha20,

    /// <summary>
    /// Twofish-256 in CBC mode.
    /// </summary>
    Twofish256Cbc
}

internal class SymmetricCipher
{

    // CipherID UUIDs from the KDBX header (RFC 4122 big-endian, converted via ReadUuid)
    // Reference: https://github.com/keepassxreboot/keepassxc/blob/develop/src/format/KeePass2.cpp
    public static readonly Guid Aes128Uuid = new("61ab05a1-9464-41c3-8d74-3a563df8dd35");
    public static readonly Guid Aes256Uuid = new("31c1f2e6-bf71-4350-be58-05216afc5aff");
    public static readonly Guid ChaCha20Uuid = new("d6038a2b-8b6f-4cb5-a524-339a31dbb59a");
    public static readonly Guid TwofishUuid = new("ad68f29f-576f-4bb9-a36a-d47af965346c");

    private readonly CipherAlgorithm _algorithm;
    private readonly byte[] _key;
    private readonly byte[] _iv;

    public SymmetricCipher(CipherAlgorithm algorithm, byte[] key, byte[] iv)
    {
        _algorithm = algorithm;
        _key = key;
        _iv = iv;
    }

    public static CipherAlgorithm FromUuid(Guid uuid)
    {
        if (uuid == Aes128Uuid) return CipherAlgorithm.Aes128Cbc;
        if (uuid == Aes256Uuid) return CipherAlgorithm.Aes256Cbc;
        if (uuid == ChaCha20Uuid) return CipherAlgorithm.ChaCha20;
        if (uuid == TwofishUuid) return CipherAlgorithm.Twofish256Cbc;
        throw new NotSupportedException($"Unknown cipher UUID: {uuid}");
    }

    public static Guid UuidFromAlgorithm(CipherAlgorithm algorithm) => algorithm switch
    {
        CipherAlgorithm.Aes128Cbc => Aes128Uuid,
        CipherAlgorithm.Aes256Cbc => Aes256Uuid,
        CipherAlgorithm.ChaCha20 => ChaCha20Uuid,
        CipherAlgorithm.Twofish256Cbc => TwofishUuid,
        _ => throw new NotSupportedException($"Unknown cipher algorithm: {algorithm}")
    };

    public Stream CreateDecryptingStream(Stream source) => CreateStream(source, encrypt: false);
    public Stream CreateEncryptingStream(Stream target) => CreateStream(target, encrypt: true);

    private Stream CreateStream(Stream inner, bool encrypt) => _algorithm switch
    {
        CipherAlgorithm.Aes128Cbc => CreateAes128Stream(inner, encrypt),
        CipherAlgorithm.Aes256Cbc => CreateAes256Stream(inner, encrypt),
        CipherAlgorithm.ChaCha20 => CreateChaCha20Stream(inner, encrypt),
        CipherAlgorithm.Twofish256Cbc => CreateTwofishStream(inner, encrypt),
        _ => throw new NotSupportedException()
    };

    private Stream CreateAes128Stream(Stream inner, bool encrypt)
    {
        using var aes = Aes.Create();
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        byte[] key = _key[..16];
        try { aes.Key = key; }
        finally { CryptographicOperations.ZeroMemory(key); }
        aes.IV = _iv;
        var transform = encrypt ? aes.CreateEncryptor() : aes.CreateDecryptor();
        return new CryptoStream(inner, transform, encrypt ? CryptoStreamMode.Write : CryptoStreamMode.Read);
    }

    private Stream CreateAes256Stream(Stream inner, bool encrypt)
    {
        using var aes = Aes.Create();
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        aes.Key = _key;
        aes.IV = _iv;
        var transform = encrypt ? aes.CreateEncryptor() : aes.CreateDecryptor();
        return new CryptoStream(inner, transform, encrypt ? CryptoStreamMode.Write : CryptoStreamMode.Read);
    }

    private Stream CreateChaCha20Stream(Stream inner, bool encrypt)
    {
        // RFC 7539 variant — 32-byte key, 12-byte nonce
        var engine = new ChaCha7539Engine();
        engine.Init(encrypt, new ParametersWithIV(new KeyParameter(_key), _iv));
        return new ChaCha20CipherStream(inner, engine);
    }

    private Stream CreateTwofishStream(Stream inner, bool encrypt)
    {
        var cipher = new PaddedBufferedBlockCipher(new CbcBlockCipher(new TwofishEngine()));
        cipher.Init(encrypt, new ParametersWithIV(new KeyParameter(_key), _iv));
        return new TwoFishCipherStream(inner, cipher, encrypt);
    }

    // Bounded scratch space even when a caller writes a large attachment.
    private sealed class ChaCha20CipherStream(Stream inner, IStreamCipher cipher) : Stream
    {
        private readonly byte[] _scratch = new byte[64 * 1024];
        private bool _disposed;
        public override bool CanRead => !_disposed && inner.CanRead;
        public override bool CanWrite => !_disposed && inner.CanWrite;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count)
        {
            ArgumentNullException.ThrowIfNull(buffer);
            return Read(buffer.AsSpan(offset, count));
        }
        public override void Write(byte[] buffer, int offset, int count)
        {
            ArgumentNullException.ThrowIfNull(buffer);
            Write(buffer.AsSpan(offset, count));
        }
        public override int Read(Span<byte> buffer)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (buffer.IsEmpty) return 0;
            int capacity = Math.Min(buffer.Length, _scratch.Length);
            try
            {
                int n = inner.Read(_scratch, 0, capacity);
                if (n > 0) cipher.ProcessBytes(_scratch.AsSpan(0, n), buffer[..n]);
                return n;
            }
            finally { CryptographicOperations.ZeroMemory(_scratch.AsSpan(0, capacity)); }
        }
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            while (!buffer.IsEmpty)
            {
                int n = Math.Min(buffer.Length, _scratch.Length);
                try
                {
                    cipher.ProcessBytes(buffer[..n], _scratch.AsSpan(0, n));
                    inner.Write(_scratch, 0, n);
                }
                finally { CryptographicOperations.ZeroMemory(_scratch.AsSpan(0, n)); }
                buffer = buffer[n..];
            }
        }
        public override void Flush() => inner.Flush();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        protected override void Dispose(bool disposing)
        {
            if (disposing && !_disposed)
            {
                _disposed = true;
                CryptographicOperations.ZeroMemory(_scratch);
                inner.Dispose();
            }
            base.Dispose(disposing);
        }
    }

    // BouncyCastle retains the final CBC block until DoFinal checks or writes
    // padding. Only fixed-size input/output scratch buffers are held here.
    private sealed class TwoFishCipherStream(Stream inner, PaddedBufferedBlockCipher cipher, bool encrypt) : Stream
    {
        private readonly byte[] _input = new byte[64 * 1024];
        private readonly byte[] _output = new byte[64 * 1024 + 32];
        private int _offset;
        private int _available;
        private bool _finished;
        private bool _disposed;
        private bool _faulted;
        public override bool CanRead => !_disposed && !encrypt;
        public override bool CanWrite => !_disposed && encrypt;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count)
        {
            ArgumentNullException.ThrowIfNull(buffer);
            return Read(buffer.AsSpan(offset, count));
        }
        public override void Write(byte[] buffer, int offset, int count)
        {
            ArgumentNullException.ThrowIfNull(buffer);
            Write(buffer.AsSpan(offset, count));
        }
        public override int Read(Span<byte> buffer)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (encrypt) throw new NotSupportedException();
            if (buffer.IsEmpty) return 0;
            while (_available == 0 && !_finished)
            {
                CryptographicOperations.ZeroMemory(_output);
                _offset = 0;
                try
                {
                    int n = inner.Read(_input, 0, _input.Length);
                    if (n == 0)
                    {
                        _available = cipher.DoFinal(_output, 0);
                        _finished = true;
                    }
                    else _available = cipher.ProcessBytes(_input.AsSpan(0, n), _output.AsSpan());
                }
                catch (Org.BouncyCastle.Crypto.InvalidCipherTextException)
                {
                    throw new CryptographicException("Invalid Twofish ciphertext padding.");
                }
                finally { CryptographicOperations.ZeroMemory(_input); }
            }
            int take = Math.Min(buffer.Length, _available);
            _output.AsSpan(_offset, take).CopyTo(buffer);
            CryptographicOperations.ZeroMemory(_output.AsSpan(_offset, take));
            _offset += take;
            _available -= take;
            return take;
        }
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!encrypt) throw new NotSupportedException();
            try
            {
                while (!buffer.IsEmpty)
                {
                    int n = Math.Min(buffer.Length, _input.Length);
                    int output = cipher.ProcessBytes(buffer[..n], _output.AsSpan());
                    if (output > 0) inner.Write(_output, 0, output);
                    buffer = buffer[n..];
                }
            }
            catch { _faulted = true; throw; }
            finally { CryptographicOperations.ZeroMemory(_output); }
        }
        public override void Flush() => inner.Flush();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        protected override void Dispose(bool disposing)
        {
            if (disposing && !_disposed)
            {
                _disposed = true;
                try
                {
                    if (encrypt && !_faulted)
                    {
                        int n = cipher.DoFinal(_output, 0);
                        if (n > 0) inner.Write(_output, 0, n);
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(_input);
                    CryptographicOperations.ZeroMemory(_output);
                    inner.Dispose();
                }
            }
            base.Dispose(disposing);
        }
    }
}
