using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

public class CompatibilityRegressionTests
{
    [Theory]
    [InlineData(KdbxFormat.Kdbx4, CipherAlgorithm.Aes256Cbc)]
    [InlineData(KdbxFormat.Kdbx4, CipherAlgorithm.ChaCha20)]
    [InlineData(KdbxFormat.Kdbx3, CipherAlgorithm.Aes256Cbc)]
    public void SerializedOuterHeaderUsesStandardIdentifiers(KdbxFormat format, CipherAlgorithm cipher)
    {
        var settings = new KdbxSettings { Format = format, Cipher = cipher };
        settings.Kdf = format == KdbxFormat.Kdbx3
            ? new AesKdf(new byte[32], 6000)
            : new Argon2Kdf(new byte[32], 1, 1024, 2);
        using var db = KdbxDatabase.Create("123", settings);
        using var ms = new MemoryStream();
        new KdbxWriter(db).WriteTo(ms);
        byte[] bytes = ms.ToArray();
        Assert.Equal(0x9AA2D903u, BinaryPrimitives.ReadUInt32LittleEndian(bytes));
        Assert.Equal(0xB54BFB67u, BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(4)));
        bool v4 = format == KdbxFormat.Kdbx4;
        int offset = 12;
        bool kdfFound = false;
        for (;;)
        {
            byte id = bytes[offset++];
            int length = v4 ? checked((int)BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(offset))) : BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(offset));
            offset += v4 ? 4 : 2;
            var field = bytes.AsSpan(offset, length);
            offset += length;
            if (id == 2)
            {
                var expected = cipher == CipherAlgorithm.Aes256Cbc ? "31C1F2E6BF714350BE5805216AFC5AFF" : "D6038A2B8B6F4CB5A524339A31DBB59A";
                Assert.Equal(expected, Convert.ToHexString(field));
            }
            if (id == 11)
            {
                // Parse the variant dictionary independently of production parser and UUID constants.
                using var reader = new BinaryReader(new MemoryStream(field.ToArray()));
                Assert.Equal((ushort)0x0100, reader.ReadUInt16());
                while (reader.ReadByte() != 0)
                {
                    string key = Encoding.UTF8.GetString(reader.ReadBytes(reader.ReadInt32()));
                    byte[] value = reader.ReadBytes(reader.ReadInt32());
                    if (key == "$UUID")
                    {
                        Assert.Equal("9E298B1956DB4773B23DFC3EC6F0A1E6", Convert.ToHexString(value));
                        kdfFound = true;
                    }
                }
            }
            if (id == 0)
            {
                Assert.Equal("0D0A0D0A", Convert.ToHexString(field));
                break;
            }
        }
        if (v4)
        {
            Assert.True(kdfFound);
            Assert.Equal(SHA256.HashData(bytes.AsSpan(0, offset)), bytes.AsSpan(offset, 32).ToArray());
        }
    }

    [Fact]
    public void Argon2idIndependentVector()
    {
        var kdf = new Argon2Kdf("somesalt"u8.ToArray(), 4, 32, 3);
        Assert.Equal("BB0CC80A3E671149526915418C6EEFE761BB19D5D2D567A017703E0CEA6AB05C", Convert.ToHexString(kdf.Transform("password"u8.ToArray())));
    }

    [Theory]
    [InlineData(0, 1024, 3)]
    [InlineData(65, 1024, 3)]
    [InlineData(4, 31, 3)]
    [InlineData(4, 1048577, 3)]
    [InlineData(4, 1024, 0)]
    [InlineData(4, 1024, 1025)]
    [InlineData(4, 1048576, 101)]
    public void Argon2RejectsInvalidOrExcessiveParameters(int lanes, int memory, int iterations)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2Kdf(new byte[32], lanes, memory, iterations));
    }

    [Theory]
    [InlineData(Argon2Type.D)]
    [InlineData(Argon2Type.Id)]
    public void Argon2AcceptsExistingVaultParameters(Argon2Type type)
    {
        // Parameters of the inherited SimplePasswordV4.kdbx fixture.
        var kdf = new Argon2Kdf(new byte[32], 10, 65536, 135, type);
        Assert.Equal(135, kdf.Iterations);
        Assert.Equal(65536, kdf.MemoryKib);
        Assert.Equal(10, kdf.Parallelism);
        Assert.Equal(type, kdf.Type);
    }

    [Theory]
    [InlineData(1048576, 100)]
    [InlineData(1024, 1024)]
    public void Argon2AcceptsPolicyBoundaries(int memory, int iterations)
    {
        // Validate parameters only; do not allocate the full KDF work area.
        var kdf = new Argon2Kdf(new byte[32], 4, memory, iterations);
        Assert.Equal(iterations, kdf.Iterations);
    }

    [Fact]
    public void AesRejectsExcessiveRounds()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new AesKdf(new byte[32], 100_000_001));
    }

    [Fact]
    public void ExternalComponentIsCopiedAndCombinedInOrder()
    {
        byte[] component = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        byte[] expected = SHA256.HashData(SHA256.HashData("123"u8).Concat(component).ToArray());
        var key = new CompositeKey("123").AddComponent(component);
        Array.Clear(component);
        Assert.Equal(expected, key.GetRawKey());
        Assert.Throws<ArgumentException>(() => key.AddComponent(new byte[20]));
        key.Zeroize();
        Assert.Throws<InvalidOperationException>(() => key.GetRawKey());
    }

    [Fact]
    public void OversizedHeaderIsRejectedBeforeReadingPayload()
    {
        using var ms = new MemoryStream();
        using (var writer = new BinaryWriter(ms, Encoding.UTF8, true))
        {
            writer.Write(0x9AA2D903u); writer.Write(0xB54BFB67u); writer.Write(0x00040001u);
            writer.Write((byte)11); writer.Write(uint.MaxValue);
        }
        ms.Position = 0;
        using var reader = new BinaryReader(ms);
        Assert.Throws<InvalidDataException>(() => KdbxHeader.Read(reader));
    }

    [Fact]
    public void VariantMapRejectsOversizedValue()
    {
        Assert.Throws<InvalidDataException>(() => VariantMap.Read([0, 1, 0x42, 0xFF, 0xFF, 0xFF, 0x7F]));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TamperedAuthenticatedKdbxCannotBeOpened(bool header)
    {
        using var db = KdbxDatabase.Create("123", new KdbxSettings { Kdf = new Argon2Kdf(new byte[32], 1, 1024, 2) });
        using var ms = new MemoryStream();
        new KdbxWriter(db).WriteTo(ms);
        byte[] data = ms.ToArray();
        // Flip header SHA or a byte in the final authenticated block terminator.
        int offset = 12;
        while (true)
        {
            byte id = data[offset++];
            int len = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(offset)));
            offset += 4 + len;
            if (id == 0) break;
        }
        data[header ? offset : data.Length - 5] ^= 1;
        using var damaged = new MemoryStream(data);
        using var target = new KdbxDatabase(new CompositeKey("123"));
        Assert.ThrowsAny<Exception>(() => new KdbxReader(target).ReadFrom(damaged));
    }
}
