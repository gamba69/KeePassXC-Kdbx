using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

// Expected bytes were calculated independently of this library (see TESTING.md).
public sealed class IndependentCryptoTests
{
    private static byte[] Bytes(int start, int count) => Enumerable.Range(start, count).Select(i => (byte)i).ToArray();

    [Theory]
    [InlineData(0, "630DCD2966C4336691125448BBB25B4FF412A49C732DB2C8ABC1B8581BD710DD")]
    [InlineData(1, "CC90AD15C134F62626E42E128D9EC14CD0F8A74DD38EE7B09847FF1AD4551258")]
    [InlineData(1025, "D8E4C83974449FBD85C89A7A8B5FB52E9A3BF2D8AE0B25FDD72DE6F67DAF2470")]
    public void AesKdfKnownAnswer(int rounds, string expected)
    {
        Assert.Equal(expected, Convert.ToHexString(new AesKdf(Bytes(32, 32), (ulong)rounds).Transform(Bytes(0, 32))));
    }

    [Theory]
    [InlineData(Argon2Type.D, 32, 1, 1, "D1DF2E8818B70063011686439B7D8B2201C90F41E104AFA429D1DB367E377416")]
    [InlineData(Argon2Type.D, 128, 3, 2, "D8B3A4B14461F01347013A6696AD614EC73309324DD6AC95E52B6B5B3FE2BDBE")]
    [InlineData(Argon2Type.D, 257, 2, 3, "3FD8ADBB6C29D82C1D460EBCE8DCEF5CAEBE7849562796B2E148B8C7EFE93DBA")]
    [InlineData(Argon2Type.Id, 32, 1, 1, "E516F1404A5F365713497A6E75F415F48F4B641A8A75B4357F2896CF590BFB6D")]
    [InlineData(Argon2Type.Id, 128, 3, 2, "F3A01852841577B4865AFDB5F8D4A20D03E03861A3558AF61F07176AD9AA6A32")]
    [InlineData(Argon2Type.Id, 257, 2, 3, "C37E9E5F917C313B554C2C2932D42D25EA3680E3C49409FB949ABE51DA8E13C8")]
    public void Argon2KnownAnswer(Argon2Type type, int memory, int iterations, int lanes, string expected)
    {
        var kdf = new Argon2Kdf("qa-vector-salt"u8.ToArray(), lanes, memory, iterations, type);
        Assert.Equal(expected, Convert.ToHexString(kdf.Transform(Bytes(0, 32))));
    }

    // Independent libargon2 vectors: 16 MiB, two passes, four lanes.
    [Theory]
    [InlineData(Argon2Type.D, 0x10u, "3C33D567AF55E0BCC669EEA1B7FCB0991FF32DF4A707D0104EA7D1D317311F4F")]
    [InlineData(Argon2Type.D, 0x13u, "F3149E876DC054B94A06B3BC7AFADF9BE7640AAFB49B84E2F451B7A01D869085")]
    [InlineData(Argon2Type.Id, 0x10u, "AF64DD7A90F475AF104F281E741072B8212FC1B8F942C399149CCA699BA0935B")]
    [InlineData(Argon2Type.Id, 0x13u, "8CF1E4CFAE5031FA2D99AAF043032A8644E83225F92C3AE149A11FCEB8506AD0")]
    public void Argon2MultilaneKnownAnswer(Argon2Type type, uint version, string expected)
    {
        var kdf = new Argon2Kdf("qa-vector-salt"u8.ToArray(), 4, 16384, 2, type, version, new KdbxResourceLimits());
        Assert.Equal(expected, Convert.ToHexString(kdf.Transform(Bytes(0, 32))));
    }

    [Theory]
    [InlineData(CipherAlgorithm.ChaCha20)]
    [InlineData(CipherAlgorithm.Twofish256Cbc)]
    public void CipherSpanAndArrayPathsAgreeAcrossBufferBoundaries(CipherAlgorithm algorithm)
    {
        byte[] plain = new byte[2 * 65536 + 17];
        new Random(20261202).NextBytes(plain);
        var cipher = new SymmetricCipher(algorithm, Bytes(0, 32), Bytes(0, algorithm == CipherAlgorithm.ChaCha20 ? 12 : 16));
        using var first = new MemoryStream();
        using (var encrypt = cipher.CreateEncryptingStream(first)) encrypt.Write(plain, 0, plain.Length);
        using var second = new MemoryStream();
        using (var encrypt = cipher.CreateEncryptingStream(second))
        {
            encrypt.Write(plain.AsSpan(0, 65537));
            encrypt.Write(plain, 65537, 13);
            encrypt.Write(plain.AsSpan(65550));
        }
        Assert.Equal(first.ToArray(), second.ToArray());
        using var input = new MemoryStream(first.ToArray());
        using var decrypt = cipher.CreateDecryptingStream(input);
        byte[] recovered = new byte[plain.Length];
        decrypt.ReadExactly(recovered.AsSpan(0, 65537));
        decrypt.ReadExactly(recovered, 65537, 13);
        decrypt.ReadExactly(recovered.AsSpan(65550));
        Assert.Equal(-1, decrypt.ReadByte());
        Assert.Equal(plain, recovered);
    }

    [Theory]
    [InlineData(CipherAlgorithm.Aes128Cbc, "C6A13B37878F5B826F4F8162A1C8D87935D9DCDB829FEC3352E7BF10B84BE4A57B30464605F02A094C0AF7AD984F61FCD88434A5591DBC8FD9630812D3A27B87FCF365BF0FEF15719041E2E81607AABD")]
    [InlineData(CipherAlgorithm.Aes256Cbc, "F29000B62A499FD0A9F39A6ADD2E77809543B86FC046FA883A9446B82E47D12DA144FC255AAD45BF681D3A3773A325C293688F47DADBC9A6E1ADCAAE6A1E3BD7D80B6781DDACE16023AAF08C3268BBCF")]
    [InlineData(CipherAlgorithm.Twofish256Cbc, "F8B57F360690243720B994692F18EE0EF302348FD31D9CE70376B082493D7F366264F4680D5402EF8344709A764BFDC18374EDBE9A4EB9206AF6B5D7EA541969AC824CD57636B1857186301ECE6E93AB")]
    [InlineData(CipherAlgorithm.ChaCha20, "103BF312C58E529A312D85BB716DCC9585C0C99BCC87E1A3B7698044C8678054F5DEB846A9F00A57A3C635244E061968343E9166273587C5AB2C30B35E3061D2C9BA4A436D52E307FFCA75B8D45040")]
    public void OuterCipherKnownAnswer(CipherAlgorithm algorithm, string expected)
    {
        byte[] plain = Bytes(0, 79);
        byte[] iv = Bytes(0, algorithm == CipherAlgorithm.ChaCha20 ? 12 : 16);
        var cipher = new SymmetricCipher(algorithm, Bytes(0, 32), iv);
        using var output = new MemoryStream();
        using (var encrypt = cipher.CreateEncryptingStream(output))
        {
            encrypt.Write(plain.AsSpan(0, 1));
            encrypt.Write(plain, 1, 17);
            encrypt.Write(plain.AsSpan(18));
        }
        Assert.Equal(expected, Convert.ToHexString(output.ToArray()));
        using var input = new MemoryStream(Convert.FromHexString(expected));
        using var decrypt = cipher.CreateDecryptingStream(input);
        using var recovered = new MemoryStream();
        decrypt.CopyTo(recovered, 7);
        Assert.Equal(plain, recovered.ToArray());
    }

    [Fact]
    public void ChaCha20Rfc8439BlockCounterOne()
    {
        var cipher = new SymmetricCipher(CipherAlgorithm.ChaCha20, Bytes(0, 32), Convert.FromHexString("000000090000004A00000000"));
        using var output = new MemoryStream();
        using (var encrypt = cipher.CreateEncryptingStream(output)) encrypt.Write(new byte[128]);
        Assert.Equal("10F1E7E4D13B5915500FDD1FA32071C4C7D1F4C733C068030422AA9AC3D46C4ED2826446079FAA0914C2D705D98B02A2B5129CD1DE164EB9CBD083E8A2503C4E",
            Convert.ToHexString(output.ToArray().AsSpan(64, 64)));
    }

    [Theory]
    [InlineData(ProtectedStreamAlgorithm.Salsa20, "ACE19D6F185CF9EFEB3E4F44FE78402364D45A91D122C313D39FC3FE36F19E902CA39AE4EE7BED893C204283D2BAFBE7CC377F5626A37DBC29192E1DAFBF4C801CC90207F0AF0419BEB18A3587FBC9")]
    [InlineData(ProtectedStreamAlgorithm.ChaCha20, "7DB293F97F070E58ACEAB2C28084087C73A32B388C08F6D6935902CF8E9238552234261036B2A08D572DE242DD0A5F29CA3ABD0571FED8BCCED304D2BDB3279B67313B4B11297DA0EA582F9B330A42")]
    public void ProtectedStreamKnownAnswer(ProtectedStreamAlgorithm algorithm, string expected)
    {
        var stream = new ProtectedStream(algorithm, Bytes(32, 32));
        byte[] input = Bytes(0, 79);
        byte[] first = stream.Process(input[..13]);
        byte[] second = stream.Process(input[13..]);
        Assert.Equal(expected, Convert.ToHexString(first.Concat(second).ToArray()));
    }

    [Fact]
    public void CompositeAndDerivedKeyKnownAnswerAndDisposal()
    {
        using var composite = new CompositeKey("qa-password");
        composite.AddComponent(Bytes(0, 32));
        Assert.Equal("976EB3C574A555D3F75090CC3529B7D3A926AAD872D245C2029917C104CEC98A", Convert.ToHexString(composite.GetRawKey()));
        using var derived = DerivedKey.Derive(composite, new AesKdf(Bytes(32, 32), 0));
        byte[] derivedBuffer = derived.GetRawKey();
        Assert.Equal("CE9BF3C32E66BC5DC31B114B89DF7343B080225C4D8A3F33B1545F8711DECE97", Convert.ToHexString(derivedBuffer));
        using var encryption = new EncryptionKey(Bytes(32, 32), derived);
        byte[] key = encryption.GetKey();
        byte[] hmac = encryption.GetHmacKey();
        Assert.Equal("7E19E73E81386D3CE0AAA1065AAA63E15160E939151427B7E851F57CC8BE8201", Convert.ToHexString(key));
        Assert.Equal("09B45C3158143A3383EB6B18E8B6239C0D3ACECDF3F474E2C639A95F3C07600AD368CC8D084BABFC0C84FD47489A1496E62E7205D051EC2F88B8C53237D87EE3", Convert.ToHexString(hmac));
        encryption.Dispose();
        derived.Dispose();
        Assert.All(key, b => Assert.Equal((byte)0, b));
        Assert.All(hmac, b => Assert.Equal((byte)0, b));
        Assert.All(derivedBuffer, b => Assert.Equal((byte)0, b));
    }

    [Fact]
    public void EmptyBlockAtLargeIndexKnownAnswer()
    {
        Assert.Equal("90D44602319DA589C1F76E7454DF07939B05FF52690B2F36E6881DD9B1D12D44",
            Convert.ToHexString(BlockAuthentication.Compute(ulong.MaxValue - 1, [], Bytes(0, 64))));
    }
}
