using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

public sealed class SecurityRegressionTests
{
    private static KdbxDatabase CreateSmall(KdbxFormat format = KdbxFormat.Kdbx4, bool compress = true)
    {
        return KdbxDatabase.Create("123", new KdbxSettings
        {
            Format = format,
            Cipher = CipherAlgorithm.Aes256Cbc,
            IsCompressed = compress,
            Kdf = format == KdbxFormat.Kdbx3 ? new AesKdf(new byte[32], 32) : new Argon2Kdf(new byte[32], 1, 1024, 2)
        });
    }

    private static byte[] Serialize(KdbxDatabase db)
    {
        using var stream = new MemoryStream();
        new KdbxWriter(db).WriteTo(stream);
        return stream.ToArray();
    }

    private static int HeaderEnd(byte[] bytes)
    {
        bool v4 = BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(10)) == 4;
        int offset = 12;
        while (true)
        {
            byte id = bytes[offset++];
            int length = v4 ? checked((int)BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(offset))) : BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(offset));
            offset += (v4 ? 4 : 2) + length;
            if (id == 0) return offset;
        }
    }

    [Fact]
    public void IndependentAesKdfVector()
    {
        byte[] seed = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        byte[] raw = Enumerable.Range(32, 32).Select(i => (byte)i).ToArray();
        Assert.Equal("96065D1F3AB267D7E9C281CB310E30B79B06D7374BD70DF83A18D0C903A4CEE0",
            Convert.ToHexString(new AesKdf(seed, 3).Transform(raw)));
    }

    [Fact]
    public void IndependentKdbxAuthenticationVectors()
    {
        byte[] key = Enumerable.Range(0, 64).Select(i => (byte)i).ToArray();
        Assert.Equal("A8767CA1DF761111B8C58A25523421FFCA8CF4625F24815CE30426B1CAFACE01",
            Convert.ToHexString(BlockAuthentication.Compute(7, "KDBX regression"u8, key)));
        Assert.Equal("658C72DB959912D3F6D6D8E45B9851EC0C789A28D7B0D085D93328254E98CE22",
            Convert.ToHexString(BlockAuthentication.Header("KDBX regression"u8, key)));
    }

    [Fact]
    public void Argon2ConstructorOverloadsPreserveDefaultVariantAndExplicitPolicy()
    {
        byte[] salt = new byte[32];
        var defaultKdf = new Argon2Kdf(salt, 1, 32, 2);
        var explicitId = new Argon2Kdf(salt, 1, 32, 2, Argon2Type.Id);
        var explicitD = new Argon2Kdf(salt, 1, 32, 2, Argon2Type.D);
        var policyKdf = new Argon2Kdf(salt, 1, 32, 2, Argon2Type.Id, new KdbxResourceLimits());
        Assert.Equal(Argon2Type.Id, defaultKdf.Type);
        Assert.Equal(Argon2Type.D, explicitD.Type);
        byte[] raw = new byte[32];
        Assert.Equal(defaultKdf.Transform(raw), explicitId.Transform(raw));
        Assert.Equal(defaultKdf.Transform(raw), policyKdf.Transform(raw));
    }

    [Fact]
    public void ExplicitKdfPolicyCanTightenOrExpandDefaults()
    {
        var limits = new KdbxResourceLimits { MaxArgon2Iterations = 2, MaxAesRounds = 10 };
        Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2Kdf(new byte[32], 1, 32, 3, Argon2Type.Id, limits));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AesKdf(new byte[32], 11, limits));
        limits.MaxArgon2Iterations = 1500;
        limits.MaxAesRounds = 100_000_001;
        // Parameter checks only; do not perform expensive transformations.
        Assert.Equal(1200, new Argon2Kdf(new byte[32], 1, 32, 1200, Argon2Type.Id, limits).Iterations);
        Assert.Equal(100_000_001UL, new AesKdf(new byte[32], 100_000_001, limits).Rounds);
    }

    [Fact]
    public void InvalidPolicyIsRejected()
    {
        using var db = new KdbxDatabase { ResourceLimits = new KdbxResourceLimits { MaxXmlDepth = 257 } };
        Assert.Throws<ArgumentOutOfRangeException>(() => new KdbxReader(db));
    }

    [Theory]
    [InlineData(KdbxFormat.Kdbx3)]
    [InlineData(KdbxFormat.Kdbx4)]
    public void EachSaveRegeneratesKdfSaltAndOuterIv(KdbxFormat format)
    {
        using var db = CreateSmall(format);
        byte[] first = Serialize(db);
        byte[] second = Serialize(db);
        using var a = new BinaryReader(new MemoryStream(first));
        using var b = new BinaryReader(new MemoryStream(second));
        var h1 = KdbxHeader.Read(a);
        var h2 = KdbxHeader.Read(b);
        byte[] seed1 = h1.CreateKdf() is AesKdf aes1 ? aes1.Seed : ((Argon2Kdf)h1.CreateKdf()).Salt;
        byte[] seed2 = h2.CreateKdf() is AesKdf aes2 ? aes2.Seed : ((Argon2Kdf)h2.CreateKdf()).Salt;
        Assert.False(seed1.AsSpan().SequenceEqual(seed2));
        Assert.False(h1.MasterSeed.AsSpan().SequenceEqual(h2.MasterSeed));
        Assert.False(h1.EncryptionIV.AsSpan().SequenceEqual(h2.EncryptionIV));
        using var target = new KdbxDatabase(new CompositeKey("123"));
        using var input = new MemoryStream(second);
        new KdbxReader(target).ReadFrom(input);
        Assert.Equal("Root", target.RootGroup.Name);
    }

    [Fact]
    public void Kdbx4AesKdfWritesStandardUuid()
    {
        using var db = CreateSmall();
        db.Settings.Kdf = new AesKdf(new byte[32], 32);
        byte[] bytes = Serialize(db);
        using var reader = new BinaryReader(new MemoryStream(bytes));
        var header = KdbxHeader.Read(reader);
        Assert.Equal("C9D9F39A628A4460BF740D08C18A4FEA", Convert.ToHexString((byte[])header.KdfParameters!["$UUID"]));
    }

    [Fact]
    public void CyclicModelIsRejectedBeforeRecursiveSerialization()
    {
        using var db = CreateSmall();
        var entry = new Entry { Title = "synthetic" };
        db.RootGroup.AddEntry(entry);
        entry.History.Add(entry);
        Assert.Throws<InvalidDataException>(() => Serialize(db));
        var group = new Group();
        var sub = new Group();
        group.AddGroup(sub);
        Assert.Throws<InvalidOperationException>(() => sub.AddGroup(group));
        Assert.Throws<InvalidOperationException>(() => group.AddGroup(group));
    }

    [Fact]
    public void KdfSeedsAreDefensiveCopies()
    {
        var a = new AesKdf(new byte[32], 2);
        var b = new Argon2Kdf(new byte[32], 1, 32, 2);
        a.Seed[0] = 9;
        b.Salt[0] = 9;
        Assert.Equal((byte)0, a.Seed[0]);
        Assert.Equal((byte)0, b.Salt[0]);
    }

    [Fact]
    public void HeaderShaIsCheckedBeforeKeyDerivation()
    {
        using var db = CreateSmall();
        byte[] bytes = Serialize(db);
        bytes[HeaderEnd(bytes)] ^= 1;
        using var target = new KdbxDatabase(); // No key: KDF would throw if invoked first.
        using var stream = new MemoryStream(bytes);
        var ex = Assert.Throws<InvalidDataException>(() => new KdbxReader(target).ReadFrom(stream));
        Assert.Equal("Header SHA256 verification failed.", ex.Message);
    }

    [Fact]
    public void OpenEnforcesConfiguredKdfBudget()
    {
        using var db = CreateSmall();
        byte[] bytes = Serialize(db);
        using var target = new KdbxDatabase(new CompositeKey("123"));
        target.ResourceLimits.MaxArgon2MemoryKib = 512;
        using var stream = new MemoryStream(bytes);
        Assert.Throws<InvalidDataException>(() => new KdbxReader(target).ReadFrom(stream));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(int.MaxValue)]
    public void MalformedAuthenticatedBlockLengthIsRejected(int length)
    {
        using var db = CreateSmall();
        byte[] bytes = Serialize(db);
        int firstBlockSize = HeaderEnd(bytes) + 64 + 32;
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(firstBlockSize), length);
        using var target = new KdbxDatabase(new CompositeKey("123"));
        using var stream = new MemoryStream(bytes);
        Assert.Throws<InvalidDataException>(() => new KdbxReader(target).ReadFrom(stream));
    }

    [Fact]
    public void TruncatedAuthenticatedTerminatorIsRejected()
    {
        using var db = CreateSmall();
        byte[] bytes = Serialize(db);
        using var target = new KdbxDatabase(new CompositeKey("123"));
        using var stream = new MemoryStream(bytes[..^1]);
        Assert.Throws<EndOfStreamException>(() => new KdbxReader(target).ReadFrom(stream));
    }

    [Fact]
    public void TrailingAuthenticatedFileDataIsRejected()
    {
        using var db = CreateSmall();
        byte[] bytes = [.. Serialize(db), 1];
        using var target = new KdbxDatabase(new CompositeKey("123"));
        using var stream = new MemoryStream(bytes);
        Assert.Throws<InvalidDataException>(() => new KdbxReader(target).ReadFrom(stream));
    }

    [Theory]
    [InlineData(KdbxFormat.Kdbx3)]
    [InlineData(KdbxFormat.Kdbx4)]
    public void DecodedPayloadLimitStopsCompressedVault(KdbxFormat format)
    {
        using var db = CreateSmall(format);
        db.RootGroup.AddEntry(new Entry { Notes = new string('x', 20000) });
        byte[] bytes = Serialize(db);
        using var target = new KdbxDatabase(new CompositeKey("123"));
        target.ResourceLimits.MaxPayloadBytes = 4096;
        using var stream = new MemoryStream(bytes);
        Assert.Throws<InvalidDataException>(() => new KdbxReader(target).ReadFrom(stream));
    }

    [Fact]
    public void FileSizeLimitStopsBeforeHeaderParsing()
    {
        using var db = new KdbxDatabase { ResourceLimits = new KdbxResourceLimits { MaxFileBytes = 10 } };
        using var stream = new MemoryStream(new byte[11]);
        Assert.Throws<InvalidDataException>(() => new KdbxReader(db).ReadFrom(stream));
    }

    [Fact]
    public void BlockCountIncludesAuthenticatedTerminator()
    {
        using var db = CreateSmall();
        byte[] bytes = Serialize(db);
        using var target = new KdbxDatabase(new CompositeKey("123"));
        target.ResourceLimits.MaxBlocks = 1;
        using var stream = new MemoryStream(bytes);
        Assert.Throws<InvalidDataException>(() => new KdbxReader(target).ReadFrom(stream));
    }

    private static void ReadXml(string xml, KdbxResourceLimits? limits = null)
    {
        using var db = new KdbxDatabase { ResourceLimits = limits ?? new KdbxResourceLimits() };
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(xml));
        var ps = new ProtectedStream(ProtectedStreamAlgorithm.ChaCha20, new byte[64]);
        new KdbxXmlReader(db, ps, isV4: false).ReadFrom(stream);
    }

    [Fact]
    public void XmlDtdIsProhibited()
    {
        Assert.Throws<XmlException>(() => ReadXml("<!DOCTYPE KeePassFile [<!ENTITY x 'test'>]><KeePassFile>&x;</KeePassFile>"));
    }

    [Fact]
    public void XmlDepthAndNodeLimitsAreEnforcedBeforeModelParsing()
    {
        const string xml = "<KeePassFile><Root><Group><Group><Group/></Group></Group></Root></KeePassFile>";
        Assert.Throws<InvalidDataException>(() => ReadXml(xml, new KdbxResourceLimits { MaxXmlDepth = 2 }));
        Assert.Throws<InvalidDataException>(() => ReadXml(xml, new KdbxResourceLimits { MaxXmlNodes = 3 }));
    }

    [Theory]
    [InlineData("-1")]
    [InlineData("2147483647")]
    [InlineData("99999999")]
    public void V3BinaryIdDoesNotAllocateAnUnboundedPool(string id)
    {
        Assert.Throws<InvalidDataException>(() => ReadXml($"<KeePassFile><Meta><Binaries><Binary ID=\"{id}\">AA==</Binary></Binaries></Meta><Root><Group/></Root></KeePassFile>"));
    }

    [Fact]
    public void MissingBinaryReferenceFailsInsteadOfSilentlyDroppingAttachment()
    {
        Assert.Throws<InvalidDataException>(() => ReadXml("<KeePassFile><Root><Group><Entry><Binary><Key>x</Key><Value Ref='1'/></Binary></Entry></Group></Root></KeePassFile>"));
    }

    [Fact]
    public void V3CompressedAttachmentHasIndependentExpansionLimit()
    {
        using var encoded = new MemoryStream();
        using (var gzip = new GZipStream(encoded, CompressionMode.Compress, leaveOpen: true)) gzip.Write(new byte[32768]);
        string text = Convert.ToBase64String(encoded.ToArray());
        Assert.Throws<InvalidDataException>(() => ReadXml($"<KeePassFile><Meta><Binaries><Binary ID='0' Compressed='True'>{text}</Binary></Binaries></Meta><Root><Group/></Root></KeePassFile>", new KdbxResourceLimits { MaxBinaryBytes = 1024 }));
    }

    [Fact]
    public void UnhandledProtectedXmlCannotDesynchronizeKeystream()
    {
        Assert.Throws<NotSupportedException>(() => ReadXml("<KeePassFile><Meta><Unknown Protected='True'><Nested/></Unknown></Meta><Root><Group/></Root></KeePassFile>"));
    }

    [Fact]
    public void BinaryPoolKeepsDistinctProtectionFlagsForIdenticalData()
    {
        using var db = CreateSmall();
        var entry = new Entry { Title = "synthetic" };
        byte[] data = [1, 2, 3];
        entry.Binaries.Add(new EntryBinary { Name = "plain", Data = data, IsProtected = false });
        entry.Binaries.Add(new EntryBinary { Name = "protected", Data = data, IsProtected = true });
        db.RootGroup.AddEntry(entry);
        using var target = new KdbxDatabase(new CompositeKey("123"));
        using var input = new MemoryStream(Serialize(db));
        new KdbxReader(target).ReadFrom(input);
        var binaries = Assert.Single(target.RootGroup.Entries).Binaries;
        Assert.Collection(binaries, b => Assert.False(b.IsProtected), b => Assert.True(b.IsProtected));
    }

    [Fact]
    public void DerivedAndEncryptionKeyBuffersAreClearedOnDispose()
    {
        var composite = new CompositeKey("123");
        try
        {
            var derived = DerivedKey.Derive(composite, new AesKdf(new byte[32], 1));
            byte[] raw = derived.GetRawKey();
            var encryption = new EncryptionKey(new byte[32], derived);
            byte[] cipherKey = encryption.GetKey();
            byte[] hmacKey = encryption.GetHmacKey();
            derived.Dispose();
            encryption.Dispose();
            Assert.All(raw, b => Assert.Equal((byte)0, b));
            Assert.All(cipherKey, b => Assert.Equal((byte)0, b));
            Assert.All(hmacKey, b => Assert.Equal((byte)0, b));
        }
        finally { composite.Zeroize(); }
    }

    [Fact]
    public void SensitiveMemoryStreamClearsAllocatedBuffer()
    {
        var stream = new SensitiveMemoryStream();
        stream.Write("sensitive synthetic data"u8);
        byte[] storage = stream.GetBuffer();
        stream.Dispose();
        Assert.All(storage, b => Assert.Equal((byte)0, b));
    }

    [Fact]
    public async Task FailedAndCancelledSavePreserveOriginalAndRemoveTemporaryFiles()
    {
        string directory = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        Directory.CreateDirectory(directory);
        try
        {
            string original = Path.Combine(directory, "original.kdbx");
            string other = Path.Combine(directory, "other.kdbx");
            using var db = CreateSmall();
            db.SaveAs(original);
            byte[] first = File.ReadAllBytes(original);
            db.RootGroup.AddEntry(new Entry { Title = "new" });
            db.ResourceLimits.MaxFileBytes = 1;
            Assert.Equal(KdbxErrorCode.ResourceLimit, Assert.Throws<KdbxException>(() => db.Save()).Code);
            Assert.Equal(first, File.ReadAllBytes(original));
            Assert.Equal(KdbxErrorCode.ResourceLimit, Assert.Throws<KdbxException>(() => db.SaveAs(other)).Code);
            Assert.Equal(original, db.FileInfo!.FullName);
            Assert.True(db.HasChanges);
            Assert.False(File.Exists(other));
            db.ResourceLimits.MaxFileBytes = 1024 * 1024;
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => db.SaveAsync(new CancellationToken(true)));
            Assert.Equal(first, File.ReadAllBytes(original));
            Assert.Single(Directory.GetFiles(directory));
            await db.SaveAsync();
            using var reopened = KdbxDatabase.Open(original, "123");
            Assert.Equal("new", Assert.Single(reopened.RootGroup.Entries).Title);
            Assert.False(db.HasChanges);
            Assert.Single(Directory.GetFiles(directory));
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public void FailedReopenDoesNotReplaceLoadedModel()
    {
        using var source = CreateSmall();
        using var target = CreateSmall();
        target.RootGroup.Name = "Existing";
        byte[] bytes = Serialize(source);
        bytes[HeaderEnd(bytes)] ^= 1;
        using var input = new MemoryStream(bytes);
        Assert.Throws<InvalidDataException>(() => new KdbxReader(target).ReadFrom(input));
        Assert.Equal("Existing", target.RootGroup.Name);
    }

    [Fact]
    public void HeaderMutationCorpusRemainsBounded()
    {
        using var db = CreateSmall();
        byte[] bytes = Serialize(db);
        int end = HeaderEnd(bytes);
        byte[] header = bytes[..end];
        var rng = new Random(20261201);
        for (int i = 0; i < 128; i++)
        {
            byte[] input = header.ToArray();
            int index = rng.Next(12, input.Length);
            input[index] ^= (byte)rng.Next(1, 256);
            using var reader = new BinaryReader(new MemoryStream(input));
            try { _ = KdbxHeader.Read(reader); }
            catch (Exception ex) when (ex is IOException or FormatException or NotSupportedException or ArgumentException or InvalidDataException) { }
        }
    }
}
