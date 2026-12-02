using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

[Collection("External encrypted fixtures")]
public sealed class FormatComplianceTests
{
    private static KdbxSettings Settings(int major, int minor) => new()
    {
        Format = major == 3 ? KdbxFormat.Kdbx3 : KdbxFormat.Kdbx4,
        SaveVersionMode = KdbxSaveVersionMode.Explicit,
        TargetVersion = new KdbxVersion((ushort)major, (ushort)minor),
        Kdf = new AesKdf(new byte[32], 32),
        Cipher = CipherAlgorithm.Aes256Cbc,
        InnerStreamAlgorithm = ProtectedStreamAlgorithm.Salsa20
    };

    [Theory]
    [InlineData(3, 0, true, false, false, false)]
    [InlineData(3, 1, true, true, false, false)]
    [InlineData(3, 2, true, false, false, false)]
    [InlineData(4, 0, true, true, true, false)]
    [InlineData(4, 1, true, true, true, true)]
    [InlineData(4, 2, true, false, false, false)]
    [InlineData(5, 0, false, false, false, false)]
    [InlineData(2, 1, false, false, false, false)]
    public void CapabilityMatrix(int major, int minor, bool read, bool write, bool v4, bool v41)
    {
        var version = new KdbxVersion((ushort)major, (ushort)minor);
        Assert.Equal(read, KdbxFormatCapabilities.CanRead(version));
        Assert.Equal(write, KdbxFormatCapabilities.CanWrite(version));
        Assert.Equal(v4, KdbxFormatCapabilities.SupportsV4Features(version));
        Assert.Equal(v41, KdbxFormatCapabilities.SupportsV41Features(version));
        Assert.Equal(new KdbxVersion(4, 1), KdbxFormatCapabilities.Latest);
    }

    [Theory]
    [InlineData(3, 1, 3, 1)]
    [InlineData(3, 1, 4, 0)]
    [InlineData(3, 1, 4, 1)]
    [InlineData(4, 0, 3, 1)]
    [InlineData(4, 0, 4, 0)]
    [InlineData(4, 0, 4, 1)]
    [InlineData(4, 1, 3, 1)]
    [InlineData(4, 1, 4, 0)]
    [InlineData(4, 1, 4, 1)]
    public void VersionConversionPreservesRepresentedData(int major, int minor, int nextMajor, int nextMinor)
    {
        string dir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string path = Path.Combine(dir, "version.kdbx");
            using (var source = KdbxDatabase.Create("version-password", Settings(major, minor)))
            {
                // KDBX 4 encodes whole seconds; use values exactly representable in all three formats.
                source.RootGroup.Times = new Times { CreationTime = DateTime.UnixEpoch };
                source.RootGroup.AddEntry(new Entry { Title = "version-entry", Password = "synthetic-password", Times = new Times { CreationTime = DateTime.UnixEpoch } });
                source.SaveAs(path);
                Assert.Equal(new KdbxVersion((ushort)major, (ushort)minor), source.Version);
            }
            using (var db = KdbxDatabase.Open(path, "version-password"))
            {
                Assert.False(db.HasUnsupportedContent);
                Assert.Equal(KdbxSaveVersionMode.Preserve, db.Settings.SaveVersionMode);
                Assert.Equal(db.Version, db.GetTargetVersion());
                db.Settings.SaveVersionMode = KdbxSaveVersionMode.Explicit;
                db.Settings.TargetVersion = new KdbxVersion((ushort)nextMajor, (ushort)nextMinor);
                Assert.Empty(db.GetSaveCompatibilityIssues());
                db.Save();
                Assert.Equal(db.Settings.TargetVersion, db.Version);
            }
            byte[] wire = File.ReadAllBytes(path);
            Assert.Equal((uint)(nextMajor << 16 | nextMinor), BinaryPrimitives.ReadUInt32LittleEndian(wire.AsSpan(8)));
            using var reopened = KdbxDatabase.Open(path, "version-password");
            Assert.False(reopened.HasUnsupportedContent);
            Assert.Equal("synthetic-password", reopened.FindEntry("version-entry")!.Password);
            // Ordinary save must preserve exact minor (particularly 4.0).
            reopened.Save();
            Assert.Equal((uint)(nextMajor << 16 | nextMinor), BinaryPrimitives.ReadUInt32LittleEndian(File.ReadAllBytes(path).AsSpan(8)));
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void MinimumCompatibleAccountsForKdfAndModelAndLatestDoesNotChangeKdf()
    {
        using var db = KdbxDatabase.Create("pass", Settings(4, 1));
        db.Settings.SaveVersionMode = KdbxSaveVersionMode.MinimumCompatible;
        Assert.Equal(new KdbxVersion(3, 1), db.GetTargetVersion());
        db.Settings.Kdf = new Argon2Kdf(new byte[32], 1, 32, 2);
        Assert.Equal(new KdbxVersion(4, 0), db.GetTargetVersion());
        db.Settings.Kdf = new AesKdf(new byte[32], 32);
        var entry = new Entry { Title = "attachment" };
        entry.Binaries.Add(new EntryBinary { Name = "synthetic", Data = [1, 2, 3], IsProtected = true });
        db.RootGroup.AddEntry(entry);
        Assert.Equal(new KdbxVersion(4, 0), db.GetTargetVersion());
        db.Metadata.CustomIcons.Add(new CustomIcon { Name = "named", Data = [1] });
        Assert.Equal(new KdbxVersion(4, 1), db.GetTargetVersion());
        db.Settings.SaveVersionMode = KdbxSaveVersionMode.Latest;
        Assert.Equal(new KdbxVersion(4, 1), db.GetTargetVersion());
        Assert.IsType<AesKdf>(db.Settings.Kdf);
        Assert.Empty(db.GetSaveCompatibilityIssues());
    }

    [Theory]
    [InlineData(3, 1, "Kdf.RequiresV4")]
    [InlineData(3, 1, "Binary.ProtectionRequiresV4")]
    [InlineData(3, 1, "Header.PublicCustomDataRequiresV4")]
    [InlineData(3, 1, "Icon.MetadataRequiresV41")]
    [InlineData(4, 0, "Icon.MetadataRequiresV41")]
    [InlineData(4, 2, "Version.NotWritable")]
    [InlineData(5, 0, "Version.NotWritable")]
    [InlineData(4, 1, "Content.Unsupported")]
    [InlineData(4, 0, "Header.CommentRequiresV3")]
    [InlineData(4, 1, "Cipher.Unsupported")]
    [InlineData(4, 1, "InnerStream.Unsupported")]
    public void CompatibilityPreflightReportsAndRefusesInvalidOutput(int major, int minor, string issue)
    {
        using var db = KdbxDatabase.Create("pass", Settings(major, minor));
        switch (issue)
        {
            case "Kdf.RequiresV4": db.Settings.Kdf = new Argon2Kdf(new byte[32], 1, 32, 2); break;
            case "Binary.ProtectionRequiresV4":
                var entry = new Entry();
                entry.Binaries.Add(new EntryBinary { Name = "synthetic", Data = [1], IsProtected = true });
                db.RootGroup.AddEntry(entry);
                break;
            case "Header.PublicCustomDataRequiresV4": db.Settings.PublicCustomData = [0, 1, 0]; break;
            case "Icon.MetadataRequiresV41": db.Metadata.CustomIcons.Add(new CustomIcon { LastModificationTime = DateTime.UnixEpoch }); break;
            case "Content.Unsupported": db.MarkUnsupportedContent(); break;
            case "Header.CommentRequiresV3": db.Settings.LegacyHeaderComment = [1, 2, 3]; break;
            case "Cipher.Unsupported": db.Settings.Cipher = (CipherAlgorithm)255; break;
            case "InnerStream.Unsupported": db.Settings.InnerStreamAlgorithm = (ProtectedStreamAlgorithm)255; break;
        }
        Assert.Contains(issue, db.GetSaveCompatibilityIssues());
        using var output = new MemoryStream();
        Assert.NotNull(Record.Exception(() => new KdbxWriter(db).WriteTo(output)));
        Assert.Equal(0, output.Length);
    }

    [Fact]
    public void ExplicitModeNeedsTargetAndUnknownModeIsRejected()
    {
        using var db = KdbxDatabase.Create("pass", Settings(4, 1));
        db.Settings.TargetVersion = null;
        Assert.Throws<InvalidOperationException>(() => db.GetTargetVersion());
        db.Settings.SaveVersionMode = (KdbxSaveVersionMode)255;
        Assert.Throws<InvalidOperationException>(() => db.GetTargetVersion());
        db.Settings.SaveVersionMode = KdbxSaveVersionMode.Preserve;
        db.Settings.Format = (KdbxFormat)255;
        Assert.Throws<InvalidOperationException>(() => db.GetTargetVersion());
    }

    [Fact]
    public void PublicHeaderDictionaryPreservesAllScalarTypesAndRawBytes()
    {
        var map = new VariantMap(new Dictionary<string, object>
        {
            ["UInt32"] = 42u, ["UInt64"] = ulong.MaxValue, ["Boolean"] = true,
            ["Int32"] = -42, ["Int64"] = long.MinValue, ["Text"] = "Unicode Ω", ["Bytes"] = new byte[] { 1, 2, 3 }
        });
        byte[] encoded = map.Serialize();
        byte[] original = encoded.ToArray();
        using var db = KdbxDatabase.Create("pass", Settings(4, 0));
        db.Settings.PublicCustomData = encoded;
        encoded[0] ^= 1;
        db.Settings.PublicCustomData![0] ^= 1;
        Assert.Equal(original, db.Settings.PublicCustomData);
        db.Settings.SaveVersionMode = KdbxSaveVersionMode.MinimumCompatible;
        Assert.Equal(new KdbxVersion(4, 0), db.GetTargetVersion());
        using var file = new MemoryStream();
        new KdbxWriter(db).WriteTo(file);
        file.Position = 0;
        using var key = new CompositeKey("pass");
        using var opened = new KdbxDatabase(key);
        new KdbxReader(opened).ReadFrom(file);
        Assert.False(opened.HasUnsupportedContent);
        Assert.Equal(original, opened.Settings.PublicCustomData);
        var decoded = VariantMap.Read(opened.Settings.PublicCustomData!);
        Assert.Equal(42u, Assert.IsType<uint>(decoded["UInt32"]));
        Assert.Equal(ulong.MaxValue, Assert.IsType<ulong>(decoded["UInt64"]));
        Assert.True(Assert.IsType<bool>(decoded["Boolean"]));
        Assert.Equal(-42, Assert.IsType<int>(decoded["Int32"]));
        Assert.Equal(long.MinValue, Assert.IsType<long>(decoded["Int64"]));
        Assert.Equal("Unicode Ω", Assert.IsType<string>(decoded["Text"]));
        Assert.Equal(new byte[] { 1, 2, 3 }, Assert.IsType<byte[]>(decoded["Bytes"]));
        Assert.ThrowsAny<Exception>(() => db.Settings.PublicCustomData = [0, 2, 0]);
        Assert.Throws<ArgumentOutOfRangeException>(() => db.Settings.PublicCustomData = new byte[4 * 1024 * 1024 + 1]);
        db.Settings.PublicCustomData = null;
        Assert.Null(db.Settings.PublicCustomData);
    }

    [Theory]
    [InlineData(Argon2Type.D, "46704b2e6b9d0117da7161612843d0d0c6336e8d208f2973cdd2914920a7853d")]
    [InlineData(Argon2Type.Id, "eda17b35880360637dd6758589c32fa50d493f4096501994f95c50f1aae317bf")]
    public void Argon2Version10IndependentVectorAndHeaderRoundTrip(Argon2Type type, string expected)
    {
        byte[] input = Enumerable.Range(0, 32).Select(x => (byte)x).ToArray();
        var kdf = new Argon2Kdf(input, 1, 32, 2, type, 0x10, new KdbxResourceLimits());
        Assert.Equal(Convert.FromHexString(expected), kdf.Transform(input));
        using var source = KdbxDatabase.Create("pass", Settings(4, 0));
        source.Settings.Kdf = kdf;
        using var stream = new MemoryStream();
        new KdbxWriter(source).WriteTo(stream);
        stream.Position = 0;
        using var key = new CompositeKey("pass");
        using var db = new KdbxDatabase(key);
        new KdbxReader(db).ReadFrom(stream);
        var loaded = Assert.IsType<Argon2Kdf>(db.Settings.Kdf);
        Assert.Equal(0x10u, loaded.Version);
        Assert.Equal(type, loaded.Type);
        Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2Kdf(input, 1, 32, 2, type, 0x11, new KdbxResourceLimits()));
    }

    [Theory]
    [InlineData("missing", false)]
    [InlineData("valid", false)]
    [InlineData("bad-base64", true)]
    [InlineData("different", true)]
    [InlineData("duplicate", true)]
    public void LegacyHeaderHashIsVerifiedBeforeModelInstallation(string scenario, bool reject)
    {
        byte[] expected = SHA256.HashData("header"u8);
        string value = Convert.ToBase64String(expected);
        string hashes = scenario switch
        {
            "missing" => "",
            "valid" => $"<HeaderHash>{value}</HeaderHash>",
            "bad-base64" => "<HeaderHash>!</HeaderHash>",
            "different" => $"<HeaderHash>{Convert.ToBase64String(new byte[32])}</HeaderHash>",
            _ => $"<HeaderHash>{value}</HeaderHash><HeaderHash>{value}</HeaderHash>"
        };
        using var db = KdbxDatabase.Create("pass", Settings(3, 1));
        using var xml = new MemoryStream(Encoding.UTF8.GetBytes($"<KeePassFile><Meta>{hashes}</Meta><Root><Group><Name>Loaded</Name></Group></Root></KeePassFile>"));
        var reader = new KdbxXmlReader(db, new ProtectedStream(ProtectedStreamAlgorithm.Salsa20, new byte[32]), false, expectedHeaderHash: expected);
        if (reject)
        {
            var error = Assert.Throws<InvalidDataException>(() => reader.ReadFrom(xml));
            Assert.True(KdbxFailure.TryClassify(error, out var code));
            Assert.Equal(KdbxErrorCode.Integrity, code);
            Assert.Equal("Root", db.RootGroup.Name);
        }
        else
        {
            reader.ReadFrom(xml);
            Assert.Equal("Loaded", db.RootGroup.Name);
            Assert.Equal(scenario == "missing", db.HasUnsupportedContent);
        }
    }

    [Fact]
    public void VariantDictionaryMinorVersionIsReadableButUnknownMajorIsRejected()
    {
        byte[] raw = new VariantMap(new Dictionary<string, object> { ["x"] = 42u }, 0x0101).Serialize();
        var map = VariantMap.Read(raw);
        Assert.Equal((ushort)0x0101, map.Version);
        Assert.Equal(42u, Assert.IsType<uint>(map["x"]));
        Assert.Equal(raw, map.Serialize());
        raw[1] = 2;
        Assert.Throws<FormatException>(() => VariantMap.Read(raw));
    }

    [Theory]
    [InlineData(3, 0)]
    [InlineData(3, 2)]
    [InlineData(4, 2)]
    public void UnknownMinorVersionHeaderIsReadOnly(int major, int minor)
    {
        var header = KdbxHeader.CreateNew(v4: major == 4);
        using var stream = new MemoryStream();
        header.Write(stream);
        byte[] bytes = stream.ToArray();
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(8), (ushort)minor);
        using var reader = new BinaryReader(new MemoryStream(bytes));
        var loaded = KdbxHeader.Read(reader);
        Assert.True(loaded.HasUnsupportedContent);
        Assert.Equal(new KdbxVersion((ushort)major, (ushort)minor), loaded.Version);
        var settings = KdbxSettings.FromHeader(loaded, ProtectedStreamAlgorithm.Salsa20);
        Assert.True(settings.HasUnsupportedHeaderContent);
    }

    [Fact]
    public void UnsupportedMajorVersionIsRejectedBeforeFieldParsing()
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true);
        writer.Write(0x9AA2D903u); writer.Write(0xB54BFB67u); writer.Write(0x00050000u);
        stream.Position = 0;
        using var reader = new BinaryReader(stream);
        Assert.Throws<NotSupportedException>(() => KdbxHeader.Read(reader));
    }

    [Fact]
    public void LegacyCommentRoundTripsAndIsProtectedByHeaderHash()
    {
        using var source = KdbxDatabase.Create("pass", Settings(3, 1));
        byte[] comment = [10, 20, 30];
        source.Settings.LegacyHeaderComment = comment;
        comment[0] = 99;
        source.Settings.LegacyHeaderComment![0] = 99;
        using var file = new MemoryStream();
        new KdbxWriter(source).WriteTo(file);
        byte[] wire = file.ToArray();
        // First field is the comment, after the signature and wire version.
        Assert.Equal((byte)1, wire[12]);
        Assert.Equal((ushort)3, BinaryPrimitives.ReadUInt16LittleEndian(wire.AsSpan(13)));
        using var key = new CompositeKey("pass");
        using var opened = new KdbxDatabase(key);
        file.Position = 0;
        new KdbxReader(opened).ReadFrom(file);
        Assert.Equal(new byte[] { 10, 20, 30 }, opened.Settings.LegacyHeaderComment);
        Assert.False(opened.HasUnsupportedContent);
        wire[15] ^= 1;
        using var damaged = new MemoryStream(wire);
        using var target = new KdbxDatabase(key);
        var error = Assert.Throws<InvalidDataException>(() => new KdbxReader(target).ReadFrom(damaged));
        Assert.True(KdbxFailure.TryClassify(error, out var code));
        Assert.Equal(KdbxErrorCode.Integrity, code);
        Assert.Throws<ArgumentOutOfRangeException>(() => source.Settings.LegacyHeaderComment = new byte[65536]);
        source.Settings.LegacyHeaderComment = null;
        Assert.Null(source.Settings.LegacyHeaderComment);
    }

    [Fact]
    public void V3IndependentFixtureHeaderHashRejectsTamperedComment()
    {
        byte[] original = File.ReadAllBytes(Helpers.Rsc("SimplePasswordV3_ChaCha20.kdbx"));
        // Insert a valid comment after the version. The original ciphertext is unchanged,
        // so the stored encrypted HeaderHash must be the check that fails.
        byte[] changed = [.. original[..12], 1, 1, 0, 42, .. original[12..]];
        using var stream = new MemoryStream(changed);
        using var key = new CompositeKey("password123");
        using var target = new KdbxDatabase(key);
        var error = Assert.Throws<InvalidDataException>(() => new KdbxReader(target).ReadFrom(stream));
        Assert.True(KdbxFailure.TryClassify(error, out var code));
        Assert.Equal(KdbxErrorCode.Integrity, code);
        Assert.Throws<InvalidOperationException>(() => _ = target.RootGroup);
    }

    [Fact]
    public void ConversionDoesNotDiscardLegacySubsecondTimestamps()
    {
        using var db = KdbxDatabase.Create("pass", Settings(3, 1));
        db.RootGroup.Times = new Times { CreationTime = DateTime.UnixEpoch.AddTicks(1) };
        db.Settings.TargetVersion = new KdbxVersion(4, 0);
        Assert.Contains("Time.PrecisionRequiresV3", db.GetSaveCompatibilityIssues());
        using var output = new MemoryStream();
        Assert.Equal(KdbxErrorCode.DataLossRisk, Assert.Throws<KdbxException>(() => new KdbxWriter(db).WriteTo(output)).Code);
        Assert.Equal(0, output.Length);
    }

    [Fact]
    public void UnsupportedKdfCannotBeWrittenEvenWhenItsTransformWorks()
    {
        using var db = KdbxDatabase.Create("pass", Settings(4, 0));
        db.Settings.Kdf = new UnsupportedKdf();
        Assert.Contains("Kdf.Unsupported", db.GetSaveCompatibilityIssues());
        using var output = new MemoryStream();
        Assert.Throws<NotSupportedException>(() => new KdbxWriter(db).WriteTo(output));
    }

    private sealed class UnsupportedKdf : IKdf
    {
        public byte[] Transform(byte[] rawKey) => rawKey.ToArray();
    }
}
