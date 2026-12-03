using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

public sealed class FormatDataIntegrityTests
{
    private static KdbxDatabase Create(int major, int minor) => KdbxDatabase.Create("synthetic", new KdbxSettings
    {
        Format = major == 3 ? KdbxFormat.Kdbx3 : KdbxFormat.Kdbx4,
        SaveVersionMode = KdbxSaveVersionMode.Explicit,
        TargetVersion = new KdbxVersion((ushort)major, (ushort)minor),
        Kdf = new AesKdf(new byte[32], 16),
        Cipher = CipherAlgorithm.Aes256Cbc
    });

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void FractionalTimestampCannotBeSilentlyWrittenToV4(int minor)
    {
        using var db = Create(4, minor);
        db.RootGroup.Times.CreationTime = DateTime.UnixEpoch.AddTicks(1);
        Assert.Contains("Time.PrecisionRequiresV3", db.GetSaveCompatibilityIssues());
        using var output = new MemoryStream();
        var error = Assert.Throws<KdbxException>(() => new KdbxWriter(db).WriteTo(output));
        Assert.Equal(KdbxErrorCode.DataLossRisk, error.Code);
        Assert.Equal(0L, output.Length);
        db.RootGroup.Times.CreationTime = DateTime.UnixEpoch;
        Assert.DoesNotContain("Time.PrecisionRequiresV3", db.GetSaveCompatibilityIssues());
        new KdbxWriter(db).WriteTo(output);
        Assert.True(output.Length > 0);
    }

    [Fact]
    public void FractionalTimestampRemainsExactInV3()
    {
        using var db = Create(3, 1);
        var timestamp = DateTime.UnixEpoch.AddTicks(1234567);
        db.RootGroup.Times.CreationTime = timestamp;
        Assert.Empty(db.GetSaveCompatibilityIssues());
        using var output = new MemoryStream();
        new KdbxWriter(db).WriteTo(output);
        output.Position = 0;
        using var key = new CompositeKey("synthetic");
        using var copy = new KdbxDatabase(key);
        new KdbxReader(copy).ReadFrom(output);
        Assert.Equal(timestamp, copy.RootGroup.Times.CreationTime);
    }

    [Theory]
    [InlineData(3, 1)]
    [InlineData(4, 0)]
    [InlineData(4, 1)]
    public void DuplicateAttachmentNamesAreRejectedInCurrentAndHistoricalEntries(int major, int minor)
    {
        using var db = Create(major, minor);
        var entry = new Entry { Title = "synthetic" };
        db.RootGroup.AddEntry(entry);
        var history = new Entry { Uuid = entry.Uuid };
        entry.History.Add(history);
        entry.Binaries.Add(new EntryBinary { Name = "file.bin", Data = [1] });
        history.Binaries.Add(new EntryBinary { Name = "file.bin", Data = [2] });
        Assert.Empty(db.GetSaveCompatibilityIssues()); // Same name across snapshots is valid.
        history.Binaries.Add(new EntryBinary { Name = "file.bin", Data = [3] });
        Assert.Contains("Binary.DuplicateName", db.GetSaveCompatibilityIssues());
        using var output = new MemoryStream();
        Assert.Equal(KdbxErrorCode.DataLossRisk, Assert.Throws<KdbxException>(() => new KdbxWriter(db).WriteTo(output)).Code);
        Assert.Equal(0L, output.Length);
        Assert.Equal(2, history.Binaries.Count);
        history.Binaries[1].Name = "File.bin"; // Case-sensitive, distinct name.
        Assert.Empty(db.GetSaveCompatibilityIssues());
        entry.Binaries.Add(new EntryBinary { Name = "file.bin", Data = [4] });
        Assert.Contains("Binary.DuplicateName", db.GetSaveCompatibilityIssues());
        Assert.Equal(KdbxErrorCode.DataLossRisk, Assert.Throws<KdbxException>(() => new KdbxWriter(db).WriteTo(output)).Code);
        Assert.Equal(0L, output.Length);
    }

    [Fact]
    public void FailedPrecisionPreflightDoesNotReplaceExistingFile()
    {
        string directory = Directory.CreateTempSubdirectory("kdbx-format-integrity-").FullName;
        try
        {
            string path = Path.Combine(directory, "vault.kdbx");
            using var db = Create(4, 1);
            db.SaveAs(path);
            byte[] original = File.ReadAllBytes(path);
            db.RootGroup.Times.CreationTime = DateTime.UnixEpoch.AddTicks(1);
            Assert.Equal(KdbxErrorCode.DataLossRisk, Assert.Throws<KdbxException>(() => db.Save()).Code);
            Assert.Equal(original, File.ReadAllBytes(path));
            Assert.Empty(Directory.GetFiles(directory, ".kdbx-*.tmp"));
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public void DecodingDuplicateAttachmentNamesRetainsBothValuesUntilExplicitRepair()
    {
        using var db = Create(4, 1);
        string rootId = Convert.ToBase64String(Guid.NewGuid().ToByteArray());
        string entryId = Convert.ToBase64String(Guid.NewGuid().ToByteArray());
        string xml = $"<KeePassFile><Meta/><Root><Group><UUID>{rootId}</UUID><Entry><UUID>{entryId}</UUID>" +
            "<Binary><Key>file.bin</Key><Value>AQ==</Value></Binary>" +
            "<Binary><Key>file.bin</Key><Value>Ag==</Value></Binary>" +
            "</Entry></Group></Root></KeePassFile>";
        using var input = new MemoryStream(System.Text.Encoding.UTF8.GetBytes(xml));
        new KdbxXmlReader(db, new ProtectedStream(ProtectedStreamAlgorithm.Salsa20, new byte[32]), true).ReadFrom(input);
        var entry = Assert.Single(db.RootGroup.Entries);
        Assert.Collection(entry.Binaries,
            first => Assert.Equal(new byte[] { 1 }, first.Data),
            second => Assert.Equal(new byte[] { 2 }, second.Data));
        Assert.Contains("Binary.DuplicateName", db.GetSaveCompatibilityIssues());
        entry.Binaries[1].Name = "other.bin";
        Assert.DoesNotContain("Binary.DuplicateName", db.GetSaveCompatibilityIssues());
    }

    [Fact]
    public void UuidReferenceUsesXmlBytesAndNeverResolvesDetachedOrAmbiguousEntries()
    {
        using var db = Create(4, 1);
        const string firstHex = "00112233445566778899AABBCCDDEEFF";
        const string secondHex = "102132435465768798A9BACBDCEDFE0F";
        var target = new Entry { Uuid = new Guid(Convert.FromHexString(firstHex)), Password = "synthetic-target" };
        var source = new Entry { Notes = $"{{REF:P@I:{firstHex}}}" };
        var group = new Group { Name = "nested" };
        group.AddEntry(target);
        db.RootGroup.AddGroup(group);
        db.RootGroup.AddEntry(source);
        Assert.Equal("synthetic-target", db.ResolveField(source, "Notes"));
        source.Notes = $"{{REF:I@I:{firstHex.ToLowerInvariant()}}}";
        Assert.Equal(firstHex, db.ResolveField(source, "Notes"));
        target.Uuid = new Guid(Convert.FromHexString(secondHex));
        source.Notes = $"{{REF:P@I:{firstHex}}}";
        Assert.Equal(source.Notes, db.ResolveField(source, "Notes"));
        source.Notes = $"{{REF:P@I:{secondHex}}}";
        Assert.Equal("synthetic-target", db.ResolveField(source, "Notes"));
        var duplicate = new Entry { Uuid = target.Uuid, Password = "synthetic-duplicate" };
        group.AddEntry(duplicate);
        Assert.Equal(source.Notes, db.ResolveField(source, "Notes"));
        group.RemoveEntry(duplicate);
        Assert.Equal("synthetic-target", db.ResolveField(source, "Notes"));
        group.RemoveEntry(target);
        Assert.Equal(source.Notes, db.ResolveField(source, "Notes"));
        source.Notes = "{REF:P@I:GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG}";
        Assert.Equal(source.Notes, db.ResolveField(source, "Notes"));
    }

    [Theory]
    [InlineData(3, 1)]
    [InlineData(4, 0)]
    [InlineData(4, 1)]
    public void UuidReferenceResolvesAfterEncryptedRoundTrip(int major, int minor)
    {
        using var db = Create(major, minor);
        const string hex = "0123456789ABCDEF1020304050607080";
        var target = new Entry { Uuid = new Guid(Convert.FromHexString(hex)), Password = "synthetic-target" };
        db.RootGroup.AddEntry(target);
        db.RootGroup.AddEntry(new Entry { Title = "source", Notes = $"{{REF:P@I:{hex}}}" });
        using var output = new MemoryStream();
        new KdbxWriter(db).WriteTo(output);
        output.Position = 0;
        using var key = new CompositeKey("synthetic");
        using var copy = new KdbxDatabase(key);
        new KdbxReader(copy).ReadFrom(output);
        var source = Assert.IsType<Entry>(copy.FindEntry("source"));
        Assert.Equal($"{{REF:P@I:{hex}}}", source.Notes);
        Assert.Equal("synthetic-target", copy.ResolveField(source, "Notes"));
    }
}
