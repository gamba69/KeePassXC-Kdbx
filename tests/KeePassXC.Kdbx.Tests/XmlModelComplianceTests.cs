using System.Text;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

public sealed class XmlModelComplianceTests
{
    private static readonly DateTime Stamp = new(2025, 1, 2, 3, 4, 5, DateTimeKind.Utc);

    private static KdbxDatabase Create(int major = 4, int minor = 1) => KdbxDatabase.Create("synthetic", new KdbxSettings
    {
        Format = major == 3 ? KdbxFormat.Kdbx3 : KdbxFormat.Kdbx4,
        SaveVersionMode = KdbxSaveVersionMode.Explicit,
        TargetVersion = new KdbxVersion((ushort)major, (ushort)minor),
        Kdf = new AesKdf(new byte[32], 16),
        Cipher = CipherAlgorithm.Aes256Cbc,
        InnerStreamAlgorithm = ProtectedStreamAlgorithm.Salsa20
    });

    private static KdbxDatabase RoundTrip(KdbxDatabase db)
    {
        using var stream = new MemoryStream();
        new KdbxWriter(db).WriteTo(stream);
        stream.Position = 0;
        var copy = new KdbxDatabase(new CompositeKey("synthetic"));
        try { new KdbxReader(copy).ReadFrom(stream); return copy; }
        catch { copy.Dispose(); throw; }
    }

    [Theory]
    [InlineData(3, 1)]
    [InlineData(4, 0)]
    [InlineData(4, 1)]
    public void StandardModelPreservesMetadataAndTombstones(int major, int minor)
    {
        using var db = Create(major, minor);
        var id = Guid.NewGuid();
        var m = db.Metadata;
        m.Generator = "Synthetic";
        m.NameChanged = m.DescriptionChanged = m.DefaultUserNameChanged = m.MasterKeyChanged = m.RecycleBinChanged = m.EntryTemplatesGroupChanged = Stamp;
        m.MaintenanceHistoryDays = 42;
        m.Color = "#123456";
        m.MasterKeyChangeRec = 123;
        m.MasterKeyChangeForce = -1;
        m.MasterKeyChangeForceOnce = true;
        m.EntryTemplatesGroup = m.LastSelectedGroup = m.LastTopVisibleGroup = id;
        m.ProtectTitle = m.ProtectUserName = m.ProtectUrl = true;
        m.ProtectNotes = false;
        m.CustomData.Add(new CustomDataItem { Key = "test", Value = "value" });
        db.RootGroup.DefaultAutoTypeSequence = "{USERNAME}";
        db.RootGroup.LastTopVisibleEntry = id;
        db.RootGroup.Times.UsageCount64 = ulong.MaxValue;
        db.DeletedObjects.Add(new DeletedObject { Uuid = id, DeletionTime = Stamp });
        if (major == 4)
        {
            m.SettingsChanged = Stamp;
            db.RootGroup.CustomData.Add(new CustomDataItem { Key = "group", Value = "data" });
        }
        var entry = new Entry { Password = "synthetic-secret" };
        db.RootGroup.AddEntry(entry);
        if (major == 4) entry.CustomData.Add(new CustomDataItem { Key = "entry", Value = "data" });
        if (major == 4 && minor == 1)
        {
            m.CustomData[0].LastModificationTime = Stamp;
            db.RootGroup.Tags = "tag";
            db.RootGroup.PreviousParentGroup = id;
            entry.PreviousParentGroup = id;
            entry.QualityCheck = false;
        }
        Assert.Empty(db.GetSaveCompatibilityIssues());
        using var copy = RoundTrip(db);
        Assert.False(copy.HasUnsupportedContent);
        Assert.Equal(m.Generator, copy.Metadata.Generator);
        Assert.Equal(m.NameChanged, copy.Metadata.NameChanged);
        Assert.Equal(m.DescriptionChanged, copy.Metadata.DescriptionChanged);
        Assert.Equal(m.DefaultUserNameChanged, copy.Metadata.DefaultUserNameChanged);
        Assert.Equal(m.MasterKeyChanged, copy.Metadata.MasterKeyChanged);
        Assert.Equal(m.RecycleBinChanged, copy.Metadata.RecycleBinChanged);
        Assert.Equal(m.EntryTemplatesGroupChanged, copy.Metadata.EntryTemplatesGroupChanged);
        Assert.Equal(m.MaintenanceHistoryDays, copy.Metadata.MaintenanceHistoryDays);
        Assert.Equal(m.Color, copy.Metadata.Color);
        Assert.Equal(m.MasterKeyChangeRec, copy.Metadata.MasterKeyChangeRec);
        Assert.Equal(m.MasterKeyChangeForce, copy.Metadata.MasterKeyChangeForce);
        Assert.Equal(m.MasterKeyChangeForceOnce, copy.Metadata.MasterKeyChangeForceOnce);
        Assert.Equal(m.EntryTemplatesGroup, copy.Metadata.EntryTemplatesGroup);
        Assert.Equal(m.LastSelectedGroup, copy.Metadata.LastSelectedGroup);
        Assert.Equal(m.LastTopVisibleGroup, copy.Metadata.LastTopVisibleGroup);
        Assert.Equal(m.ProtectTitle, copy.Metadata.ProtectTitle);
        Assert.Equal(m.ProtectUserName, copy.Metadata.ProtectUserName);
        Assert.Equal(m.ProtectUrl, copy.Metadata.ProtectUrl);
        Assert.Equal(m.ProtectNotes, copy.Metadata.ProtectNotes);
        Assert.Equal(m.SettingsChanged, copy.Metadata.SettingsChanged);
        Assert.Equal(m.CustomData[0].Value, Assert.Single(copy.Metadata.CustomData).Value);
        Assert.Equal(m.CustomData[0].LastModificationTime, copy.Metadata.CustomData[0].LastModificationTime);
        Assert.Equal(db.RootGroup.DefaultAutoTypeSequence, copy.RootGroup.DefaultAutoTypeSequence);
        Assert.Equal(db.RootGroup.LastTopVisibleEntry, copy.RootGroup.LastTopVisibleEntry);
        Assert.Equal(ulong.MaxValue, copy.RootGroup.Times.UsageCount64);
        Assert.Equal(ulong.MaxValue, copy.RootGroup.Times.Clone().UsageCount64);
        Assert.Throws<OverflowException>(() => { _ = copy.RootGroup.Times.UsageCount; });
        Assert.Equal(id, Assert.Single(copy.DeletedObjects).Uuid);
        Assert.Equal(Stamp, copy.DeletedObjects[0].DeletionTime);
        Assert.Equal(db.RootGroup.CustomData.Count, copy.RootGroup.CustomData.Count);
        Assert.Equal(db.RootGroup.Tags, copy.RootGroup.Tags);
        Assert.Equal(db.RootGroup.PreviousParentGroup, copy.RootGroup.PreviousParentGroup);
        var copiedEntry = Assert.Single(copy.RootGroup.Entries);
        Assert.Equal(entry.Password, copiedEntry.Password);
        Assert.Equal(entry.CustomData.Count, copiedEntry.CustomData.Count);
        Assert.Equal(entry.PreviousParentGroup, copiedEntry.PreviousParentGroup);
        Assert.Equal(entry.QualityCheck, copiedEntry.QualityCheck);
    }

    [Theory]
    [InlineData("settings", "Xml.MetadataRequiresV4", 3, 1)]
    [InlineData("group-custom", "Xml.MetadataRequiresV4", 3, 1)]
    [InlineData("entry-custom", "Xml.MetadataRequiresV4", 3, 1)]
    [InlineData("tags", "Xml.MetadataRequiresV41", 4, 0)]
    [InlineData("quality", "Xml.MetadataRequiresV41", 4, 0)]
    [InlineData("parent", "Xml.MetadataRequiresV41", 4, 0)]
    [InlineData("custom-time", "Xml.MetadataRequiresV41", 4, 0)]
    [InlineData("entry-time", "Xml.CustomDataTimeUnsupported", 4, 1)]
    public void NewFeaturesAreNeverSilentlyDowngraded(string feature, string issue, int major, int minor)
    {
        using var db = Create(major, minor);
        var entry = new Entry(); db.RootGroup.AddEntry(entry);
        switch (feature)
        {
            case "settings": db.Metadata.SettingsChanged = Stamp; break;
            case "group-custom": db.RootGroup.CustomData.Add(new CustomDataItem()); break;
            case "entry-custom": entry.CustomData.Add(new CustomDataItem()); break;
            case "tags": db.RootGroup.Tags = "tag"; break;
            case "quality": entry.QualityCheck = false; break;
            case "parent": entry.PreviousParentGroup = Guid.NewGuid(); break;
            case "custom-time": db.Metadata.CustomData.Add(new CustomDataItem { LastModificationTime = Stamp }); break;
            case "entry-time": entry.CustomData.Add(new CustomDataItem { LastModificationTime = Stamp }); break;
        }
        Assert.Contains(issue, db.GetSaveCompatibilityIssues());
    }

    [Fact]
    public void HistoryCloneDoesNotAliasNewCustomData()
    {
        using var db = Create();
        var e = new Entry { QualityCheck = false, PreviousParentGroup = Guid.NewGuid() };
        e.CustomData.Add(new CustomDataItem { Key = "x", Value = "before" });
        db.RootGroup.AddEntry(e);
        db.Metadata.HistoryMaxItems = -1;
        e.Update(item => item.CustomData[0].Value = "after");
        var snapshot = Assert.Single(e.History);
        Assert.Equal("before", snapshot.CustomData[0].Value);
        Assert.Equal(e.QualityCheck, snapshot.QualityCheck);
        var clone = e.Clone();
        clone.CustomData[0].Value = "clone";
        Assert.Equal("after", e.CustomData[0].Value);
        db.RootGroup.CustomData.Add(new CustomDataItem { Key = "x", Value = "group" });
        var g = db.RootGroup.Clone();
        g.CustomData[0].Value = "copy";
        Assert.Equal("group", db.RootGroup.CustomData[0].Value);
    }

    [Fact]
    public void DeletingTwiceRecyclesThenRecordsTombstones()
    {
        using var db = Create();
        var g = new Group(); var e = new Entry();
        g.AddEntry(e); db.RootGroup.AddGroup(g);
        g.Delete();
        Assert.NotEqual(Guid.Empty, db.Metadata.RecycleBinUuid);
        Assert.Empty(db.DeletedObjects);
        g.Delete();
        Assert.Contains(db.DeletedObjects, x => x.Uuid == g.Uuid);
        Assert.Contains(db.DeletedObjects, x => x.Uuid == e.Uuid);
        using var copy = RoundTrip(db);
        Assert.Equal(2, copy.DeletedObjects.Count);
    }

    [Fact]
    public void ProtectedHistoryIsReadInActualDocumentOrder()
    {
        using var db = Create();
        var key = new byte[32];
        var encode = new ProtectedStream(ProtectedStreamAlgorithm.Salsa20, key);
        string history = Convert.ToBase64String(encode.Process(Encoding.UTF8.GetBytes("old")));
        string current = Convert.ToBase64String(encode.Process(Encoding.UTF8.GetBytes("new")));
        string xml = $"<KeePassFile><Root><Group><Entry><History><Entry><String><Key>Password</Key><Value Protected='True'>{history}</Value></String></Entry></History><String><Key>Password</Key><Value Protected='True'>{current}</Value></String></Entry></Group></Root></KeePassFile>";
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(xml));
        new KdbxXmlReader(db, new ProtectedStream(ProtectedStreamAlgorithm.Salsa20, key), true).ReadFrom(stream);
        var e = Assert.Single(db.RootGroup.Entries);
        Assert.Equal("old", Assert.Single(e.History).Password);
        Assert.Equal("new", e.Password);
        Assert.False(db.HasUnsupportedContent);
    }

    [Theory]
    [InlineData("<Meta><CustomData><Item><Key>a</Key><Value>b</Value></Item><Item><Key>a</Key><Value>c</Value></Item></CustomData></Meta>", "<Group/>")]
    [InlineData("", "<Group><Entry><History><Unknown Ref='0'/></History></Entry></Group>")]
    [InlineData("", "<Group><Entry><History/><History/></Entry></Group>")]
    [InlineData("", "<Group><Unknown Ref='0'/><Name>known</Name></Group>")]
    [InlineData("", "<Unknown Ref='0'/><Group/>")]
    public void StreamingReaderStillRejectsLossyRewrites(string meta, string root)
    {
        using var db = Create();
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes($"<KeePassFile>{meta}<Root>{root}</Root></KeePassFile>"));
        new KdbxXmlReader(db, new ProtectedStream(ProtectedStreamAlgorithm.Salsa20, new byte[32]), true).ReadFrom(stream);
        Assert.True(db.HasUnsupportedContent);
    }
    [Theory]
    [InlineData("<KeePassFile><Root/></KeePassFile>")]
    [InlineData("<KeePassFile><Root><Group><Entry><String><Key>x</Key><Value>a</Value></String><String><Key>x</Key><Value>b</Value></String></Entry></Group></Root></KeePassFile>")]
    public void MalformedStreamDoesNotInstallPartialModel(string xml)
    {
        using var db = Create();
        var original = db.RootGroup;
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(xml));
        Assert.Throws<InvalidDataException>(() => new KdbxXmlReader(db, new ProtectedStream(ProtectedStreamAlgorithm.Salsa20, new byte[32]), true).ReadFrom(stream));
        Assert.Same(original, db.RootGroup);
    }

    [Fact]
    public void TerminalVerificationMustSucceedBeforePublishingModel()
    {
        using var db = Create();
        var original = db.RootGroup;
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes("<KeePassFile><Root><Group><Name>new</Name></Group></Root></KeePassFile>"));
        var reader = new KdbxXmlReader(db, new ProtectedStream(ProtectedStreamAlgorithm.Salsa20, new byte[32]), true);
        Assert.Throws<InvalidDataException>(() => reader.ReadFrom(stream, () => throw new InvalidDataException("synthetic terminal failure")));
        Assert.Same(original, db.RootGroup);
    }

    [Fact]
    public void DuplicateCustomDataCannotBeSerialized()
    {
        using var db = Create();
        db.Metadata.CustomData.Add(new CustomDataItem { Key = "duplicate", Value = "a" });
        db.Metadata.CustomData.Add(new CustomDataItem { Key = "duplicate", Value = "b" });
        var error = Assert.Throws<InvalidDataException>(() => WriteModelValidation.Validate(db, db.ResourceLimits, default));
        Assert.True(KdbxFailure.TryClassify(error, out var code));
        Assert.Equal(KdbxErrorCode.DataLossRisk, code);
    }

    [Fact]
    public void MinimumCompatibleSelectsVersionForNewXmlFeatures()
    {
        using var db = Create();
        db.Settings.SaveVersionMode = KdbxSaveVersionMode.MinimumCompatible;
        Assert.Equal(new KdbxVersion(3, 1), db.GetTargetVersion());
        db.RootGroup.CustomData.Add(new CustomDataItem { Key = "x" });
        Assert.Equal(new KdbxVersion(4, 0), db.GetTargetVersion());
        db.RootGroup.Tags = "tag";
        Assert.Equal(new KdbxVersion(4, 1), db.GetTargetVersion());
    }
}
