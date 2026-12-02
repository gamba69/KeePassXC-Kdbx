using System.Text;
using System.Xml.Linq;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

public sealed class DataModelFinalizationTests
{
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

    private static void ReadXml(KdbxDatabase db, string xml)
    {
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(xml));
        new KdbxXmlReader(db, new ProtectedStream(ProtectedStreamAlgorithm.Salsa20, new byte[32]), true).ReadFrom(input);
    }

    private static XElement WriteXml(KdbxDatabase db)
    {
        using var output = new MemoryStream();
        new KdbxXmlWriter(db, new ProtectedStream(ProtectedStreamAlgorithm.Salsa20, new byte[32]), true).WriteTo(output);
        output.Position = 0;
        return XElement.Load(output);
    }

    [Theory]
    [InlineData(3, 1)]
    [InlineData(4, 0)]
    [InlineData(4, 1)]
    public void MixedOrderSurvivesEncryptedRoundTripAndClone(int major, int minor)
    {
        using var db = Create(major, minor);
        var root = db.RootGroup;
        var a = new Group { Name = "a" };
        var b = new Entry { Title = "b", Password = "first" };
        var c = new Group { Name = "c" };
        var d = new Entry { Title = "d", Password = "second" };
        root.AddGroup(a); root.AddEntry(b); root.AddGroup(c); root.AddEntry(d);
        root.ReorderChild(d, 0);
        root.ReorderChild(a, 3);
        root.ReorderChild(a, 3); // no-op
        Assert.Equal(new object[] { d, b, c, a }, root.Children);
        Assert.Equal(new[] { d, b }, root.Entries);
        Assert.Equal(new[] { c, a }, root.Groups);
        root.LastTopVisibleEntry = b.Uuid;
        using var copy = RoundTrip(db);
        Assert.False(copy.HasUnsupportedContent);
        Assert.Equal(new[] { "d", "b", "c", "a" }, Names(copy.RootGroup));
        Assert.Equal("second", copy.RootGroup.Entries[0].Password);
        Assert.Equal("first", copy.RootGroup.Entries[1].Password);
        var clone = root.Clone();
        Assert.Equal(Names(root), Names(clone));
        Assert.Equal(clone.Entries[1].Uuid, clone.LastTopVisibleEntry);
        Assert.NotEqual(b.Uuid, clone.Entries[1].Uuid);
        root.RemoveEntry(b);
        root.RemoveGroup(c);
        Assert.Equal(new object[] { d, a }, root.Children);
        Assert.Equal(Guid.Empty, root.LastTopVisibleEntry);
    }

    private static string[] Names(Group group) => group.Children.Select(child => child is Entry entry ? entry.Title : ((Group)child).Name).ToArray();

    [Fact]
    public void ReorderRejectsInvalidChildAndIndex()
    {
        var group = new Group(); var child = new Entry(); group.AddEntry(child);
        Assert.Throws<ArgumentNullException>(() => group.ReorderChild(null!, 0));
        Assert.Throws<ArgumentException>(() => group.ReorderChild(new Entry(), 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => group.ReorderChild(child, -1));
        Assert.Throws<ArgumentOutOfRangeException>(() => group.ReorderChild(child, 1));
        Assert.Same(child, Assert.Single(group.Children));
    }

    [Theory]
    [InlineData(null, null, true)]
    [InlineData(false, null, false)]
    [InlineData(false, true, true)]
    [InlineData(true, false, false)]
    public void GroupPolicyUsesNearestExplicitValue(bool? parent, bool? child, bool expected)
    {
        var root = new Group { EnableAutoType = parent, EnableSearching = parent, DefaultAutoTypeSequence = "root" };
        var nested = new Group { EnableAutoType = child, EnableSearching = child };
        var entry = new Entry(); root.AddGroup(nested); nested.AddEntry(entry);
        Assert.Equal(expected, nested.EffectiveAutoTypeEnabled);
        Assert.Equal(expected, nested.EffectiveSearchingEnabled);
        Assert.Equal(expected, entry.EffectiveAutoTypeEnabled);
        Assert.Equal(expected, entry.EffectiveSearchingEnabled);
        Assert.Equal("root", entry.EffectiveAutoTypeSequence);
        nested.DefaultAutoTypeSequence = "";
        Assert.Equal("root", nested.EffectiveAutoTypeSequence);
        nested.DefaultAutoTypeSequence = "nested";
        Assert.Equal("nested", entry.EffectiveAutoTypeSequence);
        entry.AutoType.DefaultSequence = "entry";
        entry.AutoType.Enabled = false;
        Assert.Equal("entry", entry.EffectiveAutoTypeSequence);
        Assert.False(entry.EffectiveAutoTypeEnabled);
        Assert.Equal("", new Group().EffectiveAutoTypeSequence);
        Assert.Equal("", new Entry().EffectiveAutoTypeSequence);
    }

    [Theory]
    [InlineData(3, 1, false)]
    [InlineData(4, 0, false)]
    [InlineData(4, 1, true)]
    public void RecycleAndRestoreRetainVersionAndIdentity(int major, int minor, bool previousParent)
    {
        using var db = Create(major, minor);
        var parent = new Group { Name = "original" };
        var child = new Group { Name = "child" };
        var entry = new Entry { Title = "entry" };
        db.RootGroup.AddGroup(parent); parent.AddEntry(entry); parent.AddGroup(child);
        entry.Delete(); child.Delete();
        var bin = db.GetRecycleBin(); Assert.NotNull(bin);
        Assert.False(bin.EffectiveAutoTypeEnabled); Assert.False(bin.EffectiveSearchingEnabled);
        Assert.Equal(previousParent ? parent.Uuid : (Guid?)null, entry.PreviousParentGroup);
        Assert.Equal(previousParent ? parent.Uuid : (Guid?)null, child.PreviousParentGroup);
        Assert.NotEqual(DateTime.MinValue, entry.Times.LocationChanged);
        Assert.NotEqual(DateTime.MinValue, child.Times.LocationChanged);
        Assert.Empty(db.DeletedObjects);
        using var copy = RoundTrip(db);
        Assert.Equal(new KdbxVersion((ushort)major, (ushort)minor), copy.Version);
        var restoredParent = copy.FindGroup("original"); Assert.NotNull(restoredParent);
        var restoredChild = copy.FindGroup("child"); Assert.NotNull(restoredChild);
        var restoredEntry = copy.FindEntry("entry"); Assert.NotNull(restoredEntry);
        restoredEntry.RestoreFromRecycleBin(previousParent ? null : restoredParent);
        restoredChild.RestoreFromRecycleBin(previousParent ? null : restoredParent);
        Assert.Same(restoredParent, restoredEntry.ParentGroup);
        Assert.Same(restoredParent, restoredChild.ParentGroup);
        Assert.Equal(entry.Uuid, restoredEntry.Uuid);
        Assert.Equal(child.Uuid, restoredChild.Uuid);
        Assert.Empty(copy.DeletedObjects);
        Assert.Empty(copy.GetSaveCompatibilityIssues());
    }

    [Fact]
    public void MissingPreviousParentFallsBackToRootAndInvalidDestinationsDoNotDetach()
    {
        using var db = Create(); using var other = Create();
        var parent = new Group(); var entry = new Entry(); var child = new Group();
        db.RootGroup.AddGroup(parent); parent.AddEntry(entry); parent.AddGroup(child);
        entry.Delete(); child.Delete(); parent.Delete(); parent.Delete();
        var bin = db.GetRecycleBin(); Assert.NotNull(bin);
        Assert.Throws<InvalidOperationException>(() => entry.RestoreFromRecycleBin(bin));
        Assert.Throws<InvalidOperationException>(() => child.RestoreFromRecycleBin(child));
        Assert.Throws<InvalidOperationException>(() => child.RestoreFromRecycleBin(other.RootGroup));
        Assert.Throws<InvalidOperationException>(() => bin.RestoreFromRecycleBin());
        Assert.Same(bin, entry.ParentGroup); Assert.Same(bin, child.ParentGroup);
        entry.RestoreFromRecycleBin(); child.RestoreFromRecycleBin();
        Assert.Same(db.RootGroup, entry.ParentGroup); Assert.Same(db.RootGroup, child.ParentGroup);
        Assert.Throws<InvalidOperationException>(() => entry.RestoreFromRecycleBin());
        Assert.Throws<InvalidOperationException>(() => child.RestoreFromRecycleBin());
        Assert.Throws<InvalidOperationException>(() => new Entry().RestoreFromRecycleBin());
        Assert.Throws<InvalidOperationException>(() => new Group().RestoreFromRecycleBin());
    }

    [Fact]
    public void MoveValidationPreservesOriginalMembershipAndRejectsRootOrCrossDatabase()
    {
        using var db = Create(); using var other = Create();
        var entry = new Entry(); var group = new Group();
        db.RootGroup.AddEntry(entry); db.RootGroup.AddGroup(group);
        Assert.Throws<ArgumentNullException>(() => entry.MoveTo(null!));
        Assert.Throws<ArgumentNullException>(() => group.MoveTo(null!));
        Assert.Throws<InvalidOperationException>(() => entry.MoveTo(other.RootGroup));
        Assert.Throws<InvalidOperationException>(() => group.MoveTo(other.RootGroup));
        Assert.Throws<InvalidOperationException>(() => db.RootGroup.MoveTo(other.RootGroup));
        entry.MoveTo(db.RootGroup); group.MoveTo(db.RootGroup);
        Assert.Same(db.RootGroup, entry.ParentGroup); Assert.Same(db.RootGroup, group.ParentGroup);
        entry.Delete(); var bin = db.GetRecycleBin(); Assert.NotNull(bin);
        Assert.Throws<InvalidOperationException>(() => bin.MoveTo(group));
        db.Settings.SaveVersionMode = KdbxSaveVersionMode.MinimumCompatible;
        var another = new Entry(); db.RootGroup.AddEntry(another); another.MoveTo(group);
        Assert.Null(another.PreviousParentGroup);
    }

    [Fact]
    public void PermanentDeletionClearsGroupReferencesAndInvalidRootRecycleBinIsReplaced()
    {
        using var db = Create();
        db.Metadata.RecycleBinUuid = db.RootGroup.Uuid;
        Assert.Null(db.GetRecycleBin());
        var group = new Group(); db.RootGroup.AddGroup(group); group.Delete();
        var bin = db.GetRecycleBin(); Assert.NotNull(bin); Assert.NotSame(db.RootGroup, bin);
        db.Metadata.EntryTemplatesGroup = db.Metadata.LastSelectedGroup = db.Metadata.LastTopVisibleGroup = group.Uuid;
        group.Delete();
        Assert.Equal(Guid.Empty, db.Metadata.EntryTemplatesGroup);
        Assert.Equal(Guid.Empty, db.Metadata.LastSelectedGroup);
        Assert.Equal(Guid.Empty, db.Metadata.LastTopVisibleGroup);
        Assert.NotNull(db.Metadata.EntryTemplatesGroupChanged);
        bin.Delete(); Assert.Equal(Guid.Empty, db.Metadata.RecycleBinUuid);
        Assert.NotNull(db.Metadata.RecycleBinChanged);
        Assert.Contains(db.DeletedObjects, item => item.Uuid == group.Uuid);
        Assert.Contains(db.DeletedObjects, item => item.Uuid == bin.Uuid);
    }

    [Theory]
    [InlineData(0, -1, 0)]
    [InlineData(-1, 0, 0)]
    [InlineData(-1, 1024, 0)]
    [InlineData(-1, -1, 1)]
    [InlineData(1, 8192, 1)]
    public void HistoryRetentionAppliesCountAndEstimatedBytes(int count, long bytes, int expected)
    {
        using var db = Create(); db.Metadata.HistoryMaxItems = count; db.Metadata.HistoryMaxSize = bytes;
        var entry = new Entry { Title = "original" };
        entry.Binaries.Add(new EntryBinary { Name = "data", Data = new byte[2048] });
        entry.CustomData.Add(new CustomDataItem { Key = "k", Value = "v" });
        entry.AutoType.Associations.Add(new AutoTypeAssociation { Window = "w", Sequence = "s" });
        db.RootGroup.AddEntry(entry);
        entry.Update(e => e.Title = "updated");
        Assert.Equal(expected, entry.History.Count);
    }

    [Fact]
    public void RestoreHistoryPreservesLiveIdentityAndCopiesValuesWithoutAliasing()
    {
        using var db = Create(); db.Metadata.HistoryMaxItems = -1; db.Metadata.HistoryMaxSize = -1;
        var entry = new Entry { Title = "old", Password = "old-secret", QualityCheck = false, PreviousParentGroup = Guid.NewGuid() };
        entry.Binaries.Add(new EntryBinary { Name = "b", Data = [1] });
        entry.CustomData.Add(new CustomDataItem { Key = "k", Value = "old" });
        entry.Times.Expires = true; entry.Times.ExpiryTime = DateTime.UnixEpoch;
        db.RootGroup.AddEntry(entry); var id = entry.Uuid; var previous = entry.PreviousParentGroup;
        entry.Update(e => { e.Title = "new"; e.Password = "new-secret"; e.Binaries[0].Data[0] = 2; e.CustomData[0].Value = "new"; e.Times.Expires = false; });
        var original = Assert.Single(entry.History);
        entry.RestoreHistory(0);
        Assert.Equal(id, entry.Uuid); Assert.Equal(previous, entry.PreviousParentGroup);
        Assert.Equal("old", entry.Title); Assert.Equal("old-secret", entry.Password); Assert.True(entry.Times.Expires);
        Assert.Equal(DateTime.UnixEpoch, entry.Times.ExpiryTime);
        Assert.Equal(2, entry.History.Count); Assert.Equal("new", entry.History[1].Title);
        entry.Binaries[0].Data[0] = 3; entry.CustomData[0].Value = "changed";
        Assert.Equal(1, original.Binaries[0].Data[0]); Assert.Equal("old", original.CustomData[0].Value);
        Assert.Throws<ArgumentOutOfRangeException>(() => entry.RestoreHistory(99));
    }

    [Fact]
    public void OldestHistoryIsRemovedEvenWhenInputListIsNotChronological()
    {
        using var db = Create(); db.Metadata.HistoryMaxItems = 2;
        var entry = new Entry(); db.RootGroup.AddEntry(entry);
        var newer = new Entry { Title = "newer" }; newer.Times.LastModificationTime = DateTime.UnixEpoch.AddDays(1);
        var older = new Entry { Title = "older" }; older.Times.LastModificationTime = DateTime.UnixEpoch;
        entry.History.Add(newer); entry.History.Add(older); entry.Update(item => item.Title = "current");
        Assert.DoesNotContain(older, entry.History); Assert.Contains(newer, entry.History);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(0u)]
    [InlineData(2147483648u)]
    [InlineData(uint.MaxValue)]
    public void MaintenanceDaysUsesUnsignedWireDomain(uint? value)
    {
        using var db = Create(); db.Metadata.MaintenanceHistoryDays32 = value;
        using var copy = RoundTrip(db);
        Assert.Equal(value, copy.Metadata.MaintenanceHistoryDays32);
        if (value > int.MaxValue) Assert.Throws<OverflowException>(() => { _ = copy.Metadata.MaintenanceHistoryDays; });
        else Assert.Equal((int?)value, copy.Metadata.MaintenanceHistoryDays);
        copy.Metadata.MaintenanceHistoryDays = null; Assert.Null(copy.Metadata.MaintenanceHistoryDays32);
        Assert.Throws<OverflowException>(() => copy.Metadata.MaintenanceHistoryDays = -1);
    }

    [Fact]
    public void OptionalTimesRemainAbsentUntilExplicitlySetAndClonePreservesPresence()
    {
        using var db = Create();
        ReadXml(db, "<KeePassFile><Root><Group><Entry><Times><Expires>False</Expires><UsageCount>0</UsageCount></Times></Entry><Entry/></Group></Root></KeePassFile>");
        var output = WriteXml(db).Element("Root")!.Element("Group")!;
        Assert.Null(output.Element("Times"));
        var entries = output.Elements("Entry").ToArray();
        Assert.Equal(new[] { "Expires", "UsageCount" }, entries[0].Element("Times")!.Elements().Select(e => e.Name.LocalName).ToArray());
        Assert.Null(entries[1].Element("Times"));
        var item = db.RootGroup.Entries[1]; item.Times = item.Times.Clone(); item.Times.UsageCount64 = 0;
        output = WriteXml(db).Element("Root")!.Element("Group")!;
        Assert.Equal("UsageCount", Assert.Single(output.Elements("Entry").Last().Element("Times")!.Elements()).Name.LocalName);
    }

    [Theory]
    [InlineData("")]
    [InlineData("AQID")]
    public void InlineBinaryIsDecodedAndNormalizedToPool(string base64)
    {
        using var db = Create();
        ReadXml(db, $"<KeePassFile><Root><Group><Entry><Binary><Key>inline</Key><Value>{base64}</Value></Binary></Entry></Group></Root></KeePassFile>");
        Assert.False(db.HasUnsupportedContent);
        var binary = Assert.Single(Assert.Single(db.RootGroup.Entries).Binaries);
        Assert.Equal(Convert.FromBase64String(base64), binary.Data);
        var output = WriteXml(db);
        Assert.Equal("0", (string?)output.Descendants("Binary").Single().Element("Value")!.Attribute("Ref"));
    }

    [Theory]
    [InlineData("<Meta><HistoryMaxItems>-2</HistoryMaxItems></Meta>", "<Group/>")]
    [InlineData("<Meta><HistoryMaxSize>-2</HistoryMaxSize></Meta>", "<Group/>")]
    [InlineData("<Meta><MasterKeyChangeRec>-2</MasterKeyChangeRec></Meta>", "<Group/>")]
    [InlineData("<Meta><MaintenanceHistoryDays>-1</MaintenanceHistoryDays></Meta>", "<Group/>")]
    [InlineData("", "<Group><IconID>-1</IconID></Group>")]
    [InlineData("", "<Group><Entry><AutoType><DataTransferObfuscation>2</DataTransferObfuscation></AutoType></Entry></Group>")]
    public void OutOfDomainXmlIsNotEligibleForRewrite(string meta, string group)
    {
        using var db = Create(); ReadXml(db, $"<KeePassFile>{meta}<Root>{group}</Root></KeePassFile>");
        Assert.True(db.HasUnsupportedContent);
    }

    [Theory]
    [InlineData("items")]
    [InlineData("bytes")]
    [InlineData("key-rec")]
    [InlineData("key-force")]
    [InlineData("group-icon")]
    [InlineData("entry-icon")]
    [InlineData("obfuscation")]
    public void InvalidModelPolicyFailsBeforeWriting(string field)
    {
        using var db = Create(); var entry = new Entry(); db.RootGroup.AddEntry(entry);
        switch (field)
        {
            case "items": db.Metadata.HistoryMaxItems = -2; break;
            case "bytes": db.Metadata.HistoryMaxSize = -2; break;
            case "key-rec": db.Metadata.MasterKeyChangeRec = -2; break;
            case "key-force": db.Metadata.MasterKeyChangeForce = -2; break;
            case "group-icon": db.RootGroup.IconId = -1; break;
            case "entry-icon": entry.IconId = -1; break;
            case "obfuscation": entry.AutoType.DataTransferObfuscation = 2; break;
        }
        var error = Assert.Throws<InvalidDataException>(() => WriteModelValidation.Validate(db, db.ResourceLimits, default));
        Assert.True(KdbxFailure.TryClassify(error, out var code)); Assert.Equal(KdbxErrorCode.Format, code);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void NewlyCreatedStandardFieldsHonorMetadataWithoutRewritingExistingFlags(bool protect)
    {
        using var db = Create();
        db.Metadata.ProtectTitle = db.Metadata.ProtectUserName = db.Metadata.ProtectUrl = db.Metadata.ProtectNotes = protect;
        db.Metadata.ProtectPassword = protect;
        var entry = new Entry(); db.RootGroup.AddEntry(entry);
        entry.Title = "title"; entry.UserName = "user"; entry.Password = "secret"; entry.Url = "url"; entry.Notes = "notes";
        Assert.All(entry.Strings.Values, value => Assert.Equal(protect, value.Protected));
        db.Metadata.ProtectPassword = !protect;
        entry.Password = "changed";
        Assert.Equal(protect, entry.Strings["Password"].Protected);
        using var copy = RoundTrip(db);
        Assert.All(copy.RootGroup.Entries[0].Strings.Values, value => Assert.Equal(protect, value.Protected));
    }

    [Theory]
    [InlineData("root")]
    [InlineData("entry")]
    [InlineData("group")]
    [InlineData("icon")]
    public void EmptyOrDuplicateLiveUuidCannotBeSaved(string kind)
    {
        using var db = Create();
        var entry = new Entry(); db.RootGroup.AddEntry(entry);
        switch (kind)
        {
            case "root": db.RootGroup.Uuid = Guid.Empty; break;
            case "entry": db.RootGroup.AddEntry(new Entry { Uuid = entry.Uuid }); break;
            case "group": db.RootGroup.AddGroup(new Group { Uuid = db.RootGroup.Uuid }); break;
            case "icon": db.Metadata.CustomIcons.Add(new CustomIcon { Uuid = entry.Uuid }); break;
        }
        var error = Assert.Throws<InvalidDataException>(() => WriteModelValidation.Validate(db, db.ResourceLimits, default));
        Assert.True(KdbxFailure.TryClassify(error, out var code)); Assert.Equal(KdbxErrorCode.Format, code);
    }
}
