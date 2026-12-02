using System.Text;
using System.Xml.Linq;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

public sealed class LosslessContentTests
{
    private static readonly byte[] Key = new byte[32];
    private static readonly string RootId = Convert.ToBase64String(new Guid("11111111-1111-1111-1111-111111111111").ToByteArray());
    private static readonly string IconId = Convert.ToBase64String(new Guid("33333333-3333-3333-3333-333333333333").ToByteArray());
    private static readonly string EntryId = Convert.ToBase64String(new Guid("22222222-2222-2222-2222-222222222222").ToByteArray());

    private static KdbxDatabase Create(int major = 4, int minor = 1) => KdbxDatabase.Create("synthetic", new KdbxSettings
    {
        Format = major == 3 ? KdbxFormat.Kdbx3 : KdbxFormat.Kdbx4,
        SaveVersionMode = KdbxSaveVersionMode.Explicit,
        TargetVersion = new KdbxVersion((ushort)major, (ushort)minor),
        Kdf = new AesKdf(new byte[32], 16),
        Cipher = CipherAlgorithm.Aes256Cbc,
        InnerStreamAlgorithm = ProtectedStreamAlgorithm.Salsa20
    });

    private static ProtectedStream StreamCipher(byte[]? key = null) => new(ProtectedStreamAlgorithm.Salsa20, key ?? Key);
    private static void Read(KdbxDatabase db, string xml, IReadOnlyList<(bool IsProtected, byte[] Data)>? pool = null)
    {
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(xml));
        new KdbxXmlReader(db, StreamCipher(), db.Version.Major == 4, pool).ReadFrom(input);
    }

    private static XElement WriteXml(KdbxDatabase db, byte[] key)
    {
        using var stream = new MemoryStream();
        new KdbxXmlWriter(db, StreamCipher(key), db.Version.Major == 4).WriteTo(stream);
        stream.Position = 0;
        return XElement.Load(stream);
    }

    private static KdbxDatabase RoundTrip(KdbxDatabase db)
    {
        using var stream = new MemoryStream();
        new KdbxWriter(db).WriteTo(stream);
        stream.Position = 0;
        using var key = new CompositeKey("synthetic");
        var copy = new KdbxDatabase(key);
        try { new KdbxReader(copy).ReadFrom(stream); return copy; }
        catch { copy.Dispose(); throw; }
    }

    private static string Xml(string entry = "", string group = "", string root = "", string meta = "", string document = "") =>
        $"<KeePassFile><Meta>{meta}</Meta><Root><Group><UUID>{RootId}</UUID><Entry><UUID>{EntryId}</UUID>{entry}</Entry>{group}</Group>{root}</Root>{document}</KeePassFile>";

    [Theory]
    [InlineData(3, 1)]
    [InlineData(4, 0)]
    [InlineData(4, 1)]
    public void OpaqueFragmentsAndProtectedBytesSurviveEncryptedRoundTrip(int major, int minor)
    {
        using var db = Create(major, minor);
        var inputCipher = StreamCipher();
        byte[] secret = [0, 255, 17, 128, 42];
        string Enc(byte[] bytes) => Convert.ToBase64String(inputCipher.Process(bytes));
        // Actual XML order: Meta, entry string, entry suffix, group suffix, root suffix, document suffix.
        string meta = $"<PluginMeta Protected='True'>{Enc([1, 2])}</PluginMeta>";
        string entry = $"<String><Key>Password</Key><Value Protected='True'>{Enc(Encoding.UTF8.GetBytes("before"))}</Value></String>" +
            $"<p:Plugin xmlns:p='urn:test' p:mode='opaque'><p:Secret Protected='True'>{Enc(secret)}</p:Secret><p:Plain>payload</p:Plain></p:Plugin>";
        string group = $"<PluginGroup Protected='True'>{Enc([3, 4, 5])}</PluginGroup>";
        string root = $"<PluginRoot Protected='True'>{Enc([6])}</PluginRoot>";
        string document = $"<PluginDocument Protected='True'>{Enc([7, 8])}</PluginDocument>";
        Read(db, Xml(entry, group, root, meta, document));
        Assert.False(db.HasUnsupportedContent);
        Assert.True(db.HasPreservedContent);
        Assert.Equal("before", Assert.Single(db.RootGroup.Entries).Password);
        Assert.Empty(db.GetSaveCompatibilityIssues());
        Assert.Single(db.RootGroup.Entries).Password = "after edit";
        using var copy = RoundTrip(db);
        Assert.True(copy.HasPreservedContent);
        Assert.False(copy.HasUnsupportedContent);
        Assert.Equal(db.Version, copy.Version);
        Assert.Equal("after edit", Assert.Single(copy.RootGroup.Entries).Password);
        byte[] newKey = Enumerable.Repeat((byte)21, 32).ToArray();
        var output = WriteXml(copy, newKey);
        var decoder = StreamCipher(newKey);
        byte[][] expected = [[1, 2], Encoding.UTF8.GetBytes("after edit"), secret, [3, 4, 5], [6], [7, 8]];
        var protectedNodes = output.Descendants().Where(x => (string?)x.Attribute("Protected") == "True").ToArray();
        Assert.Equal(expected.Length, protectedNodes.Length);
        for (int i = 0; i < expected.Length; i++)
            Assert.Equal(expected[i], decoder.Process(Convert.FromBase64String(protectedNodes[i].Value)));
        XNamespace ns = "urn:test";
        var plugin = Assert.Single(output.Descendants(ns + "Plugin"));
        Assert.Equal("opaque", (string?)plugin.Attribute(ns + "mode"));
        Assert.Equal("payload", (string?)plugin.Element(ns + "Plain"));
        Assert.Equal("PluginDocument", output.Elements().Last().Name.LocalName);
    }

    [Fact]
    public void StructuralAttributesAndLocalNamespacesSurviveRoundTrip()
    {
        using var db = Create();
        Read(db, Xml().Replace("<KeePassFile>", "<KeePassFile xmlns:p='urn:document' p:flag='yes' marker='root'>", StringComparison.Ordinal)
            .Replace("<Meta>", "<Meta xmlns:m='urn:meta' m:flag='meta'>", StringComparison.Ordinal)
            .Replace("<Root>", "<Root marker='r'>", StringComparison.Ordinal)
            .Replace("<Group>", "<Group xmlns:g='urn:group' g:flag='g'>", StringComparison.Ordinal)
            .Replace("<Entry>", "<Entry marker='e'>", StringComparison.Ordinal));
        Assert.False(db.HasUnsupportedContent);
        using var copy = RoundTrip(db);
        var xml = WriteXml(copy, Key);
        Assert.Equal("yes", (string?)xml.Attribute(XName.Get("flag", "urn:document")));
        Assert.Equal("root", (string?)xml.Attribute("marker"));
        Assert.Equal("meta", (string?)xml.Element("Meta")!.Attribute(XName.Get("flag", "urn:meta")));
        Assert.Equal("r", (string?)xml.Element("Root")!.Attribute("marker"));
        Assert.Equal("g", (string?)xml.Descendants("Group").Single().Attribute(XName.Get("flag", "urn:group")));
        Assert.Equal("e", (string?)xml.Descendants("Entry").Single().Attribute("marker"));
    }

    [Theory]
    [InlineData("<Meta/><Name>known</Name>")]
    [InlineData("<Plugin Ref='0'/>")]
    [InlineData("<Plugin><Value Ref='0'/></Plugin>")]
    [InlineData("<Name>first</Name><Name>duplicate</Name>")]
    [InlineData("<Entry><History><Plugin Ref='0'/></History></Entry>")]
    public void AmbiguousStructureStillBlocksWrite(string group)
    {
        using var db = Create();
        Read(db, Xml(group: group));
        Assert.True(db.HasUnsupportedContent);
        Assert.Contains("Content.Unsupported", db.GetSaveCompatibilityIssues());
        using var output = new MemoryStream();
        Assert.Equal(KdbxErrorCode.DataLossRisk, Assert.Throws<KdbxException>(() => new KdbxWriter(db).WriteTo(output)).Code);
        Assert.Equal(0, output.Length);
    }

    [Theory]
    [InlineData("<Plugin Protected='unknown'/>")]
    [InlineData("<Plugin Protected='True'><Nested/></Plugin>")]
    [InlineData("<Plugin Protected='True'><!--comment-->AA==</Plugin>")]
    [InlineData("<Plugin xmlns:p='urn:test' p:Protected='True'/>")]
    public void UnsupportedProtectedStructuresFailBeforePublishing(string entry)
    {
        using var db = Create();
        var original = db.RootGroup;
        Assert.Throws<NotSupportedException>(() => Read(db, Xml(entry: entry)));
        Assert.Same(original, db.RootGroup);
        Assert.False(db.HasPreservedContent);
    }

    [Fact]
    public void PreservedContentPinsExactVersionAndOwner()
    {
        using var db = Create(4, 0);
        Read(db, Xml(entry: "<Plugin>opaque</Plugin>"));
        db.Settings.SaveVersionMode = KdbxSaveVersionMode.Latest;
        Assert.Contains("Content.PreservedRequiresSourceVersion", db.GetSaveCompatibilityIssues());
        db.Settings.SaveVersionMode = KdbxSaveVersionMode.MinimumCompatible;
        Assert.Equal(new KdbxVersion(4, 0), db.GetTargetVersion());
        Assert.Empty(db.GetSaveCompatibilityIssues());
        db.RootGroup.RemoveEntry(Assert.Single(db.RootGroup.Entries));
        Assert.Contains("Content.PreservedOwnerMissing", db.GetSaveCompatibilityIssues());
    }

    [Fact]
    public void UnreferencedBinariesRetainMultiplicityAndProtectionWithoutResurrectingDeletedAttachments()
    {
        using var db = Create();
        Read(db, Xml(entry: "<Binary><Key>attached</Key><Value Ref='0'/></Binary>"),
            [(false, new byte[] { 5 }), (true, new byte[] { 6 }), (true, new byte[] { 6 })]);
        Assert.False(db.HasUnsupportedContent);
        Assert.True(db.HasPreservedContent);
        Assert.Single(db.RootGroup.Entries).Binaries.Clear();
        using var copy = RoundTrip(db);
        Assert.Empty(Assert.Single(copy.RootGroup.Entries).Binaries);
        Assert.Equal(2, copy.Preserved.OrphanBinaries.Count);
        Assert.All(copy.Preserved.OrphanBinaries, binary =>
        {
            Assert.True(binary.IsProtected);
            Assert.Equal(new byte[] { 6 }, binary.Data);
        });
        byte[] privateBytes = copy.Preserved.OrphanBinaries[0].Data;
        copy.Dispose();
        Assert.All(privateBytes, value => Assert.Equal((byte)0, value));
    }

    [Fact]
    public void OrphanBinariesAreIncludedInWriteBudget()
    {
        using var db = Create();
        Read(db, Xml(), [(false, new byte[10]), (false, new byte[10])]);
        db.ResourceLimits.MaxBinaryBytes = 15;
        Assert.Throws<InvalidDataException>(() => WriteModelValidation.Validate(db, db.ResourceLimits, default));
    }

    [Fact]
    public void MissingBinaryReferenceRemainsAnError()
    {
        using var db = Create();
        Assert.Throws<InvalidDataException>(() => Read(db, Xml(entry: "<Binary><Key>bad</Key><Value Ref='2'/></Binary>"), [(false, new byte[] { 1 })]));
    }

    [Fact]
    public void CancellationAndDisposeReleaseOpaqueStorage()
    {
        using var store = new PreservedContent();
        var owner = new object();
        Assert.True(store.Add(owner, XElement.Parse("<Plugin Protected='False'>text</Plugin>"), StreamCipher(), default));
        Assert.True(store.Any);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.ThrowsAny<OperationCanceledException>(() => store.Write(owner, StreamCipher(), cts.Token).ToArray());
        Assert.ThrowsAny<OperationCanceledException>(() => store.Add(owner, XElement.Parse("<Plugin/>"), StreamCipher(), cts.Token));
        store.Dispose();
        Assert.False(store.Any);
        Assert.Empty(store.Write(owner, StreamCipher(), default));
    }
    [Theory]
    [InlineData(3, 1)]
    [InlineData(4, 0)]
    [InlineData(4, 1)]
    public void InterleavedExtensionsPreserveProtectedFieldOrder(int major, int minor)
    {
        using var db = Create(major, minor);
        var cipher = StreamCipher();
        string Enc(string value) => Convert.ToBase64String(cipher.Process(Encoding.UTF8.GetBytes(value)));
        string first = $"<String><Key>Title</Key><Value Protected='True'>{Enc("first")}</Value></String>";
        string opaque = $"<Plugin Protected='True'>{Enc("middle")}</Plugin>";
        string last = $"<String><Key>Password</Key><Value Protected='True'>{Enc("last")}</Value></String>";
        Read(db, Xml(entry: first + opaque + last));
        Assert.False(db.HasUnsupportedContent);
        using var copy = RoundTrip(db);
        var entry = Assert.Single(copy.RootGroup.Entries);
        Assert.Equal("first", entry.Title);
        Assert.Equal("last", entry.Password);
        var xml = WriteXml(copy, Key);
        var fields = xml.Descendants("Entry").Single().Elements().Where(x => x.Name == "String" || x.Name == "Plugin").ToArray();
        Assert.Equal(new[] { "String", "Plugin", "String" }, fields.Select(x => x.Name.LocalName));
        var decoder = StreamCipher();
        Assert.Equal("first", Encoding.UTF8.GetString(decoder.Process(Convert.FromBase64String(fields[0].Element("Value")!.Value))));
        Assert.Equal("middle", Encoding.UTF8.GetString(decoder.Process(Convert.FromBase64String(fields[1].Value))));
        Assert.Equal("last", Encoding.UTF8.GetString(decoder.Process(Convert.FromBase64String(fields[2].Element("Value")!.Value))));
    }
    [Fact]
    public void LegacySparseOrphanPoolSurvivesEncryptedRoundTrip()
    {
        using var db = Create(3, 1);
        Read(db, Xml(meta: "<Binaries><Binary ID='7' Compressed='False'>AQI=</Binary><Binary ID='9' Compressed='False'>AQI=</Binary></Binaries>"));
        Assert.False(db.HasUnsupportedContent);
        using var copy = RoundTrip(db);
        Assert.Equal(2, copy.Preserved.OrphanBinaries.Count);
        Assert.All(copy.Preserved.OrphanBinaries, item => Assert.Equal(new byte[] { 1, 2 }, item.Data));
    }

    [Theory]
    [InlineData("Ref='0'")]
    [InlineData("Protected='False'")]
    [InlineData("ID='1'")]
    [InlineData("Compressed='True'")]
    [InlineData("xml:lang='en'")]
    public void ReservedContainerAttributesRemainWriteBarriers(string attribute)
    {
        using var db = Create();
        Read(db, Xml().Replace("<Group>", $"<Group {attribute}>", StringComparison.Ordinal));
        Assert.True(db.HasUnsupportedContent);
    }

    [Fact]
    public void NewlyAddedFieldDoesNotDisplaceExistingOpaqueAnchor()
    {
        using var db = Create();
        Read(db, Xml(entry: "<String><Key>Title</Key><Value>title</Value></String><Plugin/><String><Key>Password</Key><Value>password</Value></String>"));
        var entry = Assert.Single(db.RootGroup.Entries);
        entry.Strings.Remove("Title");
        entry.UserName = "new";
        using var copy = RoundTrip(db);
        var fields = WriteXml(copy, Key).Descendants("Entry").Single().Elements()
            .Where(x => x.Name == "Plugin" || x.Name == "String").ToArray();
        Assert.Equal("Plugin", fields[0].Name.LocalName);
        Assert.Equal("Password", fields[1].Element("Key")!.Value);
        Assert.Equal("UserName", fields[2].Element("Key")!.Value);
    }

    [Fact]
    public void FailedTerminalVerificationDoesNotPublishOpaqueData()
    {
        using var db = Create();
        var original = db.RootGroup;
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(Xml(entry: "<Plugin Protected='True'>AA==</Plugin>")));
        Assert.Throws<InvalidDataException>(() => new KdbxXmlReader(db, StreamCipher(), true).ReadFrom(stream,
            () => throw new InvalidDataException("Synthetic terminal failure.")));
        Assert.Same(original, db.RootGroup);
        Assert.False(db.HasPreservedContent);
    }

    [Theory]
    [InlineData(3, 1)]
    [InlineData(4, 0)]
    [InlineData(4, 1)]
    public void NestedProtectedFragmentsSurviveThreeSavesInActualStreamOrder(int major, int minor)
    {
        using var db = Create(major, minor);
        var cipher = StreamCipher();
        string Enc(string value) => Convert.ToBase64String(cipher.Process(Encoding.UTF8.GetBytes(value)));
        string meta = $"<MemoryProtection marker='m'><ProtectPassword>True</ProtectPassword><Plugin Protected='True'>{Enc("meta-secret")}</Plugin></MemoryProtection>";
        string first = $"<String><Key>Title</Key><Value Protected='True'>{Enc("title")}</Value></String>";
        string times = $"<Times marker='t'><UsageCount extra='u'>17</UsageCount><Plugin Protected='True'>{Enc("nested-secret")}</Plugin></Times>";
        string last = $"<String><Key>Password</Key><Value Protected='True'>{Enc("password")}</Value></String>";
        Read(db, Xml(entry: first + times + last, meta: meta));
        Assert.False(db.HasUnsupportedContent);
        Assert.True(db.HasPreservedContent);
        using var a = RoundTrip(db);
        using var b = RoundTrip(a);
        using var c = RoundTrip(b);
        var entry = Assert.Single(c.RootGroup.Entries);
        Assert.Equal("title", entry.Title);
        Assert.Equal("password", entry.Password);
        Assert.Equal(17UL, entry.Times.UsageCount64);
        var xml = WriteXml(c, Key);
        Assert.Equal("m", (string?)xml.Descendants("MemoryProtection").Single().Attribute("marker"));
        Assert.Equal("t", (string?)xml.Descendants("Entry").Single().Element("Times")!.Attribute("marker"));
        Assert.Equal("u", (string?)xml.Descendants("UsageCount").Single().Attribute("extra"));
        var decoder = StreamCipher();
        string[] values = xml.Descendants().Where(x => (string?)x.Attribute("Protected") == "True")
            .Select(x => Encoding.UTF8.GetString(decoder.Process(Convert.FromBase64String(x.Value)))).ToArray();
        Assert.Equal(new[] { "meta-secret", "title", "nested-secret", "password" }, values);
    }

    [Fact]
    public void KeyedCustomDataAndIconExtensionsFollowTheirIdentity()
    {
        using var db = Create();
        string meta = "<CustomData><Item><Key>a</Key><Plugin>opaque</Plugin><Value>one</Value></Item><Item><Key>b</Key><Value>two</Value></Item></CustomData>" +
            $"<CustomIcons><Icon marker='i'><UUID>{IconId}</UUID><Data>AQID</Data><Plugin>icon-extension</Plugin></Icon></CustomIcons>";
        Read(db, Xml(meta: meta));
        Assert.False(db.HasUnsupportedContent);
        db.Metadata.CustomData[0].Value = "changed";
        db.Metadata.CustomData.Insert(0, new CustomDataItem { Key = "new", Value = "new-value" });
        using var copy = RoundTrip(db);
        var xml = WriteXml(copy, Key);
        var a = xml.Descendants("Item").Single(x => x.Element("Key")?.Value == "a");
        Assert.Equal("changed", a.Element("Value")!.Value);
        Assert.Equal("opaque", a.Element("Plugin")!.Value);
        Assert.Equal(new[] { "Key", "Plugin", "Value" }, a.Elements().Select(x => x.Name.LocalName));
        var icon = xml.Descendants("Icon").Single();
        Assert.Equal("i", (string?)icon.Attribute("marker"));
        Assert.Equal("icon-extension", icon.Element("Plugin")!.Value);
        Assert.Empty(copy.GetSaveCompatibilityIssues());
        copy.Metadata.CustomData.RemoveAll(x => x.Key == "a");
        Assert.Contains("Content.PreservedNestedAnchorMissing", copy.GetSaveCompatibilityIssues());
    }

    [Fact]
    public void RemovingIconWithOpaqueDataBlocksSave()
    {
        using var db = Create();
        Read(db, Xml(meta: $"<CustomIcons><Icon><UUID>{IconId}</UUID><Data>AQ==</Data><Plugin/></Icon></CustomIcons>"));
        Assert.False(db.HasUnsupportedContent);
        db.Metadata.CustomIcons.Clear();
        Assert.Contains("Content.PreservedNestedAnchorMissing", db.GetSaveCompatibilityIssues());
    }

    [Fact]
    public void RemovingNestedTimesAnchorBlocksSave()
    {
        using var db = Create();
        Read(db, Xml(entry: "<Times><UsageCount marker='u'>1</UsageCount></Times>"));
        Assert.False(db.HasUnsupportedContent);
        var entry = Assert.Single(db.RootGroup.Entries);
        entry.Times = new Times { ContainerAbsent = true };
        Assert.Contains("Content.PreservedNestedAnchorMissing", db.GetSaveCompatibilityIssues());
    }

    [Fact]
    public void ExplicitEmptyAndAbsentContainersRemainDistinct()
    {
        using var db = Create();
        Read(db, Xml(entry: "<CustomData/><History/>", meta: "<CustomData/><CustomIcons/>", root: "<DeletedObjects/>"));
        Assert.False(db.HasUnsupportedContent);
        Assert.False(db.HasPreservedContent);
        using var copy = RoundTrip(db);
        var xml = WriteXml(copy, Key);
        Assert.NotNull(xml.Element("Meta")!.Element("CustomData"));
        Assert.NotNull(xml.Element("Meta")!.Element("CustomIcons"));
        Assert.Null(xml.Element("Meta")!.Element("MemoryProtection"));
        Assert.NotNull(xml.Element("Root")!.Element("DeletedObjects"));
        var entry = xml.Descendants("Entry").Single();
        Assert.NotNull(entry.Element("CustomData"));
        Assert.NotNull(entry.Element("History"));
        Assert.Null(entry.Element("AutoType"));
        copy.Metadata.ProtectPassword = false;
        Assert.Single(copy.RootGroup.Entries).AutoType.Enabled = false;
        xml = WriteXml(copy, Key);
        Assert.Equal("False", xml.Descendants("ProtectPassword").Single().Value);
        Assert.Equal("False", xml.Descendants("AutoType").Single().Element("Enabled")!.Value);
    }

    [Theory]
    [InlineData(3, 1)]
    [InlineData(4, 0)]
    [InlineData(4, 1)]
    public void OpaqueReferencePinsOriginalBinaryAddressSpace(int major, int minor)
    {
        using var db = Create(major, minor);
        int id = major == 3 ? 7 : 1;
        string meta = major == 3 ? "<Binaries><Binary ID='2'>AQ==</Binary><Binary ID='7'>AgM=</Binary></Binaries>" : "";
        IReadOnlyList<(bool IsProtected, byte[] Data)>? pool = major == 3 ? null : [(false, new byte[] { 1 }), (true, new byte[] { 2, 3 })];
        Read(db, Xml(entry: $"<Plugin><Value Ref='{id}'/></Plugin><Binary><Key>old</Key><Value Ref='{id}'/></Binary>", meta: meta), pool);
        Assert.False(db.HasUnsupportedContent);
        Assert.True(db.HasPreservedContent);
        var entry = Assert.Single(db.RootGroup.Entries);
        entry.Binaries.Clear();
        entry.Binaries.Add(new EntryBinary { Name = "new", Data = [4, 5] });
        using var a = RoundTrip(db);
        using var b = RoundTrip(a);
        Assert.Equal(new byte[] { 2, 3 }, b.Preserved.PinnedBinaries[id].Data);
        Assert.Equal(major == 4, b.Preserved.PinnedBinaries[id].IsProtected);
        var xml = WriteXml(b, Key);
        Assert.Equal(id.ToString(System.Globalization.CultureInfo.InvariantCulture), (string?)xml.Descendants("Plugin").Single().Element("Value")!.Attribute("Ref"));
        Assert.Equal(new byte[] { 4, 5 }, Assert.Single(Assert.Single(b.RootGroup.Entries).Binaries).Data);
        if (major == 3)
        {
            Assert.True(b.Preserved.IsBinaryHole(0));
            Assert.DoesNotContain(xml.Descendants("Binaries").Single().Elements("Binary"), x => (string?)x.Attribute("ID") == "0");
        }
        byte[] pinned = b.Preserved.PinnedBinaries[id].Data;
        b.Dispose();
        Assert.All(pinned, value => Assert.Equal((byte)0, value));
    }

    [Theory]
    [InlineData("-1")]
    [InlineData("99")]
    [InlineData("abc")]
    [InlineData(" 0")]
    public void AmbiguousOrMissingOpaqueBinaryReferenceStillBlocksWrite(string reference)
    {
        using var db = Create();
        Read(db, Xml(entry: $"<AutoType><Plugin Ref='{reference}'/></AutoType>"), [(false, new byte[] { 1 })]);
        Assert.True(db.HasUnsupportedContent);
        Assert.Contains("Content.Unsupported", db.GetSaveCompatibilityIssues());
    }

    [Fact]
    public void ExtensionInsideUniqueAssociationIsRetainedAndChangedAnchorIsGuarded()
    {
        using var db = Create();
        Read(db, Xml(entry: "<AutoType><Association><Window>window</Window><KeystrokeSequence>sequence</KeystrokeSequence><Plugin/></Association></AutoType>"));
        Assert.False(db.HasUnsupportedContent);
        using var copy = RoundTrip(db);
        Assert.NotNull(WriteXml(copy, Key).Descendants("Association").Single().Element("Plugin"));
        Assert.Single(Assert.Single(copy.RootGroup.Entries).AutoType.Associations).Sequence = "changed";
        Assert.Contains("Content.PreservedNestedAnchorMissing", copy.GetSaveCompatibilityIssues());
    }

    [Fact]
    public void ReferenceDiagnosticsReportStaleLinksWithoutErasingThem()
    {
        using var db = Create();
        Read(db, Xml());
        var missing = Guid.NewGuid();
        db.Metadata.RecycleBinUuid = missing;
        db.Metadata.EntryTemplatesGroup = missing;
        db.Metadata.LastSelectedGroup = missing;
        db.Metadata.LastTopVisibleGroup = missing;
        db.RootGroup.LastTopVisibleEntry = missing;
        db.RootGroup.PreviousParentGroup = missing;
        var entry = Assert.Single(db.RootGroup.Entries);
        entry.CustomIconUuid = missing;
        entry.History.Add(new Entry { Uuid = Guid.NewGuid() });
        db.DeletedObjects.Add(new DeletedObject { Uuid = entry.Uuid });
        db.DeletedObjects.Add(new DeletedObject { Uuid = entry.Uuid });
        var issues = db.GetReferenceIssues();
        foreach (string code in new[] { "Reference.RecycleBinMissing", "Reference.TemplatesGroupMissing", "Reference.LastSelectedGroupMissing", "Reference.LastTopVisibleGroupMissing",
            "Reference.LastTopVisibleEntryMissing", "Reference.PreviousParentMissing", "Reference.CustomIconMissing", "Reference.HistoryUuidMismatch", "Reference.LiveTombstone", "Reference.InvalidDeletedUuid" })
            Assert.Contains(code, issues);
        Assert.Equal(missing, db.Metadata.RecycleBinUuid);
        Assert.Equal(missing, entry.CustomIconUuid);
        Assert.Empty(db.GetSaveCompatibilityIssues());
    }

    [Fact]
    public void ReferenceDiagnosticsRecognizeValidLiveTargets()
    {
        using var db = Create();
        Read(db, Xml());
        var entry = Assert.Single(db.RootGroup.Entries);
        var icon = new CustomIcon { Uuid = Guid.NewGuid(), Data = [1] };
        db.Metadata.CustomIcons.Add(icon);
        entry.CustomIconUuid = icon.Uuid;
        db.Metadata.LastSelectedGroup = db.RootGroup.Uuid;
        db.RootGroup.LastTopVisibleEntry = entry.Uuid;
        Assert.Empty(db.GetReferenceIssues());
        db.Metadata.CustomIcons.Add(new CustomIcon { Uuid = icon.Uuid });
        Assert.Contains("Reference.InvalidIconUuid", db.GetReferenceIssues());
    }

    [Fact]
    public void ReferenceScanBoundsAndCancellation()
    {
        using var db = Create();
        Read(db, Xml());
        var limits = new KdbxResourceLimits { MaxXmlNodes = 1 };
        Assert.Throws<InvalidDataException>(() => ReferenceIntegrity.Inspect(db, limits, default));
        limits.MaxXmlNodes = 100;
        limits.MaxXmlDepth = 2;
        Assert.Throws<InvalidDataException>(() => ReferenceIntegrity.Inspect(db, limits, default));
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.ThrowsAny<OperationCanceledException>(() => ReferenceIntegrity.Inspect(db, new KdbxResourceLimits(), cts.Token));
    }

    [Fact]
    public void ReferenceScanFindsDuplicateLiveAndIconCollision()
    {
        using var db = Create();
        var entry = new Entry { Uuid = db.RootGroup.Uuid };
        db.RootGroup.AddEntry(entry);
        db.Metadata.CustomIcons.Add(new CustomIcon { Uuid = entry.Uuid });
        db.DeletedObjects.Add(new DeletedObject { Uuid = Guid.Empty });
        var issues = db.GetReferenceIssues();
        Assert.Contains("Reference.InvalidLiveUuid", issues);
        Assert.Contains("Reference.IconUuidCollision", issues);
        Assert.Contains("Reference.InvalidDeletedUuid", issues);
    }

    [Fact]
    public void NestedExtensionWithoutTypedItemsPreservesEmptyContainer()
    {
        using var db = Create();
        Read(db, Xml(entry: "<CustomData marker='x'><Plugin/></CustomData>"));
        Assert.False(db.HasUnsupportedContent);
        Assert.True(db.HasPreservedContent);
        using var copy = RoundTrip(db);
        var data = WriteXml(copy, Key).Descendants("CustomData").Single();
        Assert.Equal("x", (string?)data.Attribute("marker"));
        Assert.NotNull(data.Element("Plugin"));
    }

    [Fact]
    public void MissingOptionalScalarWithOpaqueAttributeRefusesEmission()
    {
        using var db = Create();
        Read(db, Xml(meta: "<MemoryProtection><ProtectTitle extra='x'>True</ProtectTitle></MemoryProtection>"));
        Assert.False(db.HasUnsupportedContent);
        db.Metadata.ProtectTitle = null;
        using var output = new MemoryStream();
        Assert.Equal(KdbxErrorCode.DataLossRisk, Assert.Throws<KdbxException>(() => new KdbxWriter(db).WriteTo(output)).Code);
    }


    [Theory]
    [InlineData(3, 1)]
    [InlineData(4, 0)]
    [InlineData(4, 1)]
    public void ProtectedNestedStringUsesActualSiblingOrder(int major, int minor)
    {
        using var db = Create(major, minor);
        var cipher = StreamCipher();
        string Enc(string value) => Convert.ToBase64String(cipher.Process(Encoding.UTF8.GetBytes(value)));
        Read(db, Xml(entry: $"<String mark='s'><Key>Password</Key><Before Protected='True'>{Enc("before")}</Before>" +
            $"<Value Protected='True' future='v'>{Enc("password")}</Value><After Protected='True'>{Enc("after")}</After></String>"));
        Assert.False(db.HasUnsupportedContent);
        Assert.True(db.HasPreservedContent);
        Assert.Equal("password", Assert.Single(db.RootGroup.Entries).Password);
        using var copy = RoundTrip(db);
        Assert.Single(copy.RootGroup.Entries).Password = "edited";
        using var second = RoundTrip(copy);
        var xml = WriteXml(second, Key);
        var decoder = StreamCipher();
        var values = xml.Descendants().Where(x => (string?)x.Attribute("Protected") == "True")
            .Select(x => Encoding.UTF8.GetString(decoder.Process(Convert.FromBase64String(x.Value)))).ToArray();
        Assert.Equal(new[] { "before", "edited", "after" }, values);
        var field = xml.Descendants("String").Single(x => x.Element("Key")!.Value == "Password");
        Assert.Equal("s", (string?)field.Attribute("mark"));
        Assert.Equal("v", (string?)field.Element("Value")!.Attribute("future"));
        Assert.Single(second.RootGroup.Entries).Strings.Remove("Password");
        Assert.Contains("Content.PreservedNestedAnchorMissing", second.GetSaveCompatibilityIssues());
    }

    [Fact]
    public void NestedBinaryHistoryAndTombstoneExtensionsRoundTrip()
    {
        using var db = Create();
        string entry = $"<Binary><Key>file</Key><Value Ref='0' mark='value'/><Extra Ref='0'/></Binary>" +
            $"<History mark='history'><Before/><Entry><UUID>{EntryId}</UUID><String><Key>Title</Key><Value>old</Value></String></Entry><After/></History>";
        string root = $"<DeletedObjects mark='deleted'><DeletedObject><UUID>{IconId}</UUID><DeletionTime>AAAAAAAAAAA=</DeletionTime><Extra/></DeletedObject></DeletedObjects>";
        Read(db, Xml(entry: entry, root: root), [(false, new byte[] { 4, 5 })]);
        Assert.False(db.HasUnsupportedContent);
        using var copy = RoundTrip(db);
        var output = WriteXml(copy, Key);
        Assert.Equal("value", (string?)output.Descendants("Binary").Single().Element("Value")!.Attribute("mark"));
        Assert.Equal("0", (string?)output.Descendants("Binary").Single().Element("Extra")!.Attribute("Ref"));
        var history = output.Descendants("History").First();
        Assert.Equal("history", (string?)history.Attribute("mark"));
        Assert.Equal(new[] { "Before", "Entry", "After" }, history.Elements().Select(x => x.Name.LocalName));
        Assert.Equal("deleted", (string?)output.Descendants("DeletedObjects").Single().Attribute("mark"));
        Assert.NotNull(output.Descendants("DeletedObject").Single().Element("Extra"));
        copy.DeletedObjects.Clear();
        Assert.Contains("Content.PreservedNestedAnchorMissing", copy.GetSaveCompatibilityIssues());
    }

    [Fact]
    public void DuplicateAssociationAnchorsAreNotSilentlyReassigned()
    {
        using var db = Create();
        const string association = "<Association><Window>w</Window><KeystrokeSequence>s</KeystrokeSequence><Extra/></Association>";
        Read(db, Xml(entry: "<AutoType>" + association + association + "</AutoType>"));
        Assert.True(db.HasUnsupportedContent);
    }

    private sealed class CompatibilityHandler(bool allow) : IKdbxExtensionHandler
    {
        public string NamespaceUri => "urn:compat";
        public string LocalName => "Extra";
        public bool CanPreserve(KdbxVersion source, KdbxVersion target) => allow && source == new KdbxVersion(4, 0) && target == new KdbxVersion(4, 1);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RegisteredMigrationRequiresExplicitPolicyAndUniquePermission(bool allow)
    {
        using var db = Create(4, 0);
        Read(db, Xml(entry: "<p:Extra xmlns:p='urn:compat'>payload</p:Extra>"));
        db.Settings.SaveVersionMode = KdbxSaveVersionMode.Latest;
        db.Settings.ExtensionHandlers.Add(new CompatibilityHandler(allow));
        Assert.Contains("Content.PreservedRequiresSourceVersion", db.GetSaveCompatibilityIssues());
        db.Settings.CompatibilityPolicy = KdbxCompatibilityPolicy.Preserve;
        if (allow)
        {
            Assert.Empty(db.GetSaveCompatibilityIssues());
            using var copy = RoundTrip(db);
            Assert.Equal(new KdbxVersion(4, 1), copy.Version);
            Assert.Equal("payload", WriteXml(copy, Key).Descendants(XName.Get("Extra", "urn:compat")).Single().Value);
            db.Settings.ExtensionHandlers.Add(new CompatibilityHandler(true));
        }
        Assert.Contains("Content.PreservedRequiresSourceVersion", db.GetSaveCompatibilityIssues());
    }

    [Fact]
    public void RegisteredMigrationDoesNotOverrideProtectedExtensionBarrier()
    {
        using var db = Create(4, 0);
        string cipher = Convert.ToBase64String(StreamCipher().Process([1, 2]));
        Read(db, Xml(entry: $"<p:Extra xmlns:p='urn:compat' Protected='True'>{cipher}</p:Extra>"));
        db.Settings.SaveVersionMode = KdbxSaveVersionMode.Latest;
        db.Settings.CompatibilityPolicy = KdbxCompatibilityPolicy.Preserve;
        db.Settings.ExtensionHandlers.Add(new CompatibilityHandler(true));
        Assert.Contains("Content.PreservedRequiresSourceVersion", db.GetSaveCompatibilityIssues());
    }

    [Fact]
    public void ExplicitLossyExportCreatesNewFileAndLeavesOriginalUnchanged()
    {
        string directory = Directory.CreateTempSubdirectory().FullName;
        try
        {
            using var db = Create();
            Read(db, Xml(entry: "<String><Key>Title</Key><Value>keep</Value></String><Extra>omit</Extra>"), [(false, new byte[] { 8 })]);
            string source = Path.Combine(directory, "source.kdbx");
            string destination = Path.Combine(directory, "export.kdbx");
            db.SaveAs(source);
            byte[] original = File.ReadAllBytes(source);
            Assert.Contains(db.GetCompatibilityReport(true), x => x.Code == "Export.NotPermitted");
            Assert.Throws<KdbxException>(() => db.ExportWithDataLoss(destination, true));
            db.Settings.CompatibilityPolicy = KdbxCompatibilityPolicy.AllowDataLoss;
            var report = db.GetCompatibilityReport(true);
            Assert.Contains(report, x => x.Code == "Export.OpaqueXmlOmitted" && x.DataLossRisk);
            Assert.Contains(report, x => x.Code == "Export.RetainedBinariesOmitted");
            Assert.DoesNotContain(report, x => x.Severity == "Error");
            Assert.Throws<KdbxException>(() => db.ExportWithDataLoss(destination, false));
            Assert.Throws<KdbxException>(() => db.ExportWithDataLoss(source, true));
            db.ExportWithDataLoss(destination, true);
            Assert.Equal(source, db.FileInfo!.FullName);
            Assert.True(db.HasPreservedContent);
            Assert.Equal(original, File.ReadAllBytes(source));
            using var copy = KdbxDatabase.Open(destination, "synthetic");
            Assert.False(copy.HasPreservedContent);
            Assert.Equal("keep", Assert.Single(copy.RootGroup.Entries).Title);
            Assert.Throws<KdbxException>(() => db.ExportWithDataLoss(destination, true));
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public void LossyPolicyDoesNotOverrideAmbiguousInput()
    {
        using var db = Create();
        Read(db, Xml(entry: "<Extra Ref='999'/>") );
        db.Settings.CompatibilityPolicy = KdbxCompatibilityPolicy.AllowDataLoss;
        Assert.Contains(db.GetCompatibilityReport(true), x => x.Code == "Content.Unsupported" && x.Severity == "Error");
        string directory = Directory.CreateTempSubdirectory().FullName;
        try
        {
            string path = Path.Combine(directory, "must-not-exist.kdbx");
            Assert.Throws<KdbxException>(() => db.ExportWithDataLoss(path, true));
            Assert.False(File.Exists(path));
        }
        finally { Directory.Delete(directory, recursive: true); }
    }
}
