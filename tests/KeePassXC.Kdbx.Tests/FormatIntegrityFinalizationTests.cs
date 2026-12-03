using System.Text;
using System.Xml.Linq;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

public sealed class FormatIntegrityFinalizationTests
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

    private static KdbxDatabase RoundTrip(KdbxDatabase source)
    {
        using var stream = new MemoryStream();
        new KdbxWriter(source).WriteTo(stream);
        stream.Position = 0;
        using var key = new CompositeKey("synthetic");
        var copy = new KdbxDatabase(key);
        try { new KdbxReader(copy).ReadFrom(stream); return copy; }
        catch { copy.Dispose(); throw; }
    }

    private static string Uuid(Guid id) => Convert.ToBase64String(id.ToByteArray());
    private static ProtectedStream Cipher() => new(ProtectedStreamAlgorithm.Salsa20, new byte[32]);
    private static string Document(string entries, string meta = "") =>
        $"<KeePassFile><Meta>{meta}</Meta><Root><Group><UUID>{Uuid(Guid.NewGuid())}</UUID>{entries}</Group></Root></KeePassFile>";
    private static string EntryXml(Guid id, string content) => $"<Entry><UUID>{Uuid(id)}</UUID>{content}</Entry>";
    private static void ReadXml(KdbxDatabase db, string xml, IReadOnlyList<(bool IsProtected, byte[] Data)>? pool = null)
    {
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(xml));
        new KdbxXmlReader(db, Cipher(), db.Version.Major == 4, pool).ReadFrom(input);
    }

    [Theory]
    [InlineData(3, 1)]
    [InlineData(4, 0)]
    [InlineData(4, 1)]
    public void DeduplicatedAttachmentsAreIndependentAcrossEntriesAndHistory(int major, int minor)
    {
        using var source = Create(major, minor);
        var first = new Entry { Title = "first" };
        var second = new Entry { Title = "second" };
        byte[] bytes = [1, 2, 3];
        first.Binaries.Add(new EntryBinary { Name = "file", Data = bytes, IsProtected = major == 4 });
        first.Update(e => e.Notes = "updated");
        second.Binaries.Add(new EntryBinary { Name = "file", Data = bytes, IsProtected = major == 4 });
        source.RootGroup.AddEntry(first);
        source.RootGroup.AddEntry(second);
        Assert.Single(new KdbxXmlWriter(source, Cipher(), major == 4).BinaryPool);
        using var copy = RoundTrip(source);
        var live = Assert.IsType<Entry>(copy.FindEntry("first"));
        var other = Assert.IsType<Entry>(copy.FindEntry("second"));
        var history = Assert.Single(live.History);
        var currentData = Assert.Single(live.Binaries).Data;
        var historyData = Assert.Single(history.Binaries).Data;
        var otherData = Assert.Single(other.Binaries).Data;
        Assert.NotSame(currentData, historyData);
        Assert.NotSame(currentData, otherData);
        Assert.NotSame(historyData, otherData);
        currentData[0] = 9;
        Assert.Equal(bytes, historyData);
        Assert.Equal(bytes, otherData);
        live.RestoreHistory(0);
        var restored = Assert.Single(live.Binaries).Data;
        Assert.Equal(bytes, restored);
        Assert.NotSame(historyData, restored);
        restored[1] = 8;
        Assert.Equal(bytes, historyData);
        Assert.Equal(bytes, otherData);
        Assert.Contains(live.History, snapshot => snapshot.Binaries[0].Data.SequenceEqual(new byte[] { 9, 2, 3 }));
        using var again = RoundTrip(copy);
        Assert.Equal(new byte[] { 1, 8, 3 }, Assert.Single(again.FindEntry("first")!.Binaries).Data);
        Assert.Equal(bytes, Assert.Single(again.FindEntry("second")!.Binaries).Data);
    }

    [Theory]
    [InlineData(3, 1)]
    [InlineData(4, 0)]
    [InlineData(4, 1)]
    public void ExpandedBinaryBudgetIsEnforcedOnReadAndWrite(int major, int minor)
    {
        using var source = Create(major, minor);
        var entry = new Entry();
        byte[] bytes = [1, 2, 3];
        entry.Binaries.Add(new EntryBinary { Name = "first", Data = bytes });
        entry.Binaries.Add(new EntryBinary { Name = "second", Data = bytes });
        source.RootGroup.AddEntry(entry);
        using var wire = new MemoryStream();
        new KdbxWriter(source).WriteTo(wire);
        source.ResourceLimits.MaxBinaryBytes = 5;
        var error = Assert.Throws<InvalidDataException>(() => WriteModelValidation.Validate(source, source.ResourceLimits, default));
        Assert.True(KdbxFailure.TryClassify(error, out var code));
        Assert.Equal(KdbxErrorCode.ResourceLimit, code);
        using var key = new CompositeKey("synthetic");
        using var target = new KdbxDatabase(key);
        target.ResourceLimits.MaxBinaryBytes = 5;
        byte[] encoded = wire.ToArray();
        using var tooLarge = new MemoryStream(encoded);
        var readError = Assert.Throws<InvalidDataException>(() => new KdbxReader(target).ReadFrom(tooLarge));
        Assert.True(KdbxFailure.TryClassify(readError, out code));
        Assert.Equal(KdbxErrorCode.ResourceLimit, code);
        Assert.Throws<InvalidOperationException>(() => _ = target.RootGroup);
        target.ResourceLimits.MaxBinaryBytes = 6;
        target.ResourceLimits.MaxBinaries = 1;
        using var tooMany = new MemoryStream(encoded);
        var countError = Assert.Throws<InvalidDataException>(() => new KdbxReader(target).ReadFrom(tooMany));
        Assert.True(KdbxFailure.TryClassify(countError, out code));
        Assert.Equal(KdbxErrorCode.ResourceLimit, code);
        target.ResourceLimits.MaxBinaries = 2;
        using var accepted = new MemoryStream(encoded);
        new KdbxReader(target).ReadFrom(accepted);
        Assert.Equal(2, Assert.Single(target.RootGroup.Entries).Binaries.Count);
    }

    [Fact]
    public void PinnedPoolSnapshotIsIndependentAndCharged()
    {
        const string content = "<Binary><Key>file</Key><Value Ref='0'/></Binary><Plugin Ref='0'/>";
        string xml = Document(EntryXml(Guid.NewGuid(), content));
        using var db = Create();
        db.ResourceLimits.MaxBinaryBytes = 5;
        var error = Assert.Throws<InvalidDataException>(() => ReadXml(db, xml, [(true, new byte[] { 1, 2, 3 })]));
        Assert.True(KdbxFailure.TryClassify(error, out var code));
        Assert.Equal(KdbxErrorCode.ResourceLimit, code);
        db.ResourceLimits.MaxBinaryBytes = 6;
        ReadXml(db, xml, [(true, new byte[] { 1, 2, 3 })]);
        var bytes = Assert.Single(Assert.Single(db.RootGroup.Entries).Binaries).Data;
        var pinned = Assert.Single(db.Preserved.PinnedBinaries).Data;
        Assert.NotSame(bytes, pinned);
        bytes[0] = 9;
        Assert.Equal(new byte[] { 1, 2, 3 }, pinned);
        db.ResourceLimits.MaxBinaryBytes = 64;
        using var copy = RoundTrip(db);
        Assert.Equal(new byte[] { 1, 2, 3 }, copy.Preserved.PinnedBinaries[0].Data);
        Assert.Equal(new byte[] { 9, 2, 3 }, Assert.Single(Assert.Single(copy.RootGroup.Entries).Binaries).Data);
    }

    [Fact]
    public void OpaqueOwnerSurvivesMoveAndTypedCloneDoesNotStealExtension()
    {
        using var db = Create();
        ReadXml(db, Document(EntryXml(Guid.NewGuid(), "<String><Key>Title</Key><Value>original</Value></String><Plugin marker='retained'/>")));
        var original = Assert.Single(db.RootGroup.Entries);
        var destination = new Group { Name = "destination" };
        db.RootGroup.AddGroup(destination);
        original.MoveTo(destination);
        var clone = original.Clone();
        clone.Title = "clone";
        db.RootGroup.AddEntry(clone);
        using var copy = RoundTrip(db);
        using var output = new MemoryStream();
        new KdbxXmlWriter(copy, Cipher(), true).WriteTo(output);
        output.Position = 0;
        var xml = XElement.Load(output);
        var plugin = Assert.Single(xml.Descendants("Plugin"));
        Assert.Equal("retained", (string?)plugin.Attribute("marker"));
        Assert.Equal("original", plugin.Parent!.Elements("String").Single(e => (string?)e.Element("Key") == "Title").Element("Value")!.Value);
        destination.RemoveEntry(original);
        Assert.Contains("Content.PreservedOwnerMissing", db.GetSaveCompatibilityIssues());
        using var rejected = new MemoryStream();
        Assert.Equal(KdbxErrorCode.DataLossRisk, Assert.Throws<KdbxException>(() => new KdbxWriter(db).WriteTo(rejected)).Code);
        Assert.Equal(0L, rejected.Length);
    }

    [Theory]
    [InlineData(3, 1, 4, 0)]
    [InlineData(3, 1, 4, 1)]
    [InlineData(4, 0, 3, 1)]
    [InlineData(4, 0, 4, 1)]
    [InlineData(4, 1, 3, 1)]
    [InlineData(4, 1, 4, 0)]
    public void CommonCredentialCarriersAndHistorySurviveConversion(int fromMajor, int fromMinor, int toMajor, int toMinor)
    {
        using var db = Create(fromMajor, fromMinor);
        var entry = new Entry { Title = "credential" };
        entry.Strings["otp"] = new EntryString { Value = "otpauth://totp/test?secret=JBSWY3DPEHPK3PXP", Protected = true };
        entry.Strings["KPEX_PASSKEY_PRIVATE_KEY_PEM"] = new EntryString { Value = "synthetic key sentinel", Protected = true };
        entry.Strings["KP2A_URL_1"] = new EntryString { Value = "https://example.test" };
        entry.Binaries.Add(new EntryBinary { Name = "KeeAgent.settings", Data = Encoding.UTF8.GetBytes("<settings/>") });
        db.Metadata.CustomData.Add(new CustomDataItem { Key = "KPXC_BROWSER_TEST", Value = "synthetic" });
        bool v4Only = fromMajor == 4 && toMajor == 4;
        if (v4Only)
        {
            db.RootGroup.CustomData.Add(new CustomDataItem { Key = "KeeShare/Reference", Value = "opaque share sentinel" });
            entry.CustomData.Add(new CustomDataItem { Key = "KeePassXC-Browser Settings", Value = "opaque browser sentinel" });
        }
        entry.Update(e => e.Notes = "current");
        db.RootGroup.AddEntry(entry);
        using var decoded = RoundTrip(db);
        decoded.Settings.SaveVersionMode = KdbxSaveVersionMode.Explicit;
        decoded.Settings.TargetVersion = new KdbxVersion((ushort)toMajor, (ushort)toMinor);
        Assert.Empty(decoded.GetSaveCompatibilityIssues());
        using var converted = RoundTrip(decoded);
        Assert.Equal(decoded.Settings.TargetVersion, converted.Version);
        var actual = Assert.Single(converted.RootGroup.Entries);
        Assert.Equal(entry.Uuid, actual.Uuid);
        Assert.Equal("current", actual.Notes);
        Assert.Equal("synthetic", Assert.Single(converted.Metadata.CustomData).Value);
        if (v4Only)
            Assert.Equal("opaque share sentinel", Assert.Single(converted.RootGroup.CustomData).Value);
        foreach (var snapshot in new[] { actual, Assert.Single(actual.History) })
        {
            foreach (string name in new[] { "otp", "KPEX_PASSKEY_PRIVATE_KEY_PEM", "KP2A_URL_1" })
            {
                Assert.Equal(entry.Strings[name].Value, snapshot.Strings[name].Value);
                Assert.Equal(entry.Strings[name].Protected, snapshot.Strings[name].Protected);
            }
            Assert.Equal(entry.Binaries[0].Data, Assert.Single(snapshot.Binaries).Data);
            if (v4Only)
                Assert.Equal("opaque browser sentinel", Assert.Single(snapshot.CustomData).Value);
        }
    }

    [Fact]
    public void DowngradeRefusesV4OnlyExtensionCarriers()
    {
        using var source = Create();
        source.RootGroup.CustomData.Add(new CustomDataItem { Key = "KeeShare/Reference", Value = "opaque share sentinel" });
        using var decoded = RoundTrip(source);
        decoded.Settings.SaveVersionMode = KdbxSaveVersionMode.Explicit;
        decoded.Settings.TargetVersion = new KdbxVersion(3, 1);
        Assert.Contains("Xml.MetadataRequiresV4", decoded.GetSaveCompatibilityIssues());
        using var rejected = new MemoryStream();
        Assert.Equal(KdbxErrorCode.DataLossRisk, Assert.Throws<KdbxException>(() => new KdbxWriter(decoded).WriteTo(rejected)).Code);
        Assert.Equal(0L, rejected.Length);
        Assert.Equal("opaque share sentinel", Assert.Single(decoded.RootGroup.CustomData).Value);
    }
}
