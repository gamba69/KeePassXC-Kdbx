using System.Security.Cryptography;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

public sealed partial class MetadataUpdateTests
{
    [Theory]
    [InlineData(3, 1, true, false)]
    [InlineData(4, 0, false, false)]
    [InlineData(4, 1, true, false)]
    [InlineData(4, 1, false, true)]
    public void Changes_MixedBatchPreservesSourceAndSupportedContent(ushort major, ushort minor,
        bool compressed, bool composite)
    {
        Create(major, minor, compressed, composite);
        byte[] before = File.ReadAllBytes(Source);
        using var key = Key(composite);
        string first = Path.Combine(_directory, "first.kdbx");
        KdbxMetadataUpdate.PrepareChanges(Source, first, key, Prefix,
            [KdbxMetadataChange.Add(Prefix + "obsolete", "")]);
        byte[] firstBefore = File.ReadAllBytes(first);
        byte[] fingerprint = KdbxMetadataUpdate.PrepareChanges(first, Candidate, key, Prefix,
        [
            KdbxMetadataChange.Add(Prefix + "z", "new"),
            KdbxMetadataChange.Remove(Prefix + "obsolete", ""),
            KdbxMetadataChange.Replace(Prefix + "existing", "old", ""),
            KdbxMetadataChange.Add(Prefix + "a", "<&>\nUnicode: \u0416")
        ]);
        Assert.Equal(SHA256.HashData(firstBefore), fingerprint);
        Assert.Equal(firstBefore, File.ReadAllBytes(first));
        Assert.Equal(before, File.ReadAllBytes(Source));
        using var original = KdbxDatabase.OpenWithKey(first, key);
        using var db = KdbxDatabase.OpenWithKey(Candidate, key);
        Assert.Equal(new KdbxVersion(major, minor), db.Version);
        Assert.Equal(original.Settings.Cipher, db.Settings.Cipher);
        Assert.Equal(original.Settings.IsCompressed, db.Settings.IsCompressed);
        Assert.Equal(original.Settings.InnerStreamAlgorithm, db.Settings.InnerStreamAlgorithm);
        Assert.Equal(original.RootGroup.Uuid, db.RootGroup.Uuid);
        Assert.Equal("Fixture", db.Metadata.Name);
        Assert.Equal(new[] { "foreign/key", Prefix + "existing", Prefix + "a", Prefix + "z" },
            db.Metadata.CustomData.Select(x => x.Key).ToArray());
        Assert.Equal("untouched", db.Metadata.CustomData[0].Value);
        Assert.Empty(db.Metadata.CustomData[1].Value);
        Assert.Equal("<&>\nUnicode: \u0416", db.Metadata.CustomData[2].Value);
        Assert.Equal("new", db.Metadata.CustomData[3].Value);
        var entry = Assert.Single(Assert.Single(db.RootGroup.Groups).Entries);
        Assert.Equal(Assert.Single(Assert.Single(original.RootGroup.Groups).Entries).Uuid, entry.Uuid);
        Assert.Equal("new-test-value", entry.Password);
        Assert.True(entry.Strings["Password"].Protected);
        Assert.Equal("original-test-value", Assert.Single(entry.History).Password);
        Assert.Equal(new byte[] { 0, 1, 2, 255 }, Assert.Single(entry.Binaries).Data);
        Assert.Empty(Directory.GetFiles(_directory, "*.tmp"));
    }

    [Theory]
    [InlineData("add")]
    [InlineData("replace-missing")]
    [InlineData("replace-wrong")]
    [InlineData("remove-missing")]
    [InlineData("remove-wrong")]
    public void Changes_ConflictRefusesEntireBatch(string scenario)
    {
        Create();
        using var key = Key();
        var conflict = scenario switch
        {
            "add" => KdbxMetadataChange.Add(Prefix + "existing", "old"),
            "replace-missing" => KdbxMetadataChange.Replace(Prefix + "missing", "", "new"),
            "replace-wrong" => KdbxMetadataChange.Replace(Prefix + "existing", "OLD", "new"),
            "remove-missing" => KdbxMetadataChange.Remove(Prefix + "missing", ""),
            _ => KdbxMetadataChange.Remove(Prefix + "existing", "OLD")
        };
        AssertRejected(key, KdbxErrorCode.Conflict,
            [KdbxMetadataChange.Add(Prefix + "valid", "value"), conflict]);
    }

    [Fact]
    public void Changes_RejectsInvalidRequests()
    {
        Create();
        using var key = Key();
        AssertRejected(key, KdbxErrorCode.Format, []);
        AssertRejected(key, KdbxErrorCode.Format, [null!]);
        AssertRejected(key, KdbxErrorCode.Format, [KdbxMetadataChange.Remove("foreign/key", "untouched")]);
        AssertRejected(key, KdbxErrorCode.Format, [KdbxMetadataChange.Add(Prefix, "value")]);
        AssertRejected(key, KdbxErrorCode.Format, [KdbxMetadataChange.Add(Prefix.ToUpperInvariant() + "x", "value")]);
        AssertRejected(key, KdbxErrorCode.Format,
            [KdbxMetadataChange.Replace(Prefix + "existing", "old", "new"),
             KdbxMetadataChange.Remove(Prefix + "existing", "old")]);
        AssertRejected(key, KdbxErrorCode.Format, [KdbxMetadataChange.Add(Prefix + "x", "\0")]);
        AssertRejected(key, KdbxErrorCode.Format, [KdbxMetadataChange.Add(Prefix + "\0", "x")]);
        AssertRejected(key, KdbxErrorCode.Format, [KdbxMetadataChange.Add(Prefix + "x", "\ud800")]);
        AssertRejected(key, KdbxErrorCode.Format, [KdbxMetadataChange.Remove(Prefix + "existing", "\ud800")]);
        AssertRejected(key, KdbxErrorCode.ResourceLimit,
            [KdbxMetadataChange.Add(Prefix + "x", new string('x', 1024 * 1024 + 1))]);
        AssertRejected(key, KdbxErrorCode.ResourceLimit,
            [KdbxMetadataChange.Replace(Prefix + "existing", "old", new string('x', 1024 * 1024 + 1))]);
        AssertRejected(key, KdbxErrorCode.ResourceLimit,
            [KdbxMetadataChange.Add(Prefix + new string('x', 4096), "value")]);
        AssertRejected(key, KdbxErrorCode.ResourceLimit,
            Enumerable.Repeat(KdbxMetadataChange.Add(Prefix + "x", "x"), 200_001).ToArray());
    }

    [Fact]
    public void Changes_CancellationWrongKeyAndExistingDestinationDoNotPublish()
    {
        Create();
        byte[] before = File.ReadAllBytes(Source);
        using var key = Key();
        using var wrong = new CompositeKey().AddPassword("wrong-test-password");
        KdbxMetadataChange[] changes = [KdbxMetadataChange.Remove(Prefix + "existing", "old")];
        Assert.ThrowsAny<OperationCanceledException>(() => KdbxMetadataUpdate.PrepareChanges(
            Source, Candidate, key, Prefix, changes, new CancellationToken(true)));
        Assert.Throws<KdbxException>(() => KdbxMetadataUpdate.PrepareChanges(Source, Candidate, wrong, Prefix, changes));
        Assert.False(File.Exists(Candidate));
        File.WriteAllText(Candidate, "existing");
        Assert.Equal(KdbxErrorCode.Conflict, Assert.Throws<KdbxException>(() =>
            KdbxMetadataUpdate.PrepareChanges(Source, Candidate, key, Prefix, changes)).Code);
        Assert.Equal(KdbxErrorCode.Conflict, Assert.Throws<KdbxException>(() =>
            KdbxMetadataUpdate.PrepareChanges(Source, Source, key, Prefix, changes)).Code);
        Assert.Equal("existing", File.ReadAllText(Candidate));
        Assert.Equal(before, File.ReadAllBytes(Source));
        Assert.Empty(Directory.GetFiles(_directory, "*.tmp"));
    }

    [Fact]
    public void Changes_ClearAndReinitializeDistinguishAbsentAndEmpty()
    {
        Create();
        using var key = Key();
        KdbxMetadataUpdate.PrepareChanges(Source, Candidate, key, Prefix,
            [KdbxMetadataChange.Remove(Prefix + "existing", "old")]);
        using (var db = KdbxDatabase.OpenWithKey(Candidate, key))
            Assert.Equal("foreign/key", Assert.Single(db.Metadata.CustomData).Key);
        string second = Path.Combine(_directory, "second.kdbx");
        Assert.Equal(KdbxErrorCode.Conflict, Assert.Throws<KdbxException>(() =>
            KdbxMetadataUpdate.PrepareChanges(Candidate, second, key, Prefix,
                [KdbxMetadataChange.Remove(Prefix + "existing", "old")])).Code);
        KdbxMetadataUpdate.PrepareChanges(Candidate, second, key, Prefix,
            [KdbxMetadataChange.Add(Prefix + "existing", "")]);
        string third = Path.Combine(_directory, "third.kdbx");
        KdbxMetadataUpdate.PrepareChanges(second, third, key, Prefix,
            [KdbxMetadataChange.Replace(Prefix + "existing", "", "new")]);
        using var result = KdbxDatabase.OpenWithKey(third, key);
        Assert.Equal("new", result.Metadata.CustomData.Single(x => x.Key == Prefix + "existing").Value);
    }

    [Fact]
    public void Changes_TimestampsArePreservedForUntouchedAndUnchangedItems()
    {
        Create();
        using var key = Key();
        var timestamp = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        string dated = Path.Combine(_directory, "dated.kdbx");
        using (var db = KdbxDatabase.OpenWithKey(Source, key))
        {
            foreach (var item in db.Metadata.CustomData) item.LastModificationTime = timestamp;
            db.Metadata.CustomData.Add(new CustomDataItem { Key = Prefix + "unchanged", Value = "same", LastModificationTime = timestamp });
            db.SaveAs(dated);
        }
        KdbxMetadataUpdate.PrepareChanges(dated, Candidate, key, Prefix,
            [KdbxMetadataChange.Replace(Prefix + "existing", "old", "new"),
             KdbxMetadataChange.Replace(Prefix + "unchanged", "same", "same")]);
        using var result = KdbxDatabase.OpenWithKey(Candidate, key);
        Assert.Equal(timestamp, result.Metadata.CustomData.Single(x => x.Key == "foreign/key").LastModificationTime);
        Assert.Equal(timestamp, result.Metadata.CustomData.Single(x => x.Key == Prefix + "unchanged").LastModificationTime);
        Assert.Null(result.Metadata.CustomData.Single(x => x.Key == Prefix + "existing").LastModificationTime);
    }

    [Fact]
    public void Changes_OversizedExistingItemCanBeRemovedOrShrunkButNotRetained()
    {
        Create();
        using var key = Key();
        string oversized = new('x', 1024 * 1024 + 1);
        string large = Path.Combine(_directory, "large.kdbx");
        using (var db = KdbxDatabase.OpenWithKey(Source, key))
        {
            db.Metadata.CustomData.Add(new CustomDataItem { Key = Prefix + "large", Value = oversized });
            db.SaveAs(large);
        }
        byte[] before = File.ReadAllBytes(large);
        Assert.Equal(KdbxErrorCode.ResourceLimit, Assert.Throws<KdbxException>(() =>
            KdbxMetadataUpdate.PrepareChanges(large, Candidate, key, Prefix,
                [KdbxMetadataChange.Remove(Prefix + "existing", "old")])).Code);
        Assert.False(File.Exists(Candidate));
        KdbxMetadataUpdate.PrepareChanges(large, Candidate, key, Prefix,
            [KdbxMetadataChange.Replace(Prefix + "large", oversized, "small")]);
        string removed = Path.Combine(_directory, "removed.kdbx");
        KdbxMetadataUpdate.PrepareChanges(large, removed, key, Prefix,
            [KdbxMetadataChange.Remove(Prefix + "large", oversized)]);
        Assert.Equal(before, File.ReadAllBytes(large));
        using var shrunk = KdbxDatabase.OpenWithKey(Candidate, key);
        using var cleared = KdbxDatabase.OpenWithKey(removed, key);
        Assert.Equal("small", shrunk.Metadata.CustomData.Single(x => x.Key == Prefix + "large").Value);
        Assert.DoesNotContain(cleared.Metadata.CustomData, x => x.Key == Prefix + "large");
    }

    private void AssertRejected(CompositeKey key, KdbxErrorCode code, KdbxMetadataChange[] changes)
    {
        byte[] before = File.ReadAllBytes(Source);
        Assert.Equal(code, Assert.Throws<KdbxException>(() =>
            KdbxMetadataUpdate.PrepareChanges(Source, Candidate, key, Prefix, changes)).Code);
        Assert.Equal(before, File.ReadAllBytes(Source));
        Assert.False(File.Exists(Candidate));
        Assert.Empty(Directory.GetFiles(_directory, "*.tmp"));
    }
}
