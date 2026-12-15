using System.Security.Cryptography;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

public sealed partial class MetadataUpdateTests : IDisposable
{
    private const string Prefix = "KeePassXCCardPrint/v1/";
    private readonly string _directory = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
    private string Source => Path.Combine(_directory, "source.kdbx");
    private string Candidate => Path.Combine(_directory, "candidate.kdbx");

    public MetadataUpdateTests() => Directory.CreateDirectory(_directory);
    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private void Create(ushort major = 4, ushort minor = 1, bool compressed = true, bool composite = false)
    {
        var settings = Helpers.FunctionalSettings(compressed ? CipherAlgorithm.Aes256Cbc : CipherAlgorithm.ChaCha20);
        settings.IsCompressed = compressed;
        settings.Format = major == 3 ? KdbxFormat.Kdbx3 : KdbxFormat.Kdbx4;
        settings.SaveVersionMode = KdbxSaveVersionMode.Explicit;
        settings.TargetVersion = new KdbxVersion(major, minor);
        if (major == 3)
        {
            settings.Kdf = new AesKdf(new byte[32], 1000);
            settings.Cipher = CipherAlgorithm.Aes256Cbc;
            settings.InnerStreamAlgorithm = ProtectedStreamAlgorithm.Salsa20;
        }
        using var key = Key(composite);
        using var db = KdbxDatabase.CreateWithKey(key, settings);
        db.Metadata.Name = "Fixture";
        db.Metadata.CustomData.Add(new CustomDataItem { Key = "foreign/key", Value = "untouched" });
        db.Metadata.CustomData.Add(new CustomDataItem { Key = Prefix + "existing", Value = "old" });
        var group = new Group { Name = "Nested" };
        var entry = new Entry { Title = "Synthetic", Password = "original-test-value" };
        entry.Binaries.Add(new EntryBinary { Name = "data", Data = [0, 1, 2, 255] });
        group.AddEntry(entry);
        db.RootGroup.AddGroup(group);
        entry.Update(e => e.Password = "new-test-value");
        db.SaveAs(Source);
    }

    private static CompositeKey Key(bool composite = false)
    {
        var key = new CompositeKey().AddPassword("test-password");
        if (composite) key.AddComponent(Enumerable.Repeat((byte)0x42, 32).ToArray());
        return key;
    }

    private static Dictionary<string, string> NewItems() => new(StringComparer.Ordinal)
    {
        [Prefix + "op/one"] = "{\"schema\":1}",
        [Prefix + "existing"] = "old"
    };

    [Theory]
    [InlineData(3, 1, true, false)]
    [InlineData(4, 0, false, false)]
    [InlineData(4, 1, true, false)]
    [InlineData(4, 1, false, true)]
    public void Prepare_PreservesSourceAndSupportedContent(ushort major, ushort minor, bool compressed, bool composite)
    {
        Create(major, minor, compressed, composite);
        byte[] before = File.ReadAllBytes(Source);
        using var key = Key(composite);
        byte[] fingerprint = KdbxMetadataUpdate.Prepare(Source, Candidate, key, Prefix, NewItems());
        Assert.Equal(SHA256.HashData(before), fingerprint);
        Assert.Equal(before, File.ReadAllBytes(Source));
        using var original = KdbxDatabase.OpenWithKey(Source, key);
        using var db = KdbxDatabase.OpenWithKey(Candidate, key);
        Assert.Equal(new KdbxVersion(major, minor), db.Version);
        Assert.Equal(original.Settings.Cipher, db.Settings.Cipher);
        Assert.Equal(original.Settings.IsCompressed, db.Settings.IsCompressed);
        Assert.Equal(original.Settings.InnerStreamAlgorithm, db.Settings.InnerStreamAlgorithm);
        Assert.Equal(original.RootGroup.Uuid, db.RootGroup.Uuid);
        Assert.Equal("Fixture", db.Metadata.Name);
        Assert.Equal(3, db.Metadata.CustomData.Count);
        Assert.Equal("untouched", db.Metadata.CustomData.Single(x => x.Key == "foreign/key").Value);
        Assert.Equal("old", db.Metadata.CustomData.Single(x => x.Key == Prefix + "existing").Value);
        Assert.Equal("{\"schema\":1}", db.Metadata.CustomData.Single(x => x.Key == Prefix + "op/one").Value);
        var entry = Assert.Single(Assert.Single(db.RootGroup.Groups).Entries);
        Assert.Equal(Assert.Single(Assert.Single(original.RootGroup.Groups).Entries).Uuid, entry.Uuid);
        Assert.Equal("new-test-value", entry.Password);
        Assert.True(entry.Strings["Password"].Protected);
        Assert.Equal("original-test-value", Assert.Single(entry.History).Password);
        Assert.Equal(new byte[] { 0, 1, 2, 255 }, Assert.Single(entry.Binaries).Data);
        Assert.Empty(Directory.GetFiles(_directory, "*.tmp"));
    }

    [Fact]
    public void Prepare_RepeatedIdenticalItemsAreNotDuplicated()
    {
        Create();
        using var key = Key();
        KdbxMetadataUpdate.Prepare(Source, Candidate, key, Prefix, NewItems());
        string second = Path.Combine(_directory, "second.kdbx");
        KdbxMetadataUpdate.Prepare(Candidate, second, key, Prefix, NewItems());
        using var db = KdbxDatabase.OpenWithKey(second, key);
        Assert.Equal(3, db.Metadata.CustomData.Count);
        Assert.Single(db.Metadata.CustomData, x => x.Key == Prefix + "op/one");
    }

    [Fact]
    public void Prepare_ConflictingValueRefused()
    {
        Create();
        using var key = Key();
        byte[] before = File.ReadAllBytes(Source);
        var additions = NewItems();
        additions[Prefix + "existing"] = "different";
        Assert.Equal(KdbxErrorCode.Conflict, Assert.Throws<KdbxException>(() =>
            KdbxMetadataUpdate.Prepare(Source, Candidate, key, Prefix, additions)).Code);
        Assert.Equal(before, File.ReadAllBytes(Source));
        Assert.False(File.Exists(Candidate));
    }

    [Fact]
    public void Prepare_RejectsForeignKey()
    {
        Create();
        using var key = Key();
        var additions = NewItems();
        additions["foreign/key"] = "overwrite";
        Assert.Equal(KdbxErrorCode.Format, Assert.Throws<KdbxException>(() =>
            KdbxMetadataUpdate.Prepare(Source, Candidate, key, Prefix, additions)).Code);
        Assert.False(File.Exists(Candidate));
    }

    [Fact]
    public void Prepare_RefusesExistingDestinationAndSourceAlias()
    {
        Create();
        using var key = Key();
        byte[] before = File.ReadAllBytes(Source);
        File.WriteAllText(Candidate, "existing");
        Assert.Throws<KdbxException>(() => KdbxMetadataUpdate.Prepare(Source, Candidate, key, Prefix, NewItems()));
        Assert.Throws<KdbxException>(() => KdbxMetadataUpdate.Prepare(Source, Source, key, Prefix, NewItems()));
        Assert.Equal("existing", File.ReadAllText(Candidate));
        Assert.Equal(before, File.ReadAllBytes(Source));
    }

    [Fact]
    public void Prepare_CancellationAndWrongKeyDoNotPublish()
    {
        Create();
        byte[] before = File.ReadAllBytes(Source);
        using var key = Key();
        using var wrong = new CompositeKey().AddPassword("wrong-test-password");
        Assert.ThrowsAny<OperationCanceledException>(() => KdbxMetadataUpdate.Prepare(Source, Candidate, key, Prefix, NewItems(), new CancellationToken(true)));
        Assert.Throws<KdbxException>(() => KdbxMetadataUpdate.Prepare(Source, Candidate, wrong, Prefix, NewItems()));
        Assert.Equal(before, File.ReadAllBytes(Source));
        Assert.False(File.Exists(Candidate));
        Assert.Empty(Directory.GetFiles(_directory, "*.tmp"));
    }

    [Fact]
    public void Prepare_RejectsOversizedValueBeforePublication()
    {
        Create();
        using var key = Key();
        var additions = new Dictionary<string, string> { [Prefix + "oversized"] = new('x', 1024 * 1024 + 1) };
        Assert.Equal(KdbxErrorCode.ResourceLimit, Assert.Throws<KdbxException>(() =>
            KdbxMetadataUpdate.Prepare(Source, Candidate, key, Prefix, additions)).Code);
        Assert.False(File.Exists(Candidate));
    }
}
