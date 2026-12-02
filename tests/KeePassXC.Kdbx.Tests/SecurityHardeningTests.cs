using System.Security.Cryptography;
using System.Text;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

public sealed class SecurityHardeningTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("kdbx-hardening-").FullName;

    private string PathFor(string name) => Path.Combine(_dir, name);

    private static KdbxDatabase CreateSmall() => KdbxDatabase.Create("123", new KdbxSettings
    {
        Cipher = CipherAlgorithm.Aes256Cbc,
        Kdf = new Argon2Kdf(new byte[32], 1, 1024, 2)
    });

    private string CreateFile()
    {
        string path = PathFor("vault.kdbx");
        using var db = CreateSmall();
        db.Metadata.Name = "original";
        db.SaveAs(path);
        return path;
    }

    [Fact]
    public void CallerKeyRemainsUsableAfterDatabaseDisposal()
    {
        using var key = new CompositeKey("123");
        byte[] expected = key.GetRawKey();
        try
        {
            using (var first = new KdbxDatabase(key))
                Assert.Equal(expected, first.Key.GetRawKey());
            Assert.Equal(expected, key.GetRawKey());
            using var second = new KdbxDatabase(key);
            Assert.Equal(expected, second.Key.GetRawKey());
        }
        finally { CryptographicOperations.ZeroMemory(expected); }
    }

    [Fact]
    public void KeySnapshotSurvivesCallerMutationAndDisposal()
    {
        string path = CreateFile();
        using var key = new CompositeKey("123");
        using var db = new KdbxDatabase(path, key);
        key.AddPassword("unrelated component");
        key.Dispose();
        db.Open();
        Assert.Equal("original", db.Metadata.Name);
        db.Metadata.Name = "updated";
        db.Save();
        using var result = KdbxDatabase.Open(path, "123");
        Assert.Equal("updated", result.Metadata.Name);
    }

    [Fact]
    public void DisposedKeyRejectsAllFurtherUses()
    {
        using var key = new CompositeKey("123");
        key.Dispose();
        key.Dispose();
        Assert.Throws<ObjectDisposedException>(() => key.AddPassword("another"));
        Assert.Throws<ObjectDisposedException>(() => key.AddComponent(new byte[32]));
        Assert.Throws<ObjectDisposedException>(() => key.AddKeyFile(PathFor("missing.keyx")));
        Assert.Throws<ObjectDisposedException>(() => key.GetRawKey());
        Assert.Throws<ObjectDisposedException>(() => new KdbxDatabase(key));
    }

    [Fact]
    public async Task DisposedDatabaseRejectsFileOperationsAndModelAccess()
    {
        string path = CreateFile();
        using var db = KdbxDatabase.Open(path, "123");
        db.Dispose();
        db.Dispose();
        Assert.Throws<ObjectDisposedException>(() => db.Open());
        Assert.Throws<ObjectDisposedException>(() => db.Save());
        Assert.Throws<ObjectDisposedException>(() => db.SaveAs(PathFor("new.kdbx")));
        Assert.Throws<ObjectDisposedException>(() => db.Metadata);
        Assert.Throws<ObjectDisposedException>(() => db.RootGroup);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => db.OpenAsync());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => db.SaveAsync());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => db.SaveAsAsync(PathFor("new.kdbx")));
    }

    [Fact]
    public void ContentFingerprintDetectsChangeWithSameLengthAndTimestamp()
    {
        string path = CreateFile();
        using var db = KdbxDatabase.Open(path, "123");
        var originalTime = File.GetLastWriteTimeUtc(path);
        byte[] modified = File.ReadAllBytes(path);
        modified[^1] ^= 0x01;
        File.WriteAllBytes(path, modified);
        File.SetLastWriteTimeUtc(path, originalTime);
        db.RootGroup.AddEntry(new Entry { Title = "pending" });
        Assert.Equal(KdbxErrorCode.Conflict, Assert.Throws<KdbxException>(() => db.Save()).Code);
        Assert.Equal(modified, File.ReadAllBytes(path));
        Assert.True(db.HasChanges);
        Assert.Single(Directory.GetFiles(_dir));
    }

    [Fact]
    public void StaleInstanceCannotReplaceNewerDatabase()
    {
        string path = CreateFile();
        using var first = KdbxDatabase.Open(path, "123");
        using var second = KdbxDatabase.Open(path, "123");
        first.Metadata.Name = "winner";
        first.Save();
        byte[] updated = File.ReadAllBytes(path);
        second.Metadata.Name = "stale";
        Assert.Equal(KdbxErrorCode.Conflict, Assert.Throws<KdbxException>(() => second.Save()).Code);
        Assert.Equal(updated, File.ReadAllBytes(path));
        using var reopened = KdbxDatabase.Open(path, "123");
        Assert.Equal("winner", reopened.Metadata.Name);
    }

    [Fact]
    public void DeletedTrackedFileIsNotRecreatedImplicitly()
    {
        string path = CreateFile();
        using var db = KdbxDatabase.Open(path, "123");
        File.Delete(path);
        Assert.Equal(KdbxErrorCode.Conflict, Assert.Throws<KdbxException>(() => db.Save()).Code);
        Assert.False(File.Exists(path));
    }

    [Fact]
    public void SaveAsRefusesUnrelatedExistingDestination()
    {
        string path = CreateFile();
        string other = PathFor("other.kdbx");
        byte[] content = [1, 2, 3];
        File.WriteAllBytes(other, content);
        using var db = KdbxDatabase.Open(path, "123");
        Assert.Equal(KdbxErrorCode.Conflict, Assert.Throws<KdbxException>(() => db.SaveAs(other)).Code);
        Assert.Equal(content, File.ReadAllBytes(other));
        Assert.Equal(path, db.FileInfo!.FullName);
        Assert.Equal(2, Directory.GetFiles(_dir).Length);
    }

    [Fact]
    public void FailedReopenPreservesPreviouslyLoadedStateAndFingerprint()
    {
        string path = CreateFile();
        using var db = KdbxDatabase.Open(path, "123");
        byte[] original = File.ReadAllBytes(path);
        File.WriteAllBytes(path, [0, 1, 2]);
        Assert.Equal(KdbxErrorCode.Format, Assert.Throws<KdbxException>(() => db.Open()).Code);
        Assert.Equal("original", db.Metadata.Name);
        Assert.Equal(KdbxErrorCode.Conflict, Assert.Throws<KdbxException>(() => db.Save()).Code);
        File.WriteAllBytes(path, original);
        db.Save();
        Assert.True(File.Exists(path));
    }

    [Fact]
    public void FailedHeaderAuthenticationIsClassifiedWithoutPasswordOrInnerDetails()
    {
        string path = CreateFile();
        var ex = Assert.Throws<KdbxException>(() => KdbxDatabase.Open(path, "private-wrong-password"));
        Assert.Equal(KdbxErrorCode.Authentication, ex.Code);
        Assert.Null(ex.InnerException);
        Assert.DoesNotContain("private-wrong-password", ex.Message);
    }

    [Fact]
    public void HeaderHashFailureIsIntegrityError()
    {
        string path = CreateFile();
        byte[] content = File.ReadAllBytes(path);
        using var reader = new BinaryReader(new MemoryStream(content));
        KdbxHeader.Read(reader);
        content[checked((int)reader.BaseStream.Position)] ^= 0x01;
        File.WriteAllBytes(path, content);
        Assert.Equal(KdbxErrorCode.Integrity, Assert.Throws<KdbxException>(() => KdbxDatabase.Open(path, "123")).Code);
    }

    [Fact]
    public void KdfPolicyFailureIsClassifiedBeforeDerivation()
    {
        string path = CreateFile();
        using var db = new KdbxDatabase(path, "123");
        db.ResourceLimits.MaxArgon2MemoryKib = 512;
        Assert.Equal(KdbxErrorCode.ResourceLimit, Assert.Throws<KdbxException>(() => db.Open()).Code);
    }

    [Fact]
    public void LibraryGeneratedDatabaseCanBeSavedAgain()
    {
        string path = CreateFile();
        using var db = KdbxDatabase.Open(path, "123");
        Assert.False(db.HasUnsupportedContent);
        db.Save();
    }

    [Theory]
    [InlineData("<KeePassFile><Meta><CustomData><Item/></CustomData></Meta><Root><Group/></Root></KeePassFile>")]
    [InlineData("<KeePassFile><Root><Group><Entry><String><Key>Title</Key><Value Ref='0'>t</Value></String></Entry></Group></Root></KeePassFile>")]
    [InlineData("<KeePassFile><Root><Group><Name>a</Name><Name>b</Name></Group></Root></KeePassFile>")]
    [InlineData("<KeePassFile><Root><Group><Future Ref='0'/><Group/><Entry/></Group></Root></KeePassFile>")]
    [InlineData("<KeePassFile><Root><Group/><DeletedObjects><DeletedObject/></DeletedObjects></Root></KeePassFile>")]
    public void UnsupportedXmlPreventsSaving(string xml)
    {
        using var db = CreateSmall();
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(xml));
        var ps = new ProtectedStream(ProtectedStreamAlgorithm.ChaCha20, new byte[64]);
        new KdbxXmlReader(db, ps, isV4: true).ReadFrom(input);
        Assert.True(db.HasUnsupportedContent);
        string path = PathFor("must-not-write.kdbx");
        Assert.Equal(KdbxErrorCode.DataLossRisk, Assert.Throws<KdbxException>(() => db.SaveAs(path)).Code);
        Assert.False(File.Exists(path));
    }

    [Fact]
    public void UnreferencedBinaryPoolIsPreserved()
    {
        using var db = CreateSmall();
        using var input = new MemoryStream(Encoding.UTF8.GetBytes("<KeePassFile><Root><Group/></Root></KeePassFile>"));
        var ps = new ProtectedStream(ProtectedStreamAlgorithm.ChaCha20, new byte[64]);
        new KdbxXmlReader(db, ps, isV4: true, binaryPool: [(false, new byte[] { 1, 2, 3 })]).ReadFrom(input);
        Assert.False(db.HasUnsupportedContent);
        Assert.True(db.HasPreservedContent);
        Assert.Equal(new byte[] { 1, 2, 3 }, Assert.Single(db.Preserved.OrphanBinaries).Data);
    }

    [Fact]
    public void ProtectedBinaryCannotBeSilentlyDowngradedToV3()
    {
        using var db = KdbxDatabase.Create("123", new KdbxSettings
        {
            Format = KdbxFormat.Kdbx3,
            Kdf = new AesKdf(new byte[32], 32)
        });
        var entry = new Entry { Title = "attachment" };
        entry.Binaries.Add(new EntryBinary { Data = [1, 2, 3], IsProtected = true });
        db.RootGroup.AddEntry(entry);
        string path = PathFor("downgrade.kdbx");
        Assert.Equal(KdbxErrorCode.DataLossRisk, Assert.Throws<KdbxException>(() => db.SaveAs(path)).Code);
        Assert.False(File.Exists(path));
    }

    [Fact]
    public void ExistingKeyFileIsNeverReplacedByGeneration()
    {
        string path = PathFor("key.keyx");
        KeyFile.Generate(path);
        byte[] original = File.ReadAllBytes(path);
        Assert.ThrowsAny<IOException>(() => KeyFile.Generate(path));
        Assert.Equal(original, File.ReadAllBytes(path));
        Assert.Single(Directory.GetFiles(_dir));
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);
}
