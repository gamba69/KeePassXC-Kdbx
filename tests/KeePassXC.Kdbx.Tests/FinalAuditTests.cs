using System.Security.Cryptography;
using System.Text;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

public sealed class FinalAuditTests
{
    [Fact]
    public void SensitiveStreamWipesEveryReplacedBufferAndTruncatedData()
    {
        using var stream = new SensitiveMemoryStream();
        stream.Capacity = 4;
        stream.Write(new byte[] { 1, 2, 3, 4 });
        byte[] original = stream.GetBuffer();
        Assert.Throws<ArgumentOutOfRangeException>(() => stream.Capacity = 3);
        Assert.Equal(new byte[] { 1, 2, 3, 4 }, stream.ToArray());
        stream.WriteByte(5);
        Assert.All(original, b => Assert.Equal((byte)0, b));
        byte[] second = stream.GetBuffer();
        stream.Write(new byte[second.Length].AsSpan());
        Assert.All(second, b => Assert.Equal((byte)0, b));
        byte[] third = stream.GetBuffer();
        stream.SetLength(third.Length + 1L);
        Assert.All(third, b => Assert.Equal((byte)0, b));
        Assert.Equal(new byte[] { 1, 2, 3, 4, 5 }, stream.ToArray()[..5]);
        byte[] fourth = stream.GetBuffer();
        stream.SetLength(2);
        Assert.Equal(new byte[] { 1, 2 }, stream.ToArray());
        Assert.All(fourth[2..], b => Assert.Equal((byte)0, b));
        stream.Capacity = 2;
        Assert.All(fourth, b => Assert.Equal((byte)0, b));
        byte[] last = stream.GetBuffer();
        stream.Dispose();
        Assert.All(last, b => Assert.Equal((byte)0, b));
    }

    [Fact]
    public void SensitiveSpanIoPreservesAliasedInputAndZeroFillsGaps()
    {
        using var stream = new SensitiveMemoryStream();
        stream.Capacity = 4;
        stream.Write(new byte[] { 1, 2, 3, 4 });
        byte[] old = stream.GetBuffer();
        stream.Write(old.AsSpan());
        Assert.All(old, b => Assert.Equal((byte)0, b));
        Assert.Equal(new byte[] { 1, 2, 3, 4, 1, 2, 3, 4 }, stream.ToArray());
        stream.Position = 10;
        stream.Write(new byte[] { 9 }, 0, 1);
        stream.Position = 7;
        Span<byte> read = stackalloc byte[4];
        Assert.Equal(4, stream.Read(read));
        Assert.Equal(new byte[] { 4, 0, 0, 9 }, read.ToArray());
        Assert.Equal(0, stream.Read(read));
        stream.Dispose();
        Assert.Throws<ObjectDisposedException>(() => stream.Write(new byte[] { 1 }.AsSpan()));
    }

    [Fact]
    public void PasswordEncodingRejectsInvalidUtf16WithoutChangingExistingKey()
    {
        const string password = "synthetic-\U0001F510-\u0416";
        using var key = new CompositeKey(password);
        byte[] expected = SHA256.HashData(SHA256.HashData(Encoding.UTF8.GetBytes(password)));
        Assert.Equal(expected, key.GetRawKey());
        var error = Assert.Throws<KdbxException>(() => key.AddPassword("synthetic-\uD800"));
        Assert.Equal(KdbxErrorCode.Credential, error.Code);
        Assert.Null(error.InnerException);
        Assert.DoesNotContain("synthetic", error.Message);
        Assert.Equal(expected, key.GetRawKey());
    }

    [Fact]
    public void VariantDictionaryRejectsInvalidUtf16KeysAndValues()
    {
        foreach (var map in new[]
        {
            new Dictionary<string, object> { ["\uD800"] = 1u },
            new Dictionary<string, object> { ["value"] = "\uDC00" }
        })
        {
            var error = Assert.Throws<InvalidDataException>(() => new VariantMap(map).Serialize());
            Assert.True(KdbxFailure.TryClassify(error, out var code));
            Assert.Equal(KdbxErrorCode.Format, code);
            Assert.Null(error.InnerException);
        }
        const string text = "\u0416\U0001F510";
        Assert.Equal(text, VariantMap.Read(new VariantMap(new Dictionary<string, object> { [text] = text }).Serialize())[text]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void InvalidTextCannotReplaceExistingDatabase(bool protectedValue)
    {
        string directory = Directory.CreateTempSubdirectory("kdbx-audit-").FullName;
        try
        {
            string path = Path.Combine(directory, "vault.kdbx");
            using var db = KdbxDatabase.Create("audit", Helpers.FunctionalSettings());
            var entry = new Entry { Title = "synthetic" };
            db.RootGroup.AddEntry(entry);
            db.SaveAs(path);
            byte[] original = File.ReadAllBytes(path);
            entry.Strings["bad"] = new EntryString { Value = "synthetic-\uD800", Protected = protectedValue };
            var error = Assert.Throws<KdbxException>(() => db.Save());
            Assert.Equal(KdbxErrorCode.Format, error.Code);
            Assert.Null(error.InnerException);
            Assert.DoesNotContain("synthetic", error.Message);
            Assert.Equal(original, File.ReadAllBytes(path));
            Assert.Single(Directory.GetFiles(directory));
            entry.Strings.Remove("bad");
            db.Save();
            using var reopened = KdbxDatabase.Open(path, "audit");
            Assert.Equal("synthetic", Assert.Single(reopened.RootGroup.Entries).Title);
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public void XmlForbiddenControlCharacterIsRejectedInUnprotectedText()
    {
        using var db = KdbxDatabase.Create("audit", Helpers.FunctionalSettings());
        db.RootGroup.Name = "synthetic\u0000";
        var error = Assert.Throws<InvalidDataException>(() => WriteModelValidation.Validate(db, db.ResourceLimits, default));
        Assert.True(KdbxFailure.TryClassify(error, out var code));
        Assert.Equal(KdbxErrorCode.Format, code);
        Assert.Null(error.InnerException);
    }

    [Theory]
    [InlineData(3, 1)]
    [InlineData(4, 0)]
    [InlineData(4, 1)]
    public void MixedNewlinesAndProtectedUnicodeSurviveEncryptedRoundTrip(int major, int minor)
    {
        string directory = Directory.CreateTempSubdirectory("kdbx-audit-").FullName;
        try
        {
            string path = Path.Combine(directory, "vault.kdbx");
            using var db = KdbxDatabase.Create("audit", new KdbxSettings
            {
                Format = major == 3 ? KdbxFormat.Kdbx3 : KdbxFormat.Kdbx4,
                SaveVersionMode = KdbxSaveVersionMode.Explicit,
                TargetVersion = new KdbxVersion((ushort)major, (ushort)minor),
                Kdf = new AesKdf(new byte[32], 16)
            });
            const string text = "one\r\ntwo\rthree\nfour\t\U0001F510\u0416";
            const string secret = text + "\u0000";
            db.Metadata.Description = text;
            db.RootGroup.Notes = text;
            var entry = new Entry { Title = "synthetic", Notes = text, Password = secret };
            entry.Strings["custom"] = new EntryString { Value = text };
            db.RootGroup.AddEntry(entry);
            db.SaveAs(path);
            using var reopened = KdbxDatabase.Open(path, "audit");
            Assert.Equal(text, reopened.Metadata.Description);
            Assert.Equal(text, reopened.RootGroup.Notes);
            var actual = Assert.Single(reopened.RootGroup.Entries);
            Assert.Equal(text, actual.Notes);
            Assert.Equal(text, actual.Strings["custom"].Value);
            Assert.True(actual.Strings["Password"].Protected);
            Assert.Equal(secret, actual.Password);
        }
        finally { Directory.Delete(directory, recursive: true); }
    }
}
