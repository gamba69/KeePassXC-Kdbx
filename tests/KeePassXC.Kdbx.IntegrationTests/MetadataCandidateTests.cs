using System.Security.Cryptography;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.IntegrationTests;

public sealed class MetadataCandidateTests
{
    [Fact]
    public void ConditionalMetadataApiWorksThroughPublicPackageSurface()
    {
        string directory = Directory.CreateTempSubdirectory("kdbx-metadata-").FullName;
        try
        {
            string source = Path.Combine(directory, "source.kdbx");
            string first = Path.Combine(directory, "first.kdbx");
            string second = Path.Combine(directory, "second.kdbx");
            string third = Path.Combine(directory, "third.kdbx");
            const string prefix = "consumer/v1/";
            const string state = prefix + "state";
            using var key = new CompositeKey().AddPassword("synthetic-consumer-password");
            using (var db = KdbxDatabase.CreateWithKey(key, new KdbxSettings { Kdf = new AesKdf(new byte[32], 100) }))
            {
                db.RootGroup.AddEntry(new Entry { Title = "Fixture", Password = "synthetic-only" });
                db.Metadata.CustomData.Add(new CustomDataItem { Key = "foreign/key", Value = "untouched" });
                db.SaveAs(source);
            }
            byte[] before = File.ReadAllBytes(source);
            Assert.Equal(SHA256.HashData(before), KdbxMetadataUpdate.PrepareChanges(source, first, key, prefix,
                [KdbxMetadataChange.Add(state, "one")]));
            KdbxMetadataUpdate.PrepareChanges(first, second, key, prefix,
                [KdbxMetadataChange.Replace(state, "one", "two")]);
            using (var db = KdbxDatabase.OpenWithKey(second, key))
                Assert.Equal("two", db.Metadata.CustomData.Single(x => x.Key == state).Value);
            KdbxMetadataUpdate.PrepareChanges(second, third, key, prefix,
                [KdbxMetadataChange.Remove(state, "two")]);
            using var reopened = KdbxDatabase.OpenWithKey(third, key);
            Assert.Equal("foreign/key", Assert.Single(reopened.Metadata.CustomData).Key);
            Assert.Equal("untouched", reopened.Metadata.CustomData[0].Value);
            Assert.Equal("synthetic-only", Assert.Single(reopened.RootGroup.Entries).Password);
            Assert.Equal(before, File.ReadAllBytes(source));
        }
        finally { Directory.Delete(directory, recursive: true); }
    }
}
