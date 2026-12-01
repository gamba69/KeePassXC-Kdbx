using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using KeePassXC.Kdbx;

if (RuntimeFeature.IsDynamicCodeSupported)
    throw new InvalidOperationException("Expected a Native AOT executable.");
var output = Path.GetFullPath(args.Length == 1 ? args[0] : "fixtures");
Directory.CreateDirectory(output);
foreach (var cipher in new[] { CipherAlgorithm.Aes256Cbc, CipherAlgorithm.ChaCha20 })
{
    string path = Path.Combine(output, $"synthetic-{cipher}-argon2id.kdbx");
    var settings = new KdbxSettings { Cipher = cipher, Kdf = new Argon2Kdf(RandomNumberGenerator.GetBytes(32), 2, 64 * 1024, 3) };
    Guid uuid;
    using (var db = KdbxDatabase.Create("123", settings))
    {
        db.Metadata.Name = "Synthetic Native AOT fixture";
        var entry = new Entry { Title = "Synthetic", UserName = "fixture", Password = "synthetic-only", Notes = "No real credentials" };
        uuid = entry.Uuid;
        entry.Binaries.Add(new EntryBinary { Name = "demo.bin", Data = [0, 1, 255] });
        db.RootGroup.AddEntry(entry);
        db.SaveAs(path);
    }
    using var reopened = KdbxDatabase.Open(path, "123");
    var result = reopened.RootGroup.Entries.Single();
    if (result.Uuid != uuid || result.Password != "synthetic-only" || !result.Binaries.Single().Data.SequenceEqual(new byte[] { 0, 1, 255 }))
        throw new InvalidOperationException("Native AOT round trip mismatch.");
    Console.WriteLine($"[PASS] {cipher} / {Path.GetFileName(path)}");
}
Console.WriteLine("[INFO] Synthetic fixtures can be opened in KeePassXC with password 123.");
