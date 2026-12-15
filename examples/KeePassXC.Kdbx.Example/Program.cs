using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using KeePassXC.Kdbx;

if (RuntimeFeature.IsDynamicCodeSupported)
    throw new InvalidOperationException("Expected a Native AOT executable.");
var output = Path.GetFullPath(args.Length == 1 ? args[0] : "fixtures");
Directory.CreateDirectory(output);

foreach (var cipher in new[] { CipherAlgorithm.Aes256Cbc, CipherAlgorithm.ChaCha20 })
{
    await RoundTrip($"synthetic-{cipher}-argon2id", new KdbxSettings
    {
        Cipher = cipher, Kdf = new Argon2Kdf(RandomNumberGenerator.GetBytes(32), 2, 64 * 1024, 3)
    });
}
foreach (var format in new[] { KdbxFormat.Kdbx3, KdbxFormat.Kdbx4 })
foreach (var cipher in new[] { CipherAlgorithm.Aes128Cbc, CipherAlgorithm.Aes256Cbc, CipherAlgorithm.ChaCha20, CipherAlgorithm.Twofish256Cbc })
foreach (bool compressed in new[] { false, true })
{
    await RoundTrip($"qa-{format}-{cipher}-{compressed}", new KdbxSettings
    {
        Format = format, Cipher = cipher, IsCompressed = compressed,
        InnerStreamAlgorithm = format == KdbxFormat.Kdbx3 ? ProtectedStreamAlgorithm.Salsa20 : ProtectedStreamAlgorithm.ChaCha20,
        Kdf = new AesKdf(new byte[32], 100)
    });
}
await RoundTrip("qa-argon2d", new KdbxSettings
{
    Kdf = new Argon2Kdf(new byte[32], 2, 1024, 2, Argon2Type.D)
});
await RoundTrip("qa-explicit-4.0-argon2d-v10", new KdbxSettings
{
    SaveVersionMode = KdbxSaveVersionMode.Explicit, TargetVersion = new KdbxVersion(4, 0),
    Kdf = new Argon2Kdf(new byte[32], 1, 32, 2, Argon2Type.D, 0x10, new KdbxResourceLimits())
});
string keyFile = Path.Combine(output, "qa.keyx");
KeyFile.Generate(keyFile);
await RoundTrip("qa-keyfile", new KdbxSettings { Kdf = new AesKdf(new byte[32], 100) }, keyFile);

string source = Path.Combine(output, "qa-argon2d.kdbx");
try
{
    using var wrong = KdbxDatabase.Open(source, "wrong-password");
    throw new InvalidOperationException("Wrong password accepted.");
}
catch (KdbxException ex) when (ex.Code == KdbxErrorCode.Authentication)
{
    Console.WriteLine("[PASS] Native AOT rejects incorrect credentials");
}
string corrupt = Path.Combine(output, "qa-corrupt.kdbx");
byte[] damaged = File.ReadAllBytes(source);
damaged[^36] ^= 1; // first byte of the authenticated empty-block tag
File.WriteAllBytes(corrupt, damaged);
try
{
    using var invalid = KdbxDatabase.Open(corrupt, "123");
    throw new InvalidOperationException("Corrupted terminator accepted.");
}
catch (KdbxException ex) when (ex.Code == KdbxErrorCode.Integrity)
{
    Console.WriteLine("[PASS] Native AOT rejects corrupted authenticated terminator");
}
finally { File.Delete(corrupt); }
// Exercise the public credential surface using a deterministic synthetic device, never real hardware secrets.
string hardwarePath = Path.Combine(output, "qa-challenge-response.kdbx");
var provider = new SyntheticChallengeProvider();
using (var composite = new CompositeKey("123").AddChallengeResponse(provider))
using (var db = KdbxDatabase.CreateWithKey(composite, new KdbxSettings { Kdf = new AesKdf(new byte[32], 100) }))
{
    var entry = new Entry { Title = "Credential fixture" };
    new TotpCredential("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", digits: 8).WriteTo(entry);
    new PasskeyCredential(new Dictionary<string, EntryString>
    {
        ["KPEX_PASSKEY_RELYING_PARTY"] = new() { Value = "example.test" },
        ["KPEX_PASSKEY_CREDENTIAL_ID"] = new() { Value = "AQID" },
        ["KPEX_PASSKEY_PRIVATE_KEY_PEM"] = new() { Value = "synthetic-only" }
    }).WriteTo(entry);
    db.RootGroup.AddEntry(entry);
    await db.SaveAsAsync(hardwarePath);
    using var reopened = new KdbxDatabase(hardwarePath, composite);
    await reopened.OpenAsync();
    var actual = reopened.RootGroup.Entries.Single();
    if (TotpCredential.Read(actual)?.Generate(DateTimeOffset.FromUnixTimeSeconds(59)) != "94287082" ||
        PasskeyCredential.Read(actual)?.HasRequiredMaterial != true || !actual.Strings["KPEX_PASSKEY_PRIVATE_KEY_PEM"].Protected)
        throw new InvalidOperationException("Native AOT credential round trip mismatch.");
    Console.WriteLine("[PASS] Native AOT challenge-response, TOTP and passkey storage");
}
// Exercise the conditional metadata API in the actual native executable.
string metadataDirectory = Directory.CreateTempSubdirectory("kdbx-meta-aot-").FullName;
try
{
    string original = Path.Combine(metadataDirectory, "source.kdbx");
    string added = Path.Combine(metadataDirectory, "added.kdbx");
    string replaced = Path.Combine(metadataDirectory, "replaced.kdbx");
    string removed = Path.Combine(metadataDirectory, "removed.kdbx");
    const string prefix = "aot/v1/";
    const string state = prefix + "state";
    using var metadataKey = new CompositeKey("123").AddChallengeResponse(provider);
    using (var db = KdbxDatabase.CreateWithKey(metadataKey, new KdbxSettings { Kdf = new AesKdf(new byte[32], 100) }))
    {
        db.RootGroup.AddEntry(new Entry { Title = "Metadata fixture", Password = "synthetic-only" });
        db.Metadata.CustomData.Add(new CustomDataItem { Key = "foreign/key", Value = "untouched" });
        db.SaveAs(original);
    }
    byte[] before = File.ReadAllBytes(original);
    byte[] fingerprint = KdbxMetadataUpdate.PrepareChanges(original, added, metadataKey, prefix,
        [KdbxMetadataChange.Add(state, "one")]);
    KdbxMetadataUpdate.PrepareChanges(added, replaced, metadataKey, prefix,
        [KdbxMetadataChange.Replace(state, "one", "two")]);
    using (var db = KdbxDatabase.OpenWithKey(replaced, metadataKey))
        if (db.Metadata.CustomData.Single(x => x.Key == state).Value != "two")
            throw new InvalidOperationException("Native AOT metadata replacement mismatch.");
    KdbxMetadataUpdate.PrepareChanges(replaced, removed, metadataKey, prefix,
        [KdbxMetadataChange.Remove(state, "two")]);
    using var result = KdbxDatabase.OpenWithKey(removed, metadataKey);
    if (!fingerprint.AsSpan().SequenceEqual(SHA256.HashData(before)) ||
        !before.AsSpan().SequenceEqual(File.ReadAllBytes(original)) ||
        result.Metadata.CustomData.Single().Key != "foreign/key" ||
        result.Metadata.CustomData[0].Value != "untouched" ||
        result.RootGroup.Entries.Single().Password != "synthetic-only")
        throw new InvalidOperationException("Native AOT metadata preservation mismatch.");
    Console.WriteLine("[PASS] Native AOT conditional metadata candidate with synthetic challenge-response");
}
finally { Directory.Delete(metadataDirectory, recursive: true); }
Console.WriteLine("[INFO] Synthetic fixtures use password 123; qa-keyfile also requires qa.keyx. External interoperability is a separate test.");

async Task RoundTrip(string name, KdbxSettings settings, string? keyFilePath = null)
{
    string path = Path.Combine(output, name + ".kdbx");
    Guid uuid;
    KdbxVersion version;
    using (var db = keyFilePath is null ? KdbxDatabase.Create("123", settings) : KdbxDatabase.Create("123", keyFilePath, settings))
    {
        db.Metadata.Name = "Synthetic Native AOT fixture";
        var entry = new Entry { Title = "Synthetic", UserName = "fixture", Password = "synthetic-only", Notes = "No real credentials" };
        uuid = entry.Uuid;
        entry.Binaries.Add(new EntryBinary { Name = "demo.bin", Data = [0, 1, 255] });
        db.RootGroup.AddEntry(entry);
        await db.SaveAsAsync(path);
        version = db.Version;
    }
    using var reopened = keyFilePath is null ? new KdbxDatabase(path, "123") : new KdbxDatabase(path, "123", keyFilePath);
    await reopened.OpenAsync();
    var result = reopened.RootGroup.Entries.Single();
    if (reopened.Version != version || reopened.Settings.Format != settings.Format || reopened.Settings.Cipher != settings.Cipher || reopened.Settings.IsCompressed != settings.IsCompressed ||
        result.Uuid != uuid || result.Password != "synthetic-only" || result.UserName != "fixture" || result.Title != "Synthetic" ||
        !result.Binaries.Single().Data.SequenceEqual(new byte[] { 0, 1, 255 }))
        throw new InvalidOperationException("Native AOT round trip mismatch: " + name);
    Console.WriteLine($"[PASS] Native AOT async round trip: {name}");
}

sealed class SyntheticChallengeProvider : IKdbxChallengeResponseProvider
{
    public bool TryRespond(ReadOnlySpan<byte> challenge, Span<byte> response, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        HMACSHA1.HashData("synthetic-fixture-key"u8, challenge, response);
        return true;
    }
}
