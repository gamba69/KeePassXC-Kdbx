using System.Diagnostics;
using System.Reflection;
using System.Text.Json;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.CompatibilityTester;

internal sealed record Check(string Id, string Status, string Detail, long ElapsedMs);
internal sealed record ToolVersions(string Library, string KeePassXC, string KeePass2, string KPScript, string Ykman);
internal sealed record Report(ToolVersions Versions, DateTimeOffset Timestamp, Check[] Results);
internal sealed record ToolPaths(string Xc, string Kp, string Kps, string Ykman);
internal sealed record MatrixCase(int Major, int Minor, CipherAlgorithm Cipher, string Kdf, bool Compressed)
{
    internal string Id => $"{Major}.{Minor}-{Cipher}-{Kdf}-{(Compressed ? "gzip" : "plain")}";
}

internal sealed class Suite
{
    internal const string Password = "Compatibility-Test-Only-123!";
    internal const string Title = "Compatibility sample";
    internal const string InitialNotes = "Initial synthetic notes";
    internal const string EditedNotes = "Externally edited notes";
    internal const string ManualNotes = "manual-edit";
    internal const string Seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    internal static string LibraryVersion => typeof(KdbxDatabase).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "Unknown";
    internal string Folder { get; }
    internal Suite(string root)
    {
        Folder = Path.Combine(Path.GetFullPath(root), "run-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Folder);
    }

    internal static IEnumerable<MatrixCase> Matrix()
    {
        foreach (var (major, minor) in new[] { (3, 1), (4, 0), (4, 1) })
        foreach (var cipher in new[] { CipherAlgorithm.Aes256Cbc, CipherAlgorithm.ChaCha20, CipherAlgorithm.Twofish256Cbc })
        foreach (string kdf in major == 3 ? new[] { "AES" } : new[] { "AES", "Argon2d", "Argon2id" })
        foreach (bool compressed in new[] { false, true })
            yield return new(major, minor, cipher, kdf, compressed);
    }

    private static KdbxSettings Settings(MatrixCase c) => new()
    {
        Format = c.Major == 3 ? KdbxFormat.Kdbx3 : KdbxFormat.Kdbx4,
        SaveVersionMode = KdbxSaveVersionMode.Explicit, TargetVersion = new KdbxVersion((ushort)c.Major, (ushort)c.Minor),
        Cipher = c.Cipher, IsCompressed = c.Compressed,
        InnerStreamAlgorithm = c.Major == 3 ? ProtectedStreamAlgorithm.Salsa20 : ProtectedStreamAlgorithm.ChaCha20,
        Kdf = c.Kdf switch
        {
            "AES" => new AesKdf(new byte[32], 1000),
            "Argon2d" => new Argon2Kdf(new byte[32], 2, 1024, 2, Argon2Type.D),
            _ => new Argon2Kdf(new byte[32], 2, 1024, 2, Argon2Type.Id)
        }
    };

    private static MatrixCase Modern => new(4, 1, CipherAlgorithm.Aes256Cbc, "Argon2id", true);

    private static Entry Populate(KdbxDatabase db, bool rich)
    {
        db.Metadata.Name = "Synthetic compatibility fixture";
        db.Metadata.Description = "No production credentials";
        var entry = new Entry { Title = Title, UserName = "fixture-user", Password = "fixture-password", Url = "https://example.test", Notes = "previous-notes" };
        entry.Strings["Extra"] = new() { Value = "synthetic-extra", Protected = true };
        entry.Binaries.Add(new() { Name = "sample.bin", Data = [0, 1, 127, 255] });
        if (rich)
        {
            new TotpCredential(Seed).WriteTo(entry);
            new PasskeyCredential(new Dictionary<string, EntryString>
            {
                ["KPEX_PASSKEY_RELYING_PARTY"] = new() { Value = "example.test" },
                ["KPEX_PASSKEY_CREDENTIAL_ID"] = new() { Value = "AQID" },
                ["KPEX_PASSKEY_PRIVATE_KEY_PEM"] = new() { Value = "synthetic-not-a-real-key" },
                ["KPEX_PASSKEY_USER_HANDLE"] = new() { Value = "BAUG" }
            }).WriteTo(entry);
            entry.CustomData.Add(new() { Key = "BrowserHideEntry", Value = "true" });
            entry.Binaries.Add(new() { Name = "KeeAgent.settings", Data = System.Text.Encoding.UTF8.GetBytes("<KeeAgentSettings />") });
        }
        db.RootGroup.AddEntry(entry);
        var nested = new Group { Name = "Nested sample" };
        if (rich) nested.CustomData.Add(new() { Key = "KeeShare/Reference", Value = "synthetic-opaque-reference" });
        db.RootGroup.AddGroup(nested);
        entry.Update(e => e.Notes = InitialNotes);
        return entry;
    }

    private static Entry Verify(KdbxDatabase db, string notes, bool rich)
    {
        var e = db.RootGroup.Entries.Single(x => x.Title == Title);
        Require(db.Metadata.Name == "Synthetic compatibility fixture" && db.Metadata.Description == "No production credentials", "Metadata mismatch.");
        Require(e.UserName == "fixture-user" && e.Password == "fixture-password" && e.Url == "https://example.test" && e.Notes == notes, "Standard fields mismatch.");
        Require(e.Strings.TryGetValue("Extra", out var field) && field.Value == "synthetic-extra" && field.Protected, "Protected custom field mismatch.");
        Require(e.Binaries.Any(b => b.Name == "sample.bin" && b.Data.SequenceEqual(new byte[] { 0, 1, 127, 255 })), "Attachment mismatch.");
        Require(e.History.Any(h => h.Notes == "previous-notes"), "History mismatch.");
        Require(db.RootGroup.Groups.Any(g => g.Name == "Nested sample"), "Group mismatch.");
        if (rich)
        {
            Require(TotpCredential.Read(e)?.Generate(DateTimeOffset.FromUnixTimeSeconds(59)) == "287082", "TOTP material mismatch.");
            Require(PasskeyCredential.Read(e)?.PrivateKeyPem == "synthetic-not-a-real-key", "Passkey material mismatch.");
            Require(e.CustomData.Any(x => x.Key == "BrowserHideEntry" && x.Value == "true"), "Browser carrier mismatch.");
            Require(e.Binaries.Any(x => x.Name == "KeeAgent.settings"), "SSH carrier mismatch.");
            Require(db.RootGroup.Groups.Single(g => g.Name == "Nested sample").CustomData.Any(x => x.Key == "KeeShare/Reference" && x.Value == "synthetic-opaque-reference"), "KeeShare carrier mismatch.");
        }
        return e;
    }

    internal static void Require(bool condition, string detail)
    {
        if (!condition) throw new VerificationException(detail);
    }

    private static KdbxDatabase Open(string file, string? keyFile = null, bool keyOnly = false)
    {
        if (!keyOnly) return KdbxDatabase.Open(file, Password, keyFile);
        using var key = new CompositeKey().AddKeyFile(keyFile ?? throw new ArgumentNullException(nameof(keyFile)));
        var db = new KdbxDatabase(file, key);
        try { db.Open(); return db; }
        catch { db.Dispose(); throw; }
    }
    private string NewPath(string file) => Path.Combine(Folder, file);

    private void Create(string file, MatrixCase c, string? keyFile = null, bool rich = false, bool keyOnly = false)
    {
        using var key = keyOnly ? new CompositeKey() : new CompositeKey(Password);
        if (keyFile is not null) key.AddKeyFile(keyFile);
        using var db = KdbxDatabase.CreateWithKey(key, Settings(c));
        Populate(db, rich);
        db.SaveAs(file);
    }

    private static async Task CheckExternal(string exe, string folder, string[] args, string input, CancellationToken ct)
    {
        var result = await ExternalTool.Run(exe, folder, args, input, ct).ConfigureAwait(false);
        Require(result.ExitCode == 0, "External command failed; exit code " + result.ExitCode + ".");
    }

    private async Task<string> ExternalRoundTrip(string exe, bool xc, MatrixCase c, string? keyFile, bool rich, CancellationToken ct, bool keyOnly = false)
    {
        string file = NewPath(Guid.NewGuid().ToString("N") + ".kdbx");
        Create(file, c, keyFile, rich, keyOnly);
        Guid id;
        using (var before = Open(file, keyFile, keyOnly))
        {
            id = Verify(before, InitialNotes, rich).Uuid;
            Require(before.Version == new KdbxVersion((ushort)c.Major, (ushort)c.Minor) && before.Settings.Cipher == c.Cipher && before.Settings.IsCompressed == c.Compressed, "Requested format, cipher or compression was not written.");
            Require(c.Kdf switch { "AES" => before.Settings.Kdf is AesKdf, "Argon2d" => before.Settings.Kdf is Argon2Kdf { Type: Argon2Type.D }, "Argon2id" => before.Settings.Kdf is Argon2Kdf { Type: Argon2Type.Id }, _ => false }, "Requested KDF was not written.");
        }
        if (xc)
        {
            var args = new List<string> { "edit", "--quiet", "--notes", EditedNotes };
            if (keyFile is not null) args.AddRange(["--key-file", keyFile]);
            if (keyOnly) args.Add("--no-password");
            args.AddRange([file, Title]);
            await CheckExternal(exe, Folder, args.ToArray(), keyOnly ? "" : Password + "\n", ct).ConfigureAwait(false);
        }
        else
        {
            var args = new List<string> { "-c:EditEntry", file, "-ref-Title:" + Title, "-set-Notes:" + EditedNotes, "-CreateBackup" };
            if (!keyOnly) args.Add("-pw:" + Password);
            if (keyFile is not null) args.Add("-keyfile:" + keyFile);
            await CheckExternal(exe, Folder, args.ToArray(), "", ct).ConfigureAwait(false);
        }
        using var after = Open(file, keyFile, keyOnly);
        Require(Verify(after, EditedNotes, rich).Uuid == id, "Entry identity changed.");
        // An external tool is allowed to upgrade the wire format; verify the actual output semantically.
        var externalVersion = after.Version;
        string externalDetails = $"External saved format: {externalVersion}; cipher: {after.Settings.Cipher}; KDF: {after.Settings.Kdf.GetType().Name}; compression: {after.Settings.IsCompressed}.";
        string resaved = NewPath(Guid.NewGuid().ToString("N") + ".kdbx");
        after.SaveAs(resaved);
        using var reread = Open(resaved, keyFile, keyOnly);
        Require(Verify(reread, EditedNotes, rich).Uuid == id && reread.Version == externalVersion, "Library resave changed identity or version.");
        if (xc)
        {
            var args = new List<string> { "show", "--quiet", "-a", "Notes" };
            if (keyFile is not null) args.AddRange(["--key-file", keyFile]);
            if (keyOnly) args.Add("--no-password");
            args.AddRange([resaved, Title]);
            var result = await ExternalTool.Run(exe, Folder, args, keyOnly ? "" : Password + "\n", ct).ConfigureAwait(false);
            Require(result.ExitCode == 0 && result.Output.Trim() == EditedNotes, "External reread mismatch.");
        }
        else
        {
            var args = new List<string> { "-c:GetEntryString", resaved, "-Field:Notes", "-ref-Title:" + Title, "-FailIfNoEntry" };
            if (!keyOnly) args.Add("-pw:" + Password);
            if (keyFile is not null) args.Add("-keyfile:" + keyFile);
            var result = await ExternalTool.Run(exe, Folder, args, "", ct).ConfigureAwait(false);
            Require(result.ExitCode == 0 && result.Output.Split('\n').Any(x => x.Trim() == EditedNotes), "External reread mismatch.");
        }
        return externalDetails;
    }

    internal async Task RunAll(ToolPaths tools, Action<Check> progress, CancellationToken ct)
    {
        bool xc = File.Exists(tools.Xc), kp = File.Exists(tools.Kps);
        foreach (var c in Matrix())
        {
            ct.ThrowIfCancellationRequested();
            await CheckCase("KeePassXC/" + c.Id, xc, () => ExternalRoundTrip(tools.Xc, true, c, null, false, ct), progress, ct);
            // Standard KeePass 2 has no built-in Twofish. Avoid labeling untested plugin configurations as failures or passes.
            bool supported = c.Cipher == CipherAlgorithm.Aes256Cbc || (c.Major == 4 && c.Cipher == CipherAlgorithm.ChaCha20);
            await CheckCase("KeePass2/" + c.Id, kp && supported, () => ExternalRoundTrip(tools.Kps, false, c, null, false, ct), progress, ct,
                supported ? "KPScript not available." : "Cipher not included in stock KeePass 2 test matrix.");
        }
        foreach (var format in Enum.GetValues<KeyFileFormat>())
        {
            string key = NewPath("matrix-" + format + ".keyx");
            KeyFile.Generate(key, format);
            await CheckCase("KeePassXC/key-" + format, xc, () => ExternalRoundTrip(tools.Xc, true, Modern, key, false, ct), progress, ct);
            await CheckCase("KeePass2/key-" + format, kp, () => ExternalRoundTrip(tools.Kps, false, Modern, key, false, ct), progress, ct);
            await CheckCase("KeePassXC/key-only-" + format, xc, () => ExternalRoundTrip(tools.Xc, true, Modern, key, false, ct, keyOnly: true), progress, ct);
            await CheckCase("KeePass2/key-only-" + format, kp, () => ExternalRoundTrip(tools.Kps, false, Modern, key, false, ct, keyOnly: true), progress, ct);
        }
        await CheckCase("KeePassXC/credential-carriers", xc, () => ExternalRoundTrip(tools.Xc, true, Modern, null, true, ct), progress, ct);
        await CheckCase("KeePassXC/independent-create", xc, async () =>
        {
            string file = NewPath("xc-created.kdbx");
            await CheckExternal(tools.Xc, Folder, ["db-create", "--set-password", "--decryption-time", "100", file], Password + "\n" + Password + "\n", ct);
            await CheckExternal(tools.Xc, Folder, ["add", "--quiet", "--username", "external-user", "--notes", "external-created", file, "External sample"], Password + "\n", ct);
            using var db = Open(file);
            Require(db.RootGroup.Entries.Any(e => e.Title == "External sample" && e.UserName == "external-user" && e.Notes == "external-created"), "Independent creation mismatch.");
        }, progress, ct);
        progress(new("KeePass2/independent-create", "NOT TESTED", "KPScript does not create new databases; use manual scenario 1 or independent fixtures.", 0));
        foreach (string fixture in new[] { "SimplePasswordV3_ChaCha20.kdbx", "SimplePasswordV4.kdbx" })
            await CheckCase("Existing external fixture/" + fixture, true, () =>
            {
                using var db = KdbxDatabase.Open(Path.Combine(AppContext.BaseDirectory, "fixtures", fixture), "123");
                Require(AllEntries(db.RootGroup).Any(e => e.Password.Length != 0), "No decrypted entries in fixture.");
                return Task.CompletedTask;
            }, progress, ct);
        foreach (var source in new[] { (3, 1), (4, 0), (4, 1) })
        foreach (var target in new[] { (3, 1), (4, 0), (4, 1) })
        {
            string label = $"Conversion/{source.Item1}.{source.Item2}-{target.Item1}.{target.Item2}";
            await CheckCase(label, xc, async () =>
            {
                string original = NewPath(Guid.NewGuid().ToString("N") + ".kdbx");
                Create(original, new(source.Item1, source.Item2, CipherAlgorithm.Aes256Cbc, "AES", true));
                using var db = Open(original);
                db.Settings.SaveVersionMode = KdbxSaveVersionMode.Explicit;
                db.Settings.TargetVersion = new((ushort)target.Item1, (ushort)target.Item2);
                db.Settings.Format = target.Item1 == 3 ? KdbxFormat.Kdbx3 : KdbxFormat.Kdbx4;
                db.Settings.InnerStreamAlgorithm = target.Item1 == 3 ? ProtectedStreamAlgorithm.Salsa20 : ProtectedStreamAlgorithm.ChaCha20;
                string converted = NewPath(Guid.NewGuid().ToString("N") + ".kdbx");
                db.SaveAs(converted);
                using var opened = Open(converted);
                Require(opened.Version == new KdbxVersion((ushort)target.Item1, (ushort)target.Item2), "Converted format mismatch.");
                Verify(opened, InitialNotes, false);
                var result = await ExternalTool.Run(tools.Xc, Folder, ["show", "--quiet", "-a", "Notes", converted, Title], Password + "\n", ct);
                Require(result.ExitCode == 0 && result.Output.Trim() == InitialNotes, "External conversion read mismatch.");
            }, progress, ct);
        }
        await CheckCase("KeePassXC/TOTP-code", xc, async () =>
        {
            string file = NewPath("auto-totp.kdbx");
            using (var db = KdbxDatabase.Create(Password, Settings(Modern)))
            {
                var entry = new Entry { Title = "TOTP sample" };
                new TotpCredential(Seed).WriteTo(entry);
                db.RootGroup.AddEntry(entry);
                db.SaveAs(file);
            }
            var expected = new TotpCredential(Seed);
            long start = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var result = await ExternalTool.Run(tools.Xc, Folder, ["show", "--quiet", "--totp", file, "TOTP sample"], Password + "\n", ct);
            long end = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            Require(end >= start && end - start <= 60, "TOTP comparison window invalid.");
            var codes = Enumerable.Range(0, (int)(end / 30 - start / 30 + 1)).Select(i => expected.Generate(DateTimeOffset.FromUnixTimeSeconds((start / 30 + i) * 30)));
            Require(result.ExitCode == 0 && codes.Contains(result.Output.Trim()), "External TOTP code mismatch.");
        }, progress, ct);
        await CheckCase("KeePassXC/wrong-password", xc, async () =>
        {
            string file = NewPath("wrong-password.kdbx");
            Create(file, Modern);
            var correct = await ExternalTool.Run(tools.Xc, Folder, ["show", "--quiet", "-a", "Notes", file, Title], Password + "\n", ct);
            Require(correct.ExitCode == 0 && correct.Output.Trim() == InitialNotes, "Positive control failed.");
            var wrong = await ExternalTool.Run(tools.Xc, Folder, ["show", "--quiet", "-a", "Notes", file, Title], "wrong-synthetic-password\n", ct);
            Require(wrong.ExitCode != 0, "External tool accepted incorrect password.");
        }, progress, ct);
    }

    private static async Task CheckCase(string id, bool available, Func<Task> test, Action<Check> progress, CancellationToken ct, string reason = "External tool not available.")
    {
        ct.ThrowIfCancellationRequested();
        if (!available) { progress(new(id, "NOT TESTED", reason, 0)); return; }
        var watch = Stopwatch.StartNew();
        try
        {
            var execution = test();
            await execution.ConfigureAwait(false);
            string detail = execution is Task<string> details ? details.Result : "Verified expected values.";
            progress(new(id, "PASS", detail, watch.ElapsedMilliseconds));
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex) { progress(new(id, "FAIL", SafeError(ex), watch.ElapsedMilliseconds)); }
    }

    internal static string SafeError(Exception ex) => ex switch
    {
        VerificationException => ex.Message,
        KdbxException error => "KDBX error: " + error.Code,
        TimeoutException => "External tool timed out.",
        _ => ex.GetType().Name // Never include external output, file contents or exception paths.
    };

    private static IEnumerable<Entry> AllEntries(Group group) => group.Entries.Concat(group.Groups.SelectMany(AllEntries));

    internal void PrepareManual()
    {
        Create(NewPath("manual-database.kdbx"), Modern);
        string key = NewPath("manual.keyx");
        KeyFile.Generate(key, KeyFileFormat.XmlV2);
        Create(NewPath("manual-keyfile.kdbx"), Modern, key);
        using var db = KdbxDatabase.Create(Password, Settings(Modern));
        var entry = new Entry { Title = "TOTP sample" };
        new TotpCredential(Seed).WriteTo(entry);
        db.RootGroup.AddEntry(entry);
        db.SaveAs(NewPath("manual-totp.kdbx"));
        using var passkey = KdbxDatabase.Create(Password, Settings(Modern));
        passkey.SaveAs(NewPath("manual-passkey-source.kdbx"));
    }

    internal void VerifyManualEdit()
    {
        using var db = Open(NewPath("manual-database.kdbx"));
        Verify(db, ManualNotes, false);
    }

    internal TotpCredential LoadTotp()
    {
        using var db = Open(NewPath("manual-totp.kdbx"));
        return TotpCredential.Read(db.RootGroup.Entries.Single()) ?? throw new VerificationException("Missing TOTP fixture.");
    }

    internal void PrepareHardware(string ykman, int slot, string serial, CancellationToken ct)
    {
        string file = NewPath("manual-hardware.kdbx");
        if (File.Exists(file)) throw new VerificationException("Hardware fixture already exists; create a new run to repeat.");
        using var key = new CompositeKey(Password).AddChallengeResponse(new YkmanProvider(ykman, Folder, slot, serial));
        using var db = KdbxDatabase.CreateWithKey(key, Settings(Modern));
        Populate(db, false);
        db.SaveAsAsync(file, ct).GetAwaiter().GetResult();
    }

    internal void VerifyHardware(string ykman, int slot, string serial, CancellationToken ct)
    {
        using var key = new CompositeKey(Password).AddChallengeResponse(new YkmanProvider(ykman, Folder, slot, serial));
        using var db = new KdbxDatabase(NewPath("manual-hardware.kdbx"), key);
        db.OpenAsync(ct).GetAwaiter().GetResult();
        Verify(db, ManualNotes, false);
        string file = NewPath("manual-hardware-resaved.kdbx");
        db.SaveAsAsync(file, ct).GetAwaiter().GetResult();
    }

    internal void TransferPasskey()
    {
        using var original = Open(NewPath("manual-passkey-source.kdbx"));
        var e = AllEntries(original.RootGroup).Single(x => PasskeyCredential.Read(x)?.HasRequiredMaterial == true);
        var credential = PasskeyCredential.Read(e)!;
        using var target = KdbxDatabase.Create(Password, Settings(Modern));
        var restored = new Entry { Title = e.Title, UserName = e.UserName, Url = e.Url };
        credential.WriteTo(restored);
        target.RootGroup.AddEntry(restored);
        string file = NewPath("manual-passkey-restored.kdbx");
        target.SaveAs(file);
        using var check = Open(file);
        var read = PasskeyCredential.Read(check.RootGroup.Entries.Single()) ?? throw new VerificationException("Missing restored passkey.");
        var actual = read.CopyFields();
        Require(credential.CopyFields().All(x => actual.TryGetValue(x.Key, out var field) && field.Value == x.Value.Value), "Passkey material mismatch.");
    }

    internal static void Export(string folder, ToolPaths tools, IEnumerable<Check> results)
    {
        var report = new Report(new(LibraryVersion, ExternalTool.Version(tools.Xc), ExternalTool.Version(tools.Kp), ExternalTool.Version(tools.Kps), ExternalTool.Version(tools.Ykman)), DateTimeOffset.UtcNow, results.ToArray());
        File.WriteAllText(Path.Combine(folder, "compatibility-report.json"), JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true }));
        File.WriteAllLines(Path.Combine(folder, "compatibility-report.txt"), new[] { "Library: " + report.Versions.Library, "KeePassXC: " + report.Versions.KeePassXC, "KeePass 2: " + report.Versions.KeePass2, "KPScript: " + report.Versions.KPScript, "ykman: " + report.Versions.Ykman, "OnlyKey transport: NOT TESTED" }.Concat(report.Results.Select(r => $"[{r.Status}] {r.Id} ({r.ElapsedMs} ms): {r.Detail}")));
    }

    internal static int SelfTest(string root)
    {
        var suite = new Suite(root);
        suite.PrepareManual();
        using (var db = Open(suite.NewPath("manual-database.kdbx"))) Verify(db, InitialNotes, false);
        using (var db = Open(suite.NewPath("manual-keyfile.kdbx"), suite.NewPath("manual.keyx"))) Verify(db, InitialNotes, false);
        Require(suite.LoadTotp().Generate(DateTimeOffset.FromUnixTimeSeconds(59)) == "287082", "TOTP smoke failed.");
        Require(Matrix().Count() == 42, "Matrix count mismatch.");
        foreach (var c in new[] { new MatrixCase(3, 1, CipherAlgorithm.Aes256Cbc, "AES", true), new MatrixCase(4, 0, CipherAlgorithm.ChaCha20, "Argon2d", false), Modern })
        {
            string file = suite.NewPath("smoke-" + c.Id + ".kdbx");
            suite.Create(file, c);
            using var db = Open(file);
            Verify(db, InitialNotes, false);
            Require(db.Version == new KdbxVersion((ushort)c.Major, (ushort)c.Minor), "Smoke format mismatch.");
        }
        Export(suite.Folder, new("", "", "", ""), [new("Packaged tester self-test", "PASS", "Local fixture preparation and validation only.", 0)]);
        return 0;
    }

    private sealed class VerificationException(string message) : Exception(message);
}
