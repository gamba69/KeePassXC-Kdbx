using System.Diagnostics;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.CompatibilityTester;

internal sealed record Check(string Id, string Status, string Detail, long ElapsedMs);
internal sealed record ToolVersions(string Library, string KeePassXC, string KeePass2, string KPScript, string Ykman);
internal sealed record Report(ToolVersions Versions, DateTimeOffset Timestamp, Check[] Results, string OperatingSystem, EnvironmentPin? Environment);

[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(Report))]
[JsonSerializable(typeof(EnvironmentPin))]
internal sealed partial class ReportJsonContext : JsonSerializerContext { }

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
    // Public password of the two upstream encrypted test fixtures, not the generated test databases.
    private const string ExternalFixturePassword = "password123";
    private const string V41GroupTag = "interop-v41";
    private static readonly string[] ExternalFixtures = ["SimplePasswordV3_ChaCha20.kdbx", "SimplePasswordV4.kdbx"];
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

    private void Create(string file, MatrixCase c, string? keyFile = null, bool rich = false, bool keyOnly = false, bool requireV41 = false)
    {
        using var key = keyOnly ? new CompositeKey() : new CompositeKey(Password);
        if (keyFile is not null) key.AddKeyFile(keyFile);
        using var db = KdbxDatabase.CreateWithKey(key, Settings(c));
        var entry = Populate(db, rich);
        if (requireV41)
        {
            Require(c is { Major: 4, Minor: 1 }, "KDBX 4.1 markers require format 4.1.");
            db.RootGroup.Groups.Single(g => g.Name == "Nested sample").Tags = V41GroupTag;
            entry.QualityCheck = false;
        }
        db.SaveAs(file);
    }

    private static void VerifyV41(KdbxDatabase db, bool required)
    {
        if (!required) return;
        Require(db.Version == new KdbxVersion(4, 1), "External round trip did not retain KDBX 4.1.");
        Require(db.RootGroup.Groups.Single(g => g.Name == "Nested sample").Tags == V41GroupTag,
            "KDBX 4.1 group tags were not retained.");
        Require(db.RootGroup.Entries.Single(e => e.Title == Title).QualityCheck == false,
            "KDBX 4.1 QualityCheck was not retained.");
    }

    private static string KdfName(IKdf kdf) => kdf switch
    {
        AesKdf => "AES",
        Argon2Kdf { Type: Argon2Type.D } => "Argon2d",
        Argon2Kdf { Type: Argon2Type.Id } => "Argon2id",
        _ => "Other"
    };

    private static void VerifyExternalFixture(string fixture)
    {
        using var db = KdbxDatabase.Open(Path.Combine(AppContext.BaseDirectory, "fixtures", fixture), ExternalFixturePassword);
        Require(db.Version == (fixture == ExternalFixtures[0] ? new KdbxVersion(3, 1) : new KdbxVersion(4, 0)),
            "External fixture version mismatch.");
        Require(AllEntries(db.RootGroup).Any(e => e.Password.Length != 0), "No decrypted entries in fixture.");
    }

    private static async Task CheckExternal(string exe, string folder, string[] args, string input, CancellationToken ct)
    {
        var result = await ExternalTool.Run(exe, folder, args, input, ct).ConfigureAwait(false);
        Require(result.ExitCode == 0, "External command failed; exit code " + result.ExitCode + ".");
    }

    private async Task<string> ExternalRoundTrip(string exe, bool xc, MatrixCase c, string? keyFile, bool rich, CancellationToken ct, bool keyOnly = false)
    {
        string file = NewPath(Guid.NewGuid().ToString("N") + ".kdbx");
        bool requireV41 = c is { Major: 4, Minor: 1 };
        Create(file, c, keyFile, rich, keyOnly, requireV41);
        Guid id;
        using (var before = Open(file, keyFile, keyOnly))
        {
            id = Verify(before, InitialNotes, rich).Uuid;
            VerifyV41(before, requireV41);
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
        VerifyV41(after, requireV41);
        // An external tool may change settings; 4.1 scenarios deliberately require 4.1 data.
        var externalVersion = after.Version;
        string externalDetails = $"External saved format: {externalVersion}; cipher: {after.Settings.Cipher}; KDF: {KdfName(after.Settings.Kdf)}; compression: {after.Settings.IsCompressed}."
            + (requireV41 ? " KDBX 4.1 group tags and QualityCheck verified." : "");
        string resaved = NewPath(Guid.NewGuid().ToString("N") + ".kdbx");
        after.SaveAs(resaved);
        using var reread = Open(resaved, keyFile, keyOnly);
        Require(Verify(reread, EditedNotes, rich).Uuid == id && reread.Version == externalVersion, "Library resave changed identity or version.");
        VerifyV41(reread, requireV41);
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

    internal async Task RunAll(ToolPaths tools, Action<Check> progress, CancellationToken ct, IReadOnlySet<string>? selected = null)
    {
        var xcGate = new ToolGate(); var kpGate = new ToolGate();
        bool Wants(string prefix) => selected is null || selected.Any(id => id.StartsWith(prefix, StringComparison.Ordinal));
        if (Wants("KeePassXC/") || Wants("Conversion/") || Wants("Preflight/KeePassXC"))
            await ProbeTool(tools.Xc, true, xcGate, progress, ct).ConfigureAwait(false);
        if (Wants("KeePass2/") || Wants("Preflight/KPScript"))
            await ProbeTool(tools.Kps, false, kpGate, progress, ct).ConfigureAwait(false);
        Task RunCase(string id, bool supported, Func<Task> test, Action<Check> report, CancellationToken token, string reason = "External tool not available.")
        {
            if (selected is not null && !selected.Contains(id)) return Task.CompletedTask;
            ToolGate? gate = id.StartsWith("KeePass2/", StringComparison.Ordinal) ? kpGate :
                id.StartsWith("KeePassXC/", StringComparison.Ordinal) || id.StartsWith("Conversion/", StringComparison.Ordinal) ? xcGate : null;
            return CheckCase(id, supported && (gate?.Available ?? true), test, report, token,
                supported ? gate?.BlockReason ?? reason : reason, gate);
        }
        foreach (var c in Matrix())
        {
            ct.ThrowIfCancellationRequested();
            await RunCase("KeePassXC/" + c.Id, true, () => ExternalRoundTrip(tools.Xc, true, c, null, false, ct), progress, ct);
            // Standard KeePass 2 has no built-in Twofish. Avoid labeling untested plugin configurations as failures or passes.
            bool supported = c.Cipher == CipherAlgorithm.Aes256Cbc || (c.Major == 4 && c.Cipher == CipherAlgorithm.ChaCha20);
            await RunCase("KeePass2/" + c.Id, supported, () => ExternalRoundTrip(tools.Kps, false, c, null, false, ct), progress, ct,
                supported ? "KPScript not available." : "Cipher not included in stock KeePass 2 test matrix.");
        }
        foreach (var format in Enum.GetValues<KeyFileFormat>())
        {
            string key = NewPath("matrix-" + format + ".keyx");
            KeyFile.Generate(key, format);
            await RunCase("KeePassXC/key-" + format, true, () => ExternalRoundTrip(tools.Xc, true, Modern, key, false, ct), progress, ct);
            await RunCase("KeePass2/key-" + format, true, () => ExternalRoundTrip(tools.Kps, false, Modern, key, false, ct), progress, ct);
            await RunCase("KeePassXC/key-only-" + format, true, () => ExternalRoundTrip(tools.Xc, true, Modern, key, false, ct, keyOnly: true), progress, ct);
            await RunCase("KeePass2/key-only-" + format, true, () => ExternalRoundTrip(tools.Kps, false, Modern, key, false, ct, keyOnly: true), progress, ct);
        }
        await RunCase("KeePassXC/credential-carriers", true, () => ExternalRoundTrip(tools.Xc, true, Modern, null, true, ct), progress, ct);
        await RunCase("KeePassXC/independent-create", true, async () =>
        {
            string file = NewPath("xc-created.kdbx");
            await CheckExternal(tools.Xc, Folder, ["db-create", "--set-password", "--decryption-time", "100", file], Password + "\n" + Password + "\n", ct);
            await CheckExternal(tools.Xc, Folder, ["add", "--quiet", "--username", "external-user", "--notes", "external-created", file, "External sample"], Password + "\n", ct);
            using var db = Open(file);
            Require(db.RootGroup.Entries.Any(e => e.Title == "External sample" && e.UserName == "external-user" && e.Notes == "external-created"), "Independent creation mismatch.");
        }, progress, ct);
        if (selected is null || selected.Contains("KeePass2/independent-create")) progress(new("KeePass2/independent-create", "NOT TESTED", "KPScript does not create new databases; use manual scenario 1 or independent fixtures.", 0));
        foreach (string fixture in ExternalFixtures)
            await RunCase("Existing external fixture/" + fixture, true, () =>
            {
                VerifyExternalFixture(fixture);
                return Task.CompletedTask;
            }, progress, ct);
        foreach (var source in new[] { (3, 1), (4, 0), (4, 1) })
        foreach (var target in new[] { (3, 1), (4, 0), (4, 1) })
        {
            string label = $"Conversion/{source.Item1}.{source.Item2}-{target.Item1}.{target.Item2}";
            await RunCase(label, true, async () =>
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
        await RunCase("KeePassXC/TOTP-code", true, async () =>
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
        await RunCase("KeePassXC/wrong-password", true, async () =>
        {
            string file = NewPath("wrong-password.kdbx");
            Create(file, Modern);
            var correct = await ExternalTool.Run(tools.Xc, Folder, ["show", "--quiet", "-a", "Notes", file, Title], Password + "\n", ct);
            Require(correct.ExitCode == 0 && correct.Output.Trim() == InitialNotes, "Positive control failed.");
            var wrong = await ExternalTool.Run(tools.Xc, Folder, ["show", "--quiet", "-a", "Notes", file, Title], "wrong-synthetic-password\n", ct);
            Require(wrong.ExitCode != 0, "External tool accepted incorrect password.");
        }, progress, ct);
    }

    private async Task ProbeTool(string exe, bool xc, ToolGate gate, Action<Check> progress, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        string id = xc ? "Preflight/KeePassXC" : "Preflight/KPScript";
        if (ToolPreflight.FrameworkBlock(exe) is { } reason)
        {
            gate.Block(reason);
            progress(new(id, "NOT TESTED", reason, 0));
            return;
        }
        var watch = Stopwatch.StartNew();
        try
        {
            string file = NewPath(xc ? "preflight-xc.kdbx" : "preflight-kps.kdbx");
            Create(file, new(3, 1, CipherAlgorithm.Aes256Cbc, "AES", false));
            string[] args = xc ? ["show", "--quiet", "-a", "Notes", file, Title] :
                ["-c:GetEntryString", file, "-Field:Notes", "-ref-Title:" + Title, "-FailIfNoEntry", "-pw:" + Password];
            var result = await ExternalTool.Run(exe, Folder, args, xc ? Password + "\n" : "", ct, 15).ConfigureAwait(false);
            Require(result.ExitCode == 0 && result.Output.Split('\n').Any(x => x.Trim() == InitialNotes),
                "External tool did not pass the basic synthetic database read.");
            progress(new(id, "PASS", "Runtime prerequisites and basic synthetic database read verified.", watch.ElapsedMilliseconds));
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            gate.Block("Preflight failed: " + SafeError(ex));
            progress(new(id, "FAIL", gate.BlockReason!, watch.ElapsedMilliseconds));
        }
    }

    private static async Task CheckCase(string id, bool available, Func<Task> test, Action<Check> progress, CancellationToken ct, string reason = "External tool not available.", ToolGate? gate = null)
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
        catch (ExternalToolUnavailableException ex)
        {
            gate?.Block(ex.Message);
            progress(new(id, "FAIL", ex.Message, watch.ElapsedMilliseconds));
        }
        catch (Exception ex) { progress(new(id, "FAIL", SafeError(ex), watch.ElapsedMilliseconds)); }
    }

    private async Task VerifyPreflightGate()
    {
        var results = new List<Check>();
        var missing = new ToolGate();
        await ProbeTool(NewPath("missing-kpscript.exe"), false, missing, results.Add, CancellationToken.None);
        Require(!missing.Available && results.Single().Status == "NOT TESTED", "Missing executable preflight did not block launch.");
        int launches = 0;
        Task Attempt()
        {
            launches++;
            return Task.FromException(new ExternalToolUnavailableException("Simulated loader failure."));
        }
        var gate = new ToolGate();
        for (int i = 0; i < 5; i++)
            await CheckCase("gate-" + i, gate.Available, Attempt, results.Add, CancellationToken.None, gate.BlockReason ?? "Unavailable.", gate);
        Require(launches == 1 && results.Count(r => r.Status == "FAIL") == 1 && results.Count(r => r.Status == "NOT TESTED") == 5,
            "Infrastructure failure must prevent repeated external launches.");
        var other = new ToolGate();
        await CheckCase("other-tool", other.Available, () => Task.CompletedTask, results.Add, CancellationToken.None, gate: other);
        Require(results.Last().Status == "PASS", "Unrelated tool was incorrectly blocked.");
        await CheckCase("assertion-failure", other.Available, () => Task.FromException(new VerificationException("Simulated assertion failure.")), results.Add, CancellationToken.None, gate: other);
        Require(other.Available && results.Last().Status == "FAIL", "Compatibility assertion must not close the infrastructure gate.");
    }

    internal static string SafeError(Exception ex) => ex switch
    {
        VerificationException or ExternalToolUnavailableException => ex.Message,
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

    internal static void Export(string folder, ToolPaths tools, IEnumerable<Check> results, EnvironmentPin? environment = null)
    {
        var report = new Report(new(LibraryVersion, environment?.Packages[0].Version ?? ExternalTool.Version(tools.Xc), environment?.Packages[1].Version ?? ExternalTool.Version(tools.Kp), environment?.Packages[2].Version ?? ExternalTool.Version(tools.Kps), ExternalTool.Version(tools.Ykman)), DateTimeOffset.UtcNow, results.ToArray(), System.Runtime.InteropServices.RuntimeInformation.OSDescription, environment);
        File.WriteAllText(Path.Combine(folder, "compatibility-report.json"), JsonSerializer.Serialize(report, ReportJsonContext.Default.Report));
        File.WriteAllLines(Path.Combine(folder, "compatibility-report.txt"), new[] { "Library: " + report.Versions.Library, "KeePassXC: " + report.Versions.KeePassXC, "KeePass 2: " + report.Versions.KeePass2, "KPScript: " + report.Versions.KPScript, "ykman: " + report.Versions.Ykman, "OnlyKey transport: NOT TESTED", "OS: " + report.OperatingSystem, "UTC: " + report.Timestamp.ToString("O") }.Concat(environment?.Packages.Select(p => $"{p.Name} {p.Version} SHA-256 {p.Sha256} {p.Url} ({p.Manifest})") ?? []).Concat(report.Results.Select(r => $"[{r.Status}] {r.Id} ({r.ElapsedMs} ms): {r.Detail}")));
    }

    internal static int SelfTest(string root)
    {
        Require(!RuntimeFeature.IsDynamicCodeSupported && !RuntimeFeature.IsDynamicCodeCompiled,
            "The packaged tester must be Native AOT.");
        var suite = new Suite(root);
        suite.PrepareManual();
        PortableEnvironment.SelfTest(suite.Folder);
        ToolPreflight.SelfTest();
        suite.VerifyPreflightGate().GetAwaiter().GetResult();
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
        // The same verifier and public password used by the external matrix must pass in the packaged AOT executable.
        foreach (string fixture in ExternalFixtures) VerifyExternalFixture(fixture);
        string v41 = suite.NewPath("smoke-v41-markers.kdbx");
        suite.Create(v41, Modern, requireV41: true);
        using (var db = Open(v41)) VerifyV41(db, true);
        Export(suite.Folder, new("", "", "", ""), [new("Packaged tester self-test", "PASS", "Native AOT runtime, generated and packaged external fixture validation; no external executable required.", 0)]);
        return 0;
    }

    private sealed class VerificationException(string message) : Exception(message);
}
