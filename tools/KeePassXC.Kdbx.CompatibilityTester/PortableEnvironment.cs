using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using System.Diagnostics;

namespace KeePassXC.Kdbx.CompatibilityTester;

internal sealed class PortableEnvironmentException(string message) : Exception(message);

internal sealed record PackagePin(string Name, string Version, string Url, string Sha256, string Manifest);
internal sealed record EnvironmentPin(PackagePin[] Packages);
internal sealed record PreparedEnvironment(ToolPaths Tools, EnvironmentPin Pin, string Folder);

// Only verified ZIPs are cached. Every activation extracts fresh program files and configurations.
internal sealed class PortableEnvironment(string root)
{
    private const long MaxArchive = 256L * 1024 * 1024;
    private const long MaxExpanded = 768L * 1024 * 1024;
    private const string XcApi = "https://api.github.com/repos/keepassxreboot/keepassxc/releases/";
    private const string KpManifest = "https://keepass.info/integrity.html";
    private const string ScriptManifest = "https://keepass.info/integrity_etc.html";
    private static readonly HttpClient Http = CreateClient();
    private string LockPath => Path.Combine(root, "environment.lock.json");
    private string Cache => Path.Combine(root, "archives");
    internal bool HasCache => File.Exists(LockPath);

    private static HttpClient CreateClient()
    {
        var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromMinutes(5) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("KeePassXC-Kdbx-CompatibilityTester/1.0");
        return client;
    }

    private static bool IsTrustedHost(Uri u) => u.Scheme == "https" && u.IsDefaultPort && u.UserInfo.Length == 0 &&
        (u.Host is "api.github.com" or "github.com" or "release-assets.githubusercontent.com" or "objects.githubusercontent.com" or "keepass.info" or "www.keepass.info" or "downloads.sourceforge.net" or "sourceforge.net" || u.Host.EndsWith(".dl.sourceforge.net", StringComparison.OrdinalIgnoreCase));

    private static async Task<HttpResponseMessage> Get(string url, CancellationToken ct)
    {
        var uri = new Uri(url);
        for (int i = 0; i < 8; i++)
        {
            if (!IsTrustedHost(uri)) throw new PortableEnvironmentException("Untrusted download host.");
            var response = await Http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if ((int)response.StatusCode is >= 300 and < 400 && response.Headers.Location is { } location)
            {
                uri = new Uri(uri, location); response.Dispose(); continue;
            }
            if (!response.IsSuccessStatusCode)
            {
                var code = response.StatusCode; response.Dispose();
                throw new PortableEnvironmentException($"Official source returned HTTP {(int)code}.");
            }
            return response;
        }
        throw new PortableEnvironmentException("Too many redirects.");
    }

    private static async Task CopyBounded(Stream source, Stream destination, long max, CancellationToken ct)
    {
        var buffer = new byte[65536]; long total = 0;
        while (true)
        {
            int count = await source.ReadAsync(buffer.AsMemory(), ct).ConfigureAwait(false);
            if (count == 0) return;
            total += count;
            if (total > max) throw new PortableEnvironmentException("Download or archive exceeds the size limit.");
            await destination.WriteAsync(buffer.AsMemory(0, count), ct).ConfigureAwait(false);
        }
    }

    private static async Task<string> Text(string url, CancellationToken ct)
    {
        using var response = await Get(url, ct).ConfigureAwait(false);
        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var content = new MemoryStream();
        await CopyBounded(stream, content, 16 * 1024 * 1024, ct).ConfigureAwait(false);
        return System.Text.Encoding.UTF8.GetString(content.ToArray());
    }

    private static bool VersionValid(string value) => !string.IsNullOrEmpty(value) && Regex.IsMatch(value, @"^[1-9]\d{0,2}\.\d{1,3}(?:\.\d{1,3}){0,2}$", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    private static bool HashValid(string value) => value is { Length: 64 } && value.All(char.IsAsciiHexDigit);
    private static string HashFile(string path) { using var input = File.OpenRead(path); return Convert.ToHexString(SHA256.HashData(input)); }

    internal static string PublishedHash(string html, string filename)
    {
        // Official integrity tables list the exact filename followed by MD5, SHA-1 and SHA-256.
        string text = WebUtility.HtmlDecode(Regex.Replace(html, "<[^>]*>", " ", RegexOptions.None, TimeSpan.FromSeconds(5)));
        var match = Regex.Match(text, Regex.Escape(filename) + @"\s*:\s*(?:(?!\.zip\s*:).){0,600}?SHA-256\s*:\s*((?:[0-9a-fA-F]{8}\s*){8})(?![0-9a-fA-F])", RegexOptions.Singleline | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(5));
        if (!match.Success) throw new PortableEnvironmentException("No published SHA-256 for " + filename + ".");
        string hash = string.Concat(match.Groups[1].Value.Where(char.IsAsciiHexDigit));
        if (!HashValid(hash)) throw new PortableEnvironmentException("Invalid published checksum.");
        return hash.ToUpperInvariant();
    }

    private static async Task<PackagePin> DiscoverXc(string requested, CancellationToken ct)
    {
        if (requested.Length != 0 && !VersionValid(requested)) throw new InvalidOperationException("Enter a numeric stable KeePassXC version.");
        string api = XcApi + (requested.Length == 0 ? "latest" : "tags/" + requested);
        using var doc = JsonDocument.Parse(await Text(api, ct).ConfigureAwait(false));
        var release = doc.RootElement;
        string version = release.GetProperty("tag_name").GetString() ?? "";
        if (!VersionValid(version) || release.GetProperty("draft").GetBoolean() || release.GetProperty("prerelease").GetBoolean() || (requested.Length != 0 && version != requested))
            throw new PortableEnvironmentException("Release is not the requested stable version.");
        var assets = release.GetProperty("assets").EnumerateArray().ToArray();
        // The upstream project changed Win64 to x64. Prefer current spelling, retain legacy releases.
        string filename = $"KeePassXC-{version}-x64.zip";
        if (!assets.Any(a => a.GetProperty("name").GetString() == filename)) filename = $"KeePassXC-{version}-Win64.zip";
        var asset = assets.SingleOrDefault(a => a.GetProperty("name").GetString() == filename);
        if (asset.ValueKind == JsonValueKind.Undefined) throw new PortableEnvironmentException("No supported Windows x64 ZIP in the selected release.");
        string url = asset.GetProperty("browser_download_url").GetString() ?? "";
        string expected = $"https://github.com/keepassxreboot/keepassxc/releases/download/{version}/{filename}";
        if (url != expected) throw new PortableEnvironmentException("Unexpected KeePassXC asset URL.");
        string? digest = asset.TryGetProperty("digest", out var d) ? d.GetString() : null;
        string hash = digest is not null && digest.StartsWith("sha256:", StringComparison.Ordinal) ? digest[7..] : "";
        string manifest = api;
        if (!HashValid(hash))
        {
            manifest = expected + ".DIGEST";
            string contents = await Text(manifest, ct).ConfigureAwait(false);
            var m = Regex.Match(contents, @"(?m)^([0-9a-fA-F]{64})[ \t]+\*?" + Regex.Escape(filename) + @"[ \t]*\r?$", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));
            if (!m.Success) throw new PortableEnvironmentException("Official KeePassXC digest is missing or unrecognized.");
            hash = m.Groups[1].Value;
        }
        return new("KeePassXC", version, url, hash.ToUpperInvariant(), manifest);
    }

    private static async Task<PackagePin[]> DiscoverKp(string requested, CancellationToken ct)
    {
        string html = await Text(KpManifest, ct).ConfigureAwait(false);
        string scripts = await Text(ScriptManifest, ct).ConfigureAwait(false);
        string version = requested;
        if (version.Length == 0)
        {
            version = Regex.Matches(html, @"KeePass-(2\.\d{1,3}(?:\.\d{1,3}){0,2})\.zip", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(5))
                .Select(m => m.Groups[1].Value).Distinct().OrderByDescending(v => System.Version.Parse(v)).FirstOrDefault() ?? "";
        }
        if (!VersionValid(version) || !version.StartsWith("2.", StringComparison.Ordinal)) throw new InvalidOperationException("Enter a numeric KeePass 2.x version.");
        string kp = $"KeePass-{version}.zip", script = $"KPScript-{version}.zip";
        return [new("KeePass2", version, $"https://downloads.sourceforge.net/project/keepass/KeePass%202.x/{version}/{kp}", PublishedHash(html, kp), KpManifest),
            new("KPScript", version, $"https://keepass.info/extensions/v2/kpscript/{script}", PublishedHash(scripts, script), ScriptManifest)];
    }

    private string Archive(PackagePin pin) => Path.Combine(Cache, pin.Sha256.ToUpperInvariant() + ".zip");
    private static void ValidatePin(EnvironmentPin pin)
    {
        if (pin.Packages is null || pin.Packages.Length != 3 || pin.Packages.Any(p => p is null) || !pin.Packages.Select(p => p.Name).SequenceEqual(new[] { "KeePassXC", "KeePass2", "KPScript" }) ||
            pin.Packages.Any(p => !VersionValid(p.Version) || !HashValid(p.Sha256) || !IsTrustedHost(new Uri(p.Url)) || !IsTrustedHost(new Uri(p.Manifest))) || pin.Packages[1].Version != pin.Packages[2].Version)
            throw new PortableEnvironmentException("Invalid environment lock.");
        var xc = pin.Packages[0]; var kp = pin.Packages[1]; var script = pin.Packages[2];
        string xcBase = $"https://github.com/keepassxreboot/keepassxc/releases/download/{xc.Version}/KeePassXC-{xc.Version}-";
        if ((xc.Url != xcBase + "x64.zip" && xc.Url != xcBase + "Win64.zip") ||
            !kp.Version.StartsWith("2.", StringComparison.Ordinal) || kp.Url != $"https://downloads.sourceforge.net/project/keepass/KeePass%202.x/{kp.Version}/KeePass-{kp.Version}.zip" ||
            script.Url != $"https://keepass.info/extensions/v2/kpscript/KPScript-{script.Version}.zip" || kp.Manifest != KpManifest || script.Manifest != ScriptManifest)
            throw new PortableEnvironmentException("Unexpected package source in lock.");
    }

    private async Task Fetch(PackagePin pin, bool offline, CancellationToken ct)
    {
        string path = Archive(pin);
        if (File.Exists(path) && HashFile(path).Equals(pin.Sha256, StringComparison.OrdinalIgnoreCase)) return;
        if (offline) throw new PortableEnvironmentException("Cached archive missing or corrupt. Prepare online again.");
        string temp = path + "." + Guid.NewGuid().ToString("N") + ".partial";
        try
        {
            using var response = await Get(pin.Url, ct).ConfigureAwait(false);
            await using (var source = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false))
            await using (var dest = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                await CopyBounded(source, dest, MaxArchive, ct).ConfigureAwait(false);
            if (!HashFile(temp).Equals(pin.Sha256, StringComparison.OrdinalIgnoreCase)) throw new PortableEnvironmentException("SHA-256 mismatch: " + pin.Name);
            File.Move(temp, path, true);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }

    private static void Extract(string archive, string target, CancellationToken ct)
    {
        Directory.CreateDirectory(target);
        string prefix = Path.GetFullPath(target) + Path.DirectorySeparatorChar;
        using var zip = ZipFile.OpenRead(archive);
        if (zip.Entries.Count > 20000) throw new PortableEnvironmentException("Too many archive entries.");
        long expanded = 0;
        foreach (var entry in zip.Entries)
        {
            ct.ThrowIfCancellationRequested();
            // Reject traversal, alternate streams, symlinks and special files; never overwrite an existing file.
            string name = entry.FullName.Replace('\\', '/');
            if (name.StartsWith('/') || name.Contains(':') || name.Split('/').Any(s => s is ".." or ".") || ((entry.ExternalAttributes >> 16) & 0xF000) == 0xA000)
                throw new PortableEnvironmentException("Unsafe ZIP entry.");
            string path = Path.GetFullPath(Path.Combine(target, name));
            if (!path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) throw new PortableEnvironmentException("ZIP path escapes destination.");
            expanded = checked(expanded + entry.Length);
            if (expanded > MaxExpanded) throw new PortableEnvironmentException("Expanded ZIP exceeds limit.");
            if (name.EndsWith('/')) { Directory.CreateDirectory(path); continue; }
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            using var input = entry.Open(); using var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            CopyBounded(input, output, entry.Length, ct).GetAwaiter().GetResult();
        }
    }

    internal static void WriteLock(string path, EnvironmentPin pin)
    {
        string temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try { File.WriteAllText(temp, JsonSerializer.Serialize(pin, ReportJsonContext.Default.EnvironmentPin)); File.Move(temp, path, true); }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }

    internal async Task<PreparedEnvironment> Prepare(bool offline, string xcVersion, string kpVersion, Action<string> status, CancellationToken ct, EnvironmentPin? expected = null)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromMinutes(10));
        ct = deadline.Token;
        Directory.CreateDirectory(Cache);
        // Prevent simultaneous mutations by two testers. Active extracted environments are independent.
        using var lease = new FileStream(Path.Combine(root, "cache.lease"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        EnvironmentPin pin;
        if (offline)
            pin = ReadLock(LockPath);
        else
        {
            status("Resolving official stable releases…");
            var xc = await DiscoverXc(xcVersion, ct).ConfigureAwait(false);
            var kp = await DiscoverKp(kpVersion, ct).ConfigureAwait(false);
            pin = new([xc, .. kp]);
        }
        ValidatePin(pin);
        if (expected is not null) ValidatePin(expected);
        if (expected is not null && !pin.Packages.Zip(expected.Packages).All(pair => pair.First.Name == pair.Second.Name && pair.First.Version == pair.Second.Version && pair.First.Sha256.Equals(pair.Second.Sha256, StringComparison.OrdinalIgnoreCase)))
            throw new PortableEnvironmentException("Published archives differ from the selected run lock.");
        foreach (var package in pin.Packages)
        {
            status($"Verifying {package.Name} {package.Version}…");
            await Fetch(package, offline, ct).ConfigureAwait(false);
        }
        string folder = Path.Combine(root, "sessions", Guid.NewGuid().ToString("N"));
        try
        {
            status("Extracting fresh portable environment…");
            string xcRoot = Path.Combine(folder, "xc"), kpRoot = Path.Combine(folder, "kp"), scriptRoot = Path.Combine(folder, "script");
            Extract(Archive(pin.Packages[0]), xcRoot, ct);
            Extract(Archive(pin.Packages[1]), kpRoot, ct);
            Extract(Archive(pin.Packages[2]), scriptRoot, ct);
            string xc = Directory.EnumerateFiles(xcRoot, "keepassxc-cli.exe", SearchOption.AllDirectories).Single();
            string kp = Directory.EnumerateFiles(kpRoot, "KeePass.exe", SearchOption.AllDirectories).Single();
            string script = Directory.EnumerateFiles(scriptRoot, "KPScript.exe", SearchOption.AllDirectories).Single();
            string kps = Path.Combine(Path.GetDirectoryName(kp)!, "KPScript.exe");
            File.Copy(script, kps);
            // Preserve the publisher's runtime selection if the archive includes it.
            if (File.Exists(script + ".config")) File.Copy(script + ".config", kps + ".config", overwrite: true);
            // Prefer the disposable application-local configuration, not the user's KeePass settings.
            new XDocument(new XElement("Configuration", new XElement("Meta", new XElement("PreferUserConfiguration", false)),
                new XElement("Application", new XElement("Start", new XElement("CheckForUpdate", false), new XElement("OpenLastFile", false))),
                new XElement("Integration", new XElement("LimitToSingleInstance", false)))).Save(Path.Combine(Path.GetDirectoryName(kp)!, "KeePass.config.xml"));
            if (!File.Exists(Path.Combine(Path.GetDirectoryName(xc)!, "KeePassXC.exe"))) throw new PortableEnvironmentException("Portable GUI executable missing.");
            WriteLock(Path.Combine(folder, "environment.lock.json"), pin);
            WriteLock(LockPath, pin);
            return new(new(xc, kp, kps, ""), pin, folder);
        }
        catch { if (Directory.Exists(folder)) Directory.Delete(folder, true); throw; }
    }

    internal static EnvironmentPin ReadLock(string path)
    {
        if (new FileInfo(path).Length > 65536) throw new PortableEnvironmentException("Environment lock exceeds size limit.");
        var pin = JsonSerializer.Deserialize(File.ReadAllText(path), ReportJsonContext.Default.EnvironmentPin) ?? throw new PortableEnvironmentException("Invalid environment lock.");
        ValidatePin(pin);
        return pin;
    }

    internal void ResetCache()
    {
        Directory.CreateDirectory(root);
        using var lease = new FileStream(Path.Combine(root, "cache.lease"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        if (File.Exists(LockPath)) File.Delete(LockPath);
        if (Directory.Exists(Cache)) Directory.Delete(Cache, true);
        // Never delete active session files, reports or synthetic databases during reset.
    }

    internal static void ConfigureProcess(ProcessStartInfo info, string folder)
    {
        string config = Path.Combine(folder, "isolated-config");
        Directory.CreateDirectory(config);
        string roaming = Path.Combine(config, "roaming"), local = Path.Combine(config, "local");
        Directory.CreateDirectory(roaming); Directory.CreateDirectory(local);
        string ini = Path.Combine(config, "keepassxc.ini"), localIni = Path.Combine(config, "keepassxc-local.ini");
        if (!File.Exists(ini)) File.WriteAllText(ini, "[General]\nSingleInstance=false\nRememberLastDatabases=false\nOpenPreviousDatabasesOnStartup=false\nRememberLastKeyFiles=false\n[GUI]\nCheckForUpdates=false\n[Browser]\nEnabled=false\nUpdateBinaryPath=false\n[SSHAgent]\nEnabled=false\n");
        if (!File.Exists(localIni)) File.WriteAllText(localIni, "[General]\n");
        info.Environment["APPDATA"] = roaming; info.Environment["LOCALAPPDATA"] = local;
        info.Environment["KPXC_CONFIG"] = ini; info.Environment["KPXC_CONFIG_LOCAL"] = localIni;
    }

    internal static void RequireNoGui(string processName)
    {
        var processes = Process.GetProcessesByName(processName);
        try { if (processes.Length != 0) throw new InvalidOperationException("Close all " + processName + " windows before starting a disposable GUI test. No process is terminated by the tester."); }
        finally { foreach (var process in processes) process.Dispose(); }
    }

    internal static void Launch(PreparedEnvironment environment, string folder, string file, bool kp)
    {
        RequireNoGui(kp ? "KeePass" : "KeePassXC");
        string exe = kp ? environment.Tools.Kp : Path.Combine(Path.GetDirectoryName(environment.Tools.Xc)!, "KeePassXC.exe");
        if (ToolPreflight.FrameworkBlock(exe) is { } reason) throw new PortableEnvironmentException(reason);
        string path = Path.Combine(folder, file);
        if (!File.Exists(path)) throw new InvalidOperationException("Prepare the test fixture first.");
        var info = new ProcessStartInfo(exe) { WorkingDirectory = folder, UseShellExecute = false };
        ConfigureProcess(info, folder);
        if (kp) info.ArgumentList.Add("-cfg-local:" + Path.Combine(folder, "isolated-config", "KeePass.config.xml"));
        else
        {
            info.ArgumentList.Add("--config"); info.ArgumentList.Add(info.Environment["KPXC_CONFIG"]!);
            info.ArgumentList.Add("--localconfig"); info.ArgumentList.Add(info.Environment["KPXC_CONFIG_LOCAL"]!);
        }
        info.ArgumentList.Add(path);
        using var process = Process.Start(info) ?? throw new InvalidOperationException("Portable GUI did not start.");
    }

    internal static void SelfTest(string folder)
    {
        const string hash = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
        string html = "<b>KeePass-2.99.zip:</b><br>MD5: 0<br>SHA-256: <code>" + string.Join(" ", Enumerable.Range(0, 8).Select(i => hash.Substring(i * 8, 8))) + "</code>";
        if (PublishedHash(html, "KeePass-2.99.zip") != hash) throw new InvalidOperationException("Integrity parser self-test failed.");
        try
        {
            _ = PublishedHash("<b>KeePass-2.99.zip:</b>missing<br>KeePass-2.98.zip: SHA-256: " + hash, "KeePass-2.99.zip");
            throw new InvalidOperationException("Checksum parser accepted the next package's hash.");
        }
        catch (PortableEnvironmentException) { }
        var pin = new EnvironmentPin([
            new("KeePassXC", "2.99", "https://github.com/keepassxreboot/keepassxc/releases/download/2.99/KeePassXC-2.99-x64.zip", hash, XcApi + "tags/2.99"),
            new("KeePass2", "2.99", "https://downloads.sourceforge.net/project/keepass/KeePass%202.x/2.99/KeePass-2.99.zip", hash, KpManifest),
            new("KPScript", "2.99", "https://keepass.info/extensions/v2/kpscript/KPScript-2.99.zip", hash, ScriptManifest)]);
        string lockFile = Path.Combine(folder, "test-environment.lock.json");
        WriteLock(lockFile, pin);
        if (!ReadLock(lockFile).Packages.SequenceEqual(pin.Packages)) throw new InvalidOperationException("Environment lock round trip failed.");
        string file = Path.Combine(folder, "safe.zip");
        using (var zip = ZipFile.Open(file, ZipArchiveMode.Create))
        {
            using var entry = new StreamWriter(zip.CreateEntry("nested/file.txt").Open()); entry.Write("synthetic");
        }
        Extract(file, Path.Combine(folder, "safe"), CancellationToken.None);
        if (File.ReadAllText(Path.Combine(folder, "safe", "nested", "file.txt")) != "synthetic") throw new InvalidOperationException("ZIP extraction self-test failed.");
        file = Path.Combine(folder, "unsafe.zip");
        using (var zip = ZipFile.Open(file, ZipArchiveMode.Create)) zip.CreateEntry("../escape.txt");
        try { Extract(file, Path.Combine(folder, "unsafe"), CancellationToken.None); }
        catch (PortableEnvironmentException) { return; }
        throw new InvalidOperationException("Unsafe ZIP was accepted.");
    }
}
