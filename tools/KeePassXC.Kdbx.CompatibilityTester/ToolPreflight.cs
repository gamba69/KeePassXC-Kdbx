using Microsoft.Win32;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Xml.Linq;

namespace KeePassXC.Kdbx.CompatibilityTester;

internal sealed class ExternalToolUnavailableException(string message) : Exception(message);

// One gate per tool per run. An infrastructure failure closes the gate; an ordinary
// assertion failure does not prevent the rest of the compatibility matrix from running.
internal sealed class ToolGate
{
    internal string? BlockReason { get; private set; }
    internal bool Available => BlockReason is null;
    internal void Block(string reason) => BlockReason ??= reason;
}

internal static class ToolPreflight
{
    internal const string Missing35 = "The external executable requires .NET Framework 3.5 (CLR 2.0). Install it using Microsoft's Windows-version-specific instructions, then run again.";
    internal const string Missing4 = "The external executable requires .NET Framework 4.x. Install or repair it, then run again.";
    internal const string InstallHelp = "https://learn.microsoft.com/en-us/dotnet/framework/install/dotnet-35-windows-11";

    // A runtime version in the publisher's startup configuration takes precedence
    // over the CLR metadata version. Read the PE/config; never execute it to discover this.
    internal static string? FrameworkBlock(string executable)
    {
        if (!File.Exists(executable)) return "External executable not available.";
        if (!OperatingSystem.IsWindows()) return "Windows is required for these portable executables.";
        try
        {
            using var stream = File.OpenRead(executable);
            using var pe = new PEReader(stream);
            if (!pe.HasMetadata) return null; // Native tools do not require .NET Framework.
            string metadataVersion = pe.GetMetadataReader().MetadataVersion;
            string[] versions = [];
            string config = executable + ".config";
            if (File.Exists(config))
                versions = XDocument.Load(config).Root?.Element("startup")?.Elements("supportedRuntime")
                    .Select(e => (string?)e.Attribute("version") ?? "").ToArray() ?? [];
            return EvaluateRuntime(metadataVersion, versions, Installed("v3.5"), Installed(@"v4\Full"));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or BadImageFormatException or System.Xml.XmlException)
        {
            return "External runtime requirements could not be verified. No executable was started.";
        }
    }

    private static bool Installed(string version)
    {
        if (!OperatingSystem.IsWindows()) return false;
        foreach (var view in new[] { RegistryView.Registry32, RegistryView.Registry64 })
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var key = hklm.OpenSubKey(@"SOFTWARE\Microsoft\NET Framework Setup\NDP\" + version);
            if (key?.GetValue("Install") is int value && value == 1) return true;
            if (version == @"v4\Full" && key?.GetValue("Release") is int release && release >= 378389) return true;
        }
        return false;
    }

    internal static string? EvaluateRuntime(string metadataVersion, string[] configured, bool net35, bool net4)
    {
        string[] versions = configured.Length == 0 ? [metadataVersion] : configured;
        bool legacy = versions.Any(v => v.StartsWith("v2.", StringComparison.Ordinal));
        bool modern = versions.Any(v => v.StartsWith("v4.", StringComparison.Ordinal));
        if (legacy && net35 || modern && net4) return null;
        if (legacy && modern) return "No supported .NET Framework runtime (3.5 or 4.x) is installed.";
        if (legacy) return Missing35;
        if (modern) return Missing4;
        return "Unrecognized managed runtime requirement. No executable was started.";
    }

    internal static void SelfTest()
    {
        if (EvaluateRuntime("v2.0.50727", [], false, true) != Missing35 ||
            EvaluateRuntime("v2.0.50727", [], true, false) is not null ||
            EvaluateRuntime("v2.0.50727", ["v4.0"], false, true) is not null ||
            EvaluateRuntime("v4.0.30319", [], true, false) != Missing4 ||
            EvaluateRuntime("v2.0.50727", ["v4.0", "v2.0.50727"], false, false) is null ||
            EvaluateRuntime("unknown", [], true, true) is null)
            throw new InvalidOperationException("Runtime prerequisite decision self-test failed.");
        var gate = new ToolGate();
        if (!gate.Available) throw new InvalidOperationException("Initial tool gate self-test failed.");
        gate.Block("first failure"); gate.Block("second failure");
        if (gate.Available || gate.BlockReason != "first failure") throw new InvalidOperationException("Tool gate self-test failed.");
    }
}
