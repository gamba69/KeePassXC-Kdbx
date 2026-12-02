using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;

namespace KeePassXC.Kdbx.CompatibilityTester;

internal sealed record ToolResult(int ExitCode, string Output);

internal static class ExternalTool
{
    // No shell, no inherited working directory for untrusted inputs, no command or output logging.
    internal static async Task<ToolResult> Run(string executable, string workingDirectory,
        IEnumerable<string> arguments, string input, CancellationToken cancellationToken, int timeoutSeconds = 45)
    {
        if (!Path.IsPathFullyQualified(executable) || !File.Exists(executable))
            throw new InvalidOperationException("Select an installed executable first.");
        var info = new ProcessStartInfo(executable)
        {
            WorkingDirectory = workingDirectory, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (string argument in arguments) info.ArgumentList.Add(argument);
        using var process = Process.Start(info) ?? throw new InvalidOperationException("Process could not start.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
        var stdout = process.StandardOutput.ReadToEndAsync(timeout.Token);
        var stderr = process.StandardError.ReadToEndAsync(timeout.Token);
        try
        {
            try
            {
                await process.StandardInput.WriteAsync(input.AsMemory(), timeout.Token).ConfigureAwait(false);
                process.StandardInput.Close();
            }
            catch (IOException) { /* Some commands never read standard input. */ }
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            await stderr.ConfigureAwait(false);
            return new(process.ExitCode, await stdout.ConfigureAwait(false));
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("External tool exceeded its time limit.");
        }
        finally
        {
            if (!process.HasExited)
            {
                try { process.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) { }
                await process.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
            }
        }
    }

    internal static string Detect(string name, params string[] relativePaths)
    {
        foreach (var root in new[] { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                     Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                     Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) })
        {
            if (string.IsNullOrEmpty(root)) continue;
            foreach (var relative in relativePaths)
            {
                string candidate = Path.Combine(root, relative, name);
                if (File.Exists(candidate)) return candidate;
            }
        }
        foreach (string folder in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator))
        {
            if (!Path.IsPathFullyQualified(folder)) continue;
            string candidate = Path.Combine(folder, name);
            if (File.Exists(candidate)) return candidate;
        }
        return "";
    }

    internal static string Version(string path)
    {
        if (!File.Exists(path)) return "Not installed";
        var info = FileVersionInfo.GetVersionInfo(path);
        return info.ProductVersion ?? info.FileVersion ?? "Version unavailable";
    }
}

// Optional transport used only when the operator requests the hardware scenario.
// KeePassXC pads its challenge to 64 bytes using the padding length as the byte value.
internal sealed class YkmanProvider(string executable, string folder, int slot, string serial) : IKdbxChallengeResponseProvider
{
    public bool TryRespond(ReadOnlySpan<byte> challenge, Span<byte> response, CancellationToken cancellationToken)
    {
        if (challenge.Length > 64 || response.Length != 20 || slot is not (1 or 2)) return false;
        Span<byte> padded = stackalloc byte[64];
        padded.Fill((byte)(64 - challenge.Length));
        challenge.CopyTo(padded);
        byte[]? raw = null;
        try
        {
            var args = new List<string>();
            if (serial.Length != 0)
            {
                if (!uint.TryParse(serial, NumberStyles.None, CultureInfo.InvariantCulture, out _)) return false;
                args.AddRange(["--device", serial]);
            }
            args.AddRange(["otp", "calculate", slot.ToString(CultureInfo.InvariantCulture), Convert.ToHexString(padded)]);
            var result = ExternalTool.Run(executable, folder, args, "", cancellationToken, 90).GetAwaiter().GetResult();
            if (result.ExitCode != 0 || result.Output.Trim().Length != 40) return false;
            raw = Convert.FromHexString(result.Output.Trim());
            raw.CopyTo(response);
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { return false; }
        finally
        {
            CryptographicOperations.ZeroMemory(padded);
            if (raw is not null) CryptographicOperations.ZeroMemory(raw);
        }
    }
}
