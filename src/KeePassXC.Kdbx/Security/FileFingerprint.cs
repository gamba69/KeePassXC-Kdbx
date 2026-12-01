using System.Security.Cryptography;

namespace KeePassXC.Kdbx;

// Optimistic conflict detection. A non-cooperating process can still race the final rename.
internal static class FileFingerprint
{
    internal static bool SamePath(string left, string? right) => string.Equals(left, right,
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);

    internal static byte[] Compute(Stream stream, int maxBytes, CancellationToken ct, Action<long>? progress = null)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[81920];
        long total = 0;
        try
        {
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                int read = stream.Read(buffer);
                if (read == 0) break;
                total += read;
                if (total > maxBytes) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX fingerprint input exceeds its size limit.");
                hash.AppendData(buffer, 0, read);
                progress?.Invoke(total);
            }
            ct.ThrowIfCancellationRequested();
            return hash.GetHashAndReset();
        }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }

    internal static void RequireMatch(string path, byte[] expected, int maxBytes, CancellationToken ct)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (!CryptographicOperations.FixedTimeEquals(Compute(stream, maxBytes, ct), expected))
                throw new KdbxException(KdbxErrorCode.Conflict);
        }
        catch (FileNotFoundException) { throw new KdbxException(KdbxErrorCode.Conflict); }
        catch (DirectoryNotFoundException) { throw new KdbxException(KdbxErrorCode.Conflict); }
    }
}
