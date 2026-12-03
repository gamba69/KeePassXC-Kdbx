namespace KeePassXC.Kdbx;

/// <summary>Per-database limits for processing untrusted inputs. Configure before opening or saving; do not mutate during an operation.</summary>
public sealed class KdbxResourceLimits
{
    /// <summary>Creates the default resource policy.</summary>
    public KdbxResourceLimits() { }

    /// <summary>Maximum Argon2 memory in KiB.</summary>
    public int MaxArgon2MemoryKib { get; set; } = 1024 * 1024;
    /// <summary>Maximum Argon2 iterations.</summary>
    public int MaxArgon2Iterations { get; set; } = 1024;
    /// <summary>Maximum Argon2 lanes.</summary>
    public int MaxArgon2Parallelism { get; set; } = 64;
    /// <summary>Maximum product of Argon2 memory in KiB and iterations.</summary>
    public long MaxArgon2Work { get; set; } = 100L * 1024 * 1024;
    /// <summary>Maximum AES-KDF rounds.</summary>
    public ulong MaxAesRounds { get; set; } = 100_000_000;
    /// <summary>Maximum encoded database size in bytes for seekable input.</summary>
    public int MaxFileBytes { get; set; } = 256 * 1024 * 1024;
    /// <summary>Maximum aggregate decoded payload size in bytes.</summary>
    public int MaxPayloadBytes { get; set; } = 256 * 1024 * 1024;
    /// <summary>Maximum encoded block size in bytes.</summary>
    public int MaxBlockBytes { get; set; } = 16 * 1024 * 1024;
    /// <summary>Maximum number of payload blocks, including the terminator.</summary>
    public int MaxBlocks { get; set; } = 65536;
    /// <summary>Maximum decoded XML nesting depth (hard ceiling: 256).</summary>
    public int MaxXmlDepth { get; set; } = 128;
    /// <summary>Maximum XML characters.</summary>
    public int MaxXmlCharacters { get; set; } = 64 * 1024 * 1024;
    /// <summary>Maximum XML reader nodes.</summary>
    public int MaxXmlNodes { get; set; } = 2_000_000;
    /// <summary>Maximum number of decoded binary objects, including independent attachment occurrences and retained pool snapshots.</summary>
    public int MaxBinaries { get; set; } = 10000;
    /// <summary>Maximum aggregate bytes of decoded binary objects, including custom icons, attachment copies and retained pool snapshots.</summary>
    public int MaxBinaryBytes { get; set; } = 128 * 1024 * 1024;

    internal KdbxResourceLimits Snapshot()
    {
        var copy = (KdbxResourceLimits)MemberwiseClone();
        if (copy.MaxArgon2MemoryKib <= 0 || copy.MaxArgon2Iterations <= 0 || copy.MaxArgon2Parallelism <= 0 ||
            copy.MaxArgon2Work <= 0 || copy.MaxFileBytes <= 0 || copy.MaxPayloadBytes <= 0 ||
            copy.MaxBlockBytes <= 0 || copy.MaxBlocks <= 0 || copy.MaxXmlDepth is < 1 or > 256 ||
            copy.MaxXmlCharacters <= 0 || copy.MaxXmlNodes <= 0 || copy.MaxBinaries <= 0 || copy.MaxBinaryBytes <= 0)
            throw new ArgumentOutOfRangeException(nameof(KdbxResourceLimits), "Invalid resource policy.");
        return copy;
    }
}
