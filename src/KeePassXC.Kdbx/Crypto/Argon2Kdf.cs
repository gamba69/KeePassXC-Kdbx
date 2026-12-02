using System.Collections.Generic;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace KeePassXC.Kdbx;

/// <summary>
/// Identifies the Argon2 variant used for key derivation.
/// </summary>
public enum Argon2Type
{
    /// <summary>
    /// The data-dependent Argon2d variant.
    /// </summary>
    D,

    /// <summary>
    /// The hybrid Argon2id variant.
    /// </summary>
    Id
}

/// <summary>
/// Implements Argon2 key derivation for KDBX 4.x databases.
/// </summary>
public class Argon2Kdf : IKdf
{

    internal static readonly System.Guid Argon2dUuid = new("ef636ddf-8c29-444b-91f7-a9a403e30a0c");
    internal static readonly System.Guid Argon2idUuid = new("9e298b19-56db-4773-b23d-fc3ec6f0a1e6");

    private readonly byte[] _salt;

    /// <summary>Gets a defensive copy of the KDF salt.</summary>
    public byte[] Salt => _salt.ToArray();

    /// <summary>
    /// Gets the degree of parallelism.
    /// </summary>
    public int Parallelism { get; }

    /// <summary>
    /// Gets the requested memory usage, in kibibytes.
    /// </summary>
    public int MemoryKib { get; }

    /// <summary>
    /// Gets the number of iterations.
    /// </summary>
    public int Iterations { get; }

    /// <summary>
    /// Gets the Argon2 variant.
    /// </summary>
    public Argon2Type Type { get; }

    /// <summary>Gets the Argon2 wire version (0x10 or 0x13).</summary>
    public uint Version { get; }

    /// <summary>Initializes an Argon2id key derivation function with default resource limits.</summary>
    /// <param name="salt">The salt used for key derivation.</param>
    /// <param name="parallelism">The degree of parallelism.</param>
    /// <param name="memoryKib">The requested memory usage, in kibibytes.</param>
    /// <param name="iterations">The number of iterations.</param>
    public Argon2Kdf(byte[] salt, int parallelism, int memoryKib, int iterations)
        : this(salt, parallelism, memoryKib, iterations, Argon2Type.Id) { }

    /// <summary>
    /// Initializes an Argon2 key derivation function.
    /// </summary>
    /// <param name="salt">The salt used for key derivation.</param>
    /// <param name="parallelism">The degree of parallelism.</param>
    /// <param name="memoryKib">The requested memory usage, in kibibytes.</param>
    /// <param name="iterations">The number of iterations.</param>
    /// <param name="type">The Argon2 variant.</param>
    public Argon2Kdf(byte[] salt, int parallelism, int memoryKib, int iterations, Argon2Type type)
        : this(salt, parallelism, memoryKib, iterations, type, new KdbxResourceLimits()) { }

    /// <summary>Creates a KDF with explicit resource limits.</summary>
    public Argon2Kdf(byte[] salt, int parallelism, int memoryKib, int iterations, Argon2Type type, KdbxResourceLimits limits)
        : this(salt, parallelism, memoryKib, iterations, type, 0x13, limits) { }

    /// <summary>Creates a KDF with an exact Argon2 wire version and resource policy.</summary>
    public Argon2Kdf(byte[] salt, int parallelism, int memoryKib, int iterations, Argon2Type type, uint version, KdbxResourceLimits limits)
    {
        ArgumentNullException.ThrowIfNull(limits);
        limits = limits.Snapshot();
        ArgumentNullException.ThrowIfNull(salt);
        if (salt.Length is < 8 or > 1024)
            throw new ArgumentOutOfRangeException(nameof(salt));
        if (parallelism < 1 || parallelism > limits.MaxArgon2Parallelism)
            throw new ArgumentOutOfRangeException(nameof(parallelism));
        if (memoryKib < 8L * parallelism || memoryKib > limits.MaxArgon2MemoryKib)
            throw new ArgumentOutOfRangeException(nameof(memoryKib));
        // Independent limits plus a work budget: keep the previous worst-case
        // memory-times-iterations bound while accepting low-memory, high-pass vaults.
        if (iterations < 1 || iterations > limits.MaxArgon2Iterations || (long)memoryKib * iterations > limits.MaxArgon2Work)
            throw new ArgumentOutOfRangeException(nameof(iterations));
        if (type is not (Argon2Type.D or Argon2Type.Id))
            throw new ArgumentOutOfRangeException(nameof(type));
        if (version is not (0x10 or 0x13)) throw new ArgumentOutOfRangeException(nameof(version));
        Version = version;
        _salt = salt.ToArray();
        Parallelism = parallelism;
        MemoryKib = memoryKib;
        Iterations = iterations;
        Type = type;
    }

    /// <inheritdoc/>
    public byte[] Transform(byte[] rawKey) => Transform(rawKey, CancellationToken.None);

    /// <summary>Transforms the key with cancellable admission. An active Argon2 computation finishes before cancellation is returned.</summary>
    public byte[] Transform(byte[] rawKey, CancellationToken ct)
    {
        using var lease = ResourceAdmission.EnterKdf(this, ct);
        ct.ThrowIfCancellationRequested();
        byte[] result = TransformCore(rawKey);
        if (!ct.IsCancellationRequested) return result;
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(result);
        throw new OperationCanceledException(ct);
    }

    internal byte[] TransformCore(byte[] rawKey)
    {
        ArgumentNullException.ThrowIfNull(rawKey);
        int bcType = Type == Argon2Type.Id
            ? Argon2Parameters.Argon2id
            : Argon2Parameters.Argon2d;

        var parameters = new Argon2Parameters.Builder(bcType)
            .WithSalt(Salt)
            .WithParallelism(Parallelism)
            .WithMemoryAsKB(MemoryKib)
            .WithIterations(Iterations)
            .WithVersion((int)Version)
            .Build();

        // Bouncy Castle's parameterless generator processes lanes serially.
        // Use its own synchronized parallel implementation only for substantial work.
        // An explicit scheduler avoids inheriting a UI or limited-concurrency caller scheduler.
        // The existing KDF lease remains held until every lane has finished.
        var gen = Parallelism > 1 && MemoryKib >= 16 * 1024 && Environment.ProcessorCount > 1
            ? new Argon2BytesGenerator(new TaskFactory(CancellationToken.None,
                TaskCreationOptions.DenyChildAttach, TaskContinuationOptions.None, TaskScheduler.Default))
            : new Argon2BytesGenerator();
        gen.Init(parameters);

        byte[] result = new byte[32];
        try { gen.GenerateBytes(rawKey, result); return result; }
        catch { System.Security.Cryptography.CryptographicOperations.ZeroMemory(result); throw; }
    }

    internal VariantMap Parameters() => new(new Dictionary<string, object>
    {
        ["$UUID"] = GuidRfc4122.ToBytes(Type == Argon2Type.Id ? Argon2idUuid : Argon2dUuid),
        ["S"] = Salt,
        ["P"] = (uint)Parallelism,
        ["M"] = (ulong)(MemoryKib * 1024L), // stored as bytes in KDBX
        ["I"] = (ulong)Iterations,
        ["V"] = Version,
    });
}
