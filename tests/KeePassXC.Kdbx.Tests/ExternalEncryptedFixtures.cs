using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

// Keep the high-cost external fixtures away from the ordinary collections.
// Otherwise a fixture monopolizes the shared production KDF slot and the elapsed
// times of unrelated functional cases mostly measure time spent waiting for it.
[CollectionDefinition("External encrypted fixtures", DisableParallelization = true)]
public sealed class ExternalEncryptedFixtureCollection : ICollectionFixture<ExternalEncryptedFixtures> { }

public sealed class ExternalEncryptedFixtures : IDisposable
{
    private readonly Lazy<KdbxDatabase> _v3 = new(() =>
        KdbxDatabase.Open(Helpers.Rsc("SimplePasswordV3_ChaCha20.kdbx"), "password123"));
    private readonly Lazy<KdbxDatabase> _v4 = new(() =>
        KdbxDatabase.Open(Helpers.Rsc("SimplePasswordV4.kdbx"), "password123"));

    // Only the read-only assertions in RealFileTests and XmlLayerTests share these
    // models. Tests that mutate a database or expect a read failure open their own.
    internal KdbxDatabase V3 => _v3.Value;
    internal KdbxDatabase V4 => _v4.Value;

    public void Dispose()
    {
        try { if (_v3.IsValueCreated) _v3.Value.Dispose(); }
        finally { if (_v4.IsValueCreated) _v4.Value.Dispose(); }
    }
}
