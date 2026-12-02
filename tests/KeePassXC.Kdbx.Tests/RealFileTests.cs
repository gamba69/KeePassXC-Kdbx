using System.Collections.Generic;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

[Collection("External encrypted fixtures")]
public class RealFileTests(ExternalEncryptedFixtures fixtures)
{

    // ── KDBX 4.x ─────────────────────────────────────────────────────────────

    [Fact]
    public void Read_SimplePasswordV4_ParsesXml()
    {
        var db = fixtures.V4;

        Assert.NotNull(db.Metadata);
        Assert.NotNull(db.RootGroup);
        var kdf = Assert.IsType<Argon2Kdf>(db.Settings.Kdf);
        Assert.Equal(135, kdf.Iterations);
        Assert.Equal(65536, kdf.MemoryKib);
        Assert.Equal(10, kdf.Parallelism);
    }

    [Fact]
    public void Read_SimplePasswordV4_ContainsEntries()
    {
        var db = fixtures.V4;

        var entries = new List<Entry>();
        Helpers.CollectEntries(db.RootGroup, entries);
        Assert.NotEmpty(entries);
    }

    [Fact]
    public void Read_SimplePasswordV4_ProtectedFieldsDecrypt()
    {
        var db = fixtures.V4;

        var entries = new List<Entry>();
        Helpers.CollectEntries(db.RootGroup, entries);
        Assert.Contains(entries, e => !string.IsNullOrEmpty(e.Password));
    }

    [Fact]
    public void Read_WrongPassword_Throws()
    {
        Assert.ThrowsAny<System.Exception>(() =>
            KdbxDatabase.Open(Helpers.Rsc("SimplePasswordV4.kdbx"), "wrong_password"));
    }

    // ── KDBX 3.x ─────────────────────────────────────────────────────────────

    [Fact]
    public void Read_SimplePasswordV3_ChaCha20_ParsesXml()
    {
        var db = fixtures.V3;

        Assert.NotNull(db.Metadata);
        Assert.NotNull(db.RootGroup);
        Assert.Equal(69_767_440UL, Assert.IsType<AesKdf>(db.Settings.Kdf).Rounds);
    }

    [Fact]
    public void Read_SimplePasswordV3_ChaCha20_ContainsEntries()
    {
        var db = fixtures.V3;

        var entries = new List<Entry>();
        Helpers.CollectEntries(db.RootGroup, entries);
        Assert.NotEmpty(entries);
    }

    [Fact]
    public void Read_SimplePasswordV3_ChaCha20_ProtectedFieldsDecrypt()
    {
        var db = fixtures.V3;

        var entries = new List<Entry>();
        Helpers.CollectEntries(db.RootGroup, entries);
        Assert.Contains(entries, e => !string.IsNullOrEmpty(e.Password));
    }
}
