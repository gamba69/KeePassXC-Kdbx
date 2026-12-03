using System.Buffers.Binary;
using System.Diagnostics;
using System.Xml.Linq;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

[Collection("Resource admission")]
public sealed class IndexPerformanceTests
{
    private static KdbxDatabase Create(int major = 4) => KdbxDatabase.Create("synthetic", new KdbxSettings
    {
        Format = major == 3 ? KdbxFormat.Kdbx3 : KdbxFormat.Kdbx4,
        Kdf = new AesKdf(new byte[32], 16),
        Cipher = CipherAlgorithm.Aes256Cbc
    });

    private static ProtectedStream Cipher() => new(ProtectedStreamAlgorithm.Salsa20, new byte[32]);
    private static string Ref(Guid uuid) => "{REF:T@I:" + Convert.ToHexString(uuid.ToByteArray()) + "}";
    private static string Resolve(KdbxDatabase db, Entry source, Guid uuid)
    {
        source.Notes = Ref(uuid);
        return db.ResolveField(source, "Notes");
    }

    [Fact]
    public void UuidIndexTracksThreeWayCollisionAndSubtreeDetach()
    {
        using var db = Create();
        var source = new Entry();
        db.RootGroup.AddEntry(source);
        var group = new Group();
        var nested = new Group();
        group.AddGroup(nested);
        var first = new Entry { Title = "first" };
        var second = new Entry { Title = "second", Uuid = first.Uuid };
        var third = new Entry { Title = "third", Uuid = first.Uuid };
        Guid shared = first.Uuid;
        db.RootGroup.AddEntry(first);
        group.AddEntry(second);
        nested.AddEntry(third);
        Assert.Equal("first", Resolve(db, source, shared));
        db.RootGroup.AddGroup(group);
        Assert.Equal(Ref(shared), Resolve(db, source, shared));
        first.Uuid = Guid.NewGuid();
        Assert.Equal("first", Resolve(db, source, first.Uuid));
        Assert.Equal(Ref(shared), Resolve(db, source, shared));
        nested.RemoveEntry(third);
        Assert.Equal("second", Resolve(db, source, shared));
        second.Uuid = shared; // no-op setter must not duplicate membership
        Assert.Equal("second", Resolve(db, source, shared));
        db.RootGroup.RemoveGroup(group);
        Assert.Equal(Ref(shared), Resolve(db, source, shared));
        second.Uuid = Guid.NewGuid();
        db.RootGroup.AddGroup(group);
        Assert.Equal("second", Resolve(db, source, second.Uuid));
        Assert.Equal(Ref(shared), Resolve(db, source, shared));
        third.Uuid = second.Uuid;
        db.RootGroup.AddEntry(third);
        Assert.Equal(Ref(second.Uuid), Resolve(db, source, second.Uuid));
        third.Uuid = Guid.Empty;
        Assert.Equal("second", Resolve(db, source, second.Uuid));
        Assert.Equal(Ref(Guid.Empty), Resolve(db, source, Guid.Empty));
        db.RootGroup.RemoveEntry(third);
        Assert.Equal("second", Resolve(db, source, second.Uuid));
    }

    [Fact]
    public void UuidIndexIsRebuiltOnFailedAndSuccessfulReload()
    {
        string directory = Directory.CreateTempSubdirectory("kdbx-index-").FullName;
        try
        {
            string path = Path.Combine(directory, "vault.kdbx");
            using var db = Create();
            var original = new Entry { Title = "original" };
            var source = new Entry { Notes = Ref(original.Uuid) };
            db.RootGroup.AddEntry(original);
            db.RootGroup.AddEntry(source);
            db.SaveAs(path);
            byte[] wire = File.ReadAllBytes(path);
            Guid oldId = original.Uuid;
            original.Uuid = Guid.NewGuid();
            Guid changedId = original.Uuid;
            Assert.True(db.HasChanges);
            File.WriteAllBytes(path, [0]);
            Assert.Throws<KdbxException>(() => db.Open());
            Assert.Equal("original", Resolve(db, source, changedId));
            Assert.Equal(Ref(oldId), Resolve(db, source, oldId));
            File.WriteAllBytes(path, wire);
            db.Open();
            Assert.Null(original.Database);
            var reopened = db.RootGroup.Entries[0];
            var reopenedSource = db.RootGroup.Entries[1];
            Assert.Equal(oldId, reopened.Uuid);
            Assert.Equal("original", Resolve(db, reopenedSource, oldId));
            Assert.Equal(Ref(changedId), Resolve(db, reopenedSource, changedId));
            original.Uuid = oldId; // detached instance must not corrupt the new index
            Assert.Equal("original", Resolve(db, reopenedSource, oldId));
            db.Dispose();
            Assert.Null(reopened.Database);
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public void BinaryPoolPreservesSparsePinnedAddressesAndOrphanMultiplicity()
    {
        using var db = Create(3);
        var preserved = db.Preserved;
        preserved.PinnedBinaries.Add((false, [])); // hole at 0
        preserved.PinnedBinaries.Add((false, new byte[] { 1, 2 }));
        preserved.PinnedBinaries.Add((false, new byte[] { 1, 2 }));
        preserved.PinnedBinaryIds.UnionWith(new[] { 1, 2 });
        preserved.OrphanBinaries.Add((false, new byte[] { 1, 2 }));
        preserved.OrphanBinaries.Add((false, new byte[] { 1, 2 }));
        var entry = new Entry();
        entry.Binaries.Add(new EntryBinary { Name = "empty", Data = [] });
        entry.Binaries.Add(new EntryBinary { Name = "equal", Data = [1, 2] });
        entry.Binaries.Add(new EntryBinary { Name = "different", Data = [1, 3] });
        db.RootGroup.AddEntry(entry);
        var writer = new KdbxXmlWriter(db, Cipher(), false);
        Assert.Equal(7, writer.BinaryPool.Count);
        using var xml = new MemoryStream();
        writer.WriteTo(xml);
        xml.Position = 0;
        var tree = XElement.Load(xml);
        var refs = tree.Descendants("Entry").Single().Elements("Binary")
            .ToDictionary(x => x.Element("Key")!.Value, x => x.Element("Value")!.Attribute("Ref")!.Value);
        Assert.Equal("3", refs["empty"]);
        Assert.Equal("1", refs["equal"]);
        Assert.Equal("4", refs["different"]);
        Assert.DoesNotContain(tree.Descendants("Binaries").Single().Elements("Binary"), x => (string?)x.Attribute("ID") == "0");
        Assert.Equal(new byte[] { 1, 2 }, writer.BinaryPool[5].Data);
        Assert.Equal(new byte[] { 1, 2 }, writer.BinaryPool[6].Data);
        Assert.ThrowsAny<OperationCanceledException>(() => new KdbxXmlWriter(db, Cipher(), false, new CancellationToken(true)));
    }

    [Fact]
    public void BinaryPoolDoesNotMergeProtectionFlagsOrUnequalContents()
    {
        using var db = Create();
        var entry = new Entry();
        byte[] shared = [4, 5];
        entry.Binaries.Add(new EntryBinary { Name = "a", Data = shared });
        entry.Binaries.Add(new EntryBinary { Name = "b", Data = shared });
        entry.Binaries.Add(new EntryBinary { Name = "c", Data = shared.ToArray() });
        entry.Binaries.Add(new EntryBinary { Name = "d", Data = shared, IsProtected = true });
        entry.Binaries.Add(new EntryBinary { Name = "e", Data = [4, 6] });
        db.RootGroup.AddEntry(entry);
        var writer = new KdbxXmlWriter(db, Cipher(), true);
        Assert.Equal(3, writer.BinaryPool.Count);
        Assert.False(writer.BinaryPool[0].IsProtected);
        Assert.True(writer.BinaryPool[1].IsProtected);
        Assert.Equal(new byte[] { 4, 6 }, writer.BinaryPool[2].Data);
        using var output = new MemoryStream();
        writer.WriteTo(output);
        output.Position = 0;
        var refs = XElement.Load(output).Descendants("Binary").Select(x => x.Element("Value")!.Attribute("Ref")!.Value);
        Assert.Equal(new[] { "0", "0", "0", "1", "2" }, refs);
    }

    [Theory]
    [InlineData(256)]
    [InlineData(2048)]
    public void ManyEntriesAndAttachments(int count)
    {
        using var db = Create();
        var entries = new Entry[count];
        for (int i = 0; i < count; i++)
        {
            var entry = new Entry { Title = $"synthetic-{i}" };
            byte[] data = new byte[1024];
            BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(data.Length - 4), i);
            entry.Binaries.Add(new EntryBinary { Name = "one", Data = data });
            entry.Binaries.Add(new EntryBinary { Name = "two", Data = data.ToArray() });
            db.RootGroup.AddEntry(entry);
            entries[i] = entry;
        }
        for (int i = 0; i < count; i++) entries[i].Notes = Ref(entries[count - 1 - i].Uuid);
        var ps = Cipher();
        long before = GC.GetAllocatedBytesForCurrentThread();
        long start = Stopwatch.GetTimestamp();
        var writer = new KdbxXmlWriter(db, ps, true);
        double poolMs = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        long poolAllocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Equal(count, writer.BinaryPool.Count);
        for (int i = 0; i < count; i++)
            Assert.Equal(entries[i].Binaries[0].Data, writer.BinaryPool[i].Data);

        var resolved = new string[count];
        before = GC.GetAllocatedBytesForCurrentThread();
        start = Stopwatch.GetTimestamp();
        for (int i = 0; i < count; i++) resolved[i] = db.ResolveField(entries[i], "Notes");
        double lookupMs = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        long lookupAllocated = GC.GetAllocatedBytesForCurrentThread() - before;
        for (int i = 0; i < count; i++) Assert.Equal(entries[count - 1 - i].Title, resolved[i]);

        string? directory = Environment.GetEnvironmentVariable("KDBX_QA_RESULTS");
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
            File.WriteAllText(Path.Combine(directory, $"index-scaling-{count}.csv"),
                "entries,attachment_occurrences,pool_objects,pool_ms,pool_thread_allocated_bytes,uuid_lookup_ms,uuid_lookup_thread_allocated_bytes\n" +
                FormattableString.Invariant($"{count},{count * 2},{writer.BinaryPool.Count},{poolMs:F3},{poolAllocated},{lookupMs:F3},{lookupAllocated}\n"));
        }
    }
}
