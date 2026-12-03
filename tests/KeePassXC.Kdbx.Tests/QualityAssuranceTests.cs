using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

// Keep the measurements and fault tests isolated from unrelated test collections.
[Collection("Resource admission")]
public sealed class QualityAssuranceTests
{
    private static bool Full => Environment.GetEnvironmentVariable("KDBX_QA_FULL") == "1";
    private static int Cases => Full ? 2048 : 128;
    private static KdbxDatabase Create(CipherAlgorithm cipher = CipherAlgorithm.ChaCha20, KdbxFormat format = KdbxFormat.Kdbx4, bool compress = true) =>
        KdbxDatabase.Create("qa-password", new KdbxSettings { Cipher = cipher, Format = format, IsCompressed = compress, Kdf = new AesKdf(new byte[32], 32) });

    private static bool IsParserRejection(Exception error) => error is InvalidDataException or EndOfStreamException or FormatException or NotSupportedException or XmlException or DecoderFallbackException;

    [Fact]
    public void VariantDictionaryTruncationsAndMutations()
    {
        byte[] valid = new VariantMap(new Dictionary<string, object> { ["u"] = 5u, ["l"] = 9UL, ["s"] = "abc", ["b"] = true, ["i"] = -3, ["j"] = -5L, ["a"] = new byte[32] }).Serialize();
        for (int length = 0; length < valid.Length; length++)
        {
            var error = Record.Exception(() => VariantMap.Read(valid[..length]));
            Assert.NotNull(error);
            Assert.True(IsParserRejection(error));
        }
        var random = new Random(424);
        for (int i = 0; i < Cases; i++)
        {
            byte[] data = valid.ToArray();
            data[random.Next(data.Length)] ^= (byte)random.Next(1, 256);
            try { _ = VariantMap.Read(data); }
            catch (Exception error) when (IsParserRejection(error)) { }
        }
        Assert.Equal(5u, VariantMap.Read(valid)["u"]);
    }

    [Theory]
    [InlineData(KdbxFormat.Kdbx3)]
    [InlineData(KdbxFormat.Kdbx4)]
    public void OuterHeaderMutationCorpus(KdbxFormat format)
    {
        // Construct a fixed header independently of the random-seed writer.
        bool v4 = format == KdbxFormat.Kdbx4;
        using var output = new MemoryStream();
        using (var writer = new BinaryWriter(output, Encoding.UTF8, leaveOpen: true))
        {
            writer.Write(0x9AA2D903u);
            writer.Write(0xB54BFB67u);
            writer.Write((ushort)1);
            writer.Write((ushort)(v4 ? 4 : 3));
            Field(2, Convert.FromHexString("31C1F2E6BF714350BE5805216AFC5AFF"));
            Field(3, new byte[4]);
            Field(4, new byte[32]);
            if (v4)
            {
                Field(7, new byte[16]);
                Field(11, new VariantMap(new Dictionary<string, object>
                {
                    ["$UUID"] = Convert.FromHexString("C9D9F39A628A4460BF740D08C18A4FEA"),
                    ["S"] = new byte[32], ["R"] = 32UL
                }).Serialize());
            }
            else
            {
                Field(5, new byte[32]);
                Field(6, [32, 0, 0, 0, 0, 0, 0, 0]);
                Field(7, new byte[16]);
                Field(8, new byte[32]);
                Field(9, new byte[32]);
                Field(10, [2, 0, 0, 0]);
            }
            Field(0, [13, 10, 13, 10]);
            void Field(byte id, byte[] value)
            {
                writer.Write(id);
                if (v4) writer.Write((uint)value.Length); else writer.Write((ushort)value.Length);
                writer.Write(value);
            }
        }
        byte[] data = output.ToArray();
        using var reader = new BinaryReader(new MemoryStream(data));
        Assert.Equal((ushort)(v4 ? 4 : 3), KdbxHeader.Read(reader).Version.Major);
        var random = new Random(425);
        for (int i = 0; i < Cases; i++)
        {
            byte[] mutated = data.ToArray();
            mutated[random.Next(mutated.Length)] ^= (byte)random.Next(1, 256);
            using var input = new BinaryReader(new MemoryStream(mutated));
            try { _ = KdbxHeader.Read(input); }
            catch (Exception error) when (IsParserRejection(error)) { }
        }
    }

    [Fact]
    public void InnerHeaderMutationCorpus()
    {
        using var output = new MemoryStream();
        using (var writer = new BinaryWriter(output, Encoding.UTF8, leaveOpen: true))
        {
            writer.Write((byte)1); writer.Write(4u); writer.Write(3u);
            writer.Write((byte)2); writer.Write(32u); writer.Write(new byte[32]);
            writer.Write((byte)3); writer.Write(4u); writer.Write(new byte[] { 1, 2, 3, 4 });
            writer.Write((byte)0); writer.Write(0u);
        }
        byte[] valid = output.ToArray();
        using var target = new KdbxDatabase();
        target.ResourceLimits.MaxBinaryBytes = 1024;
        var parser = new KdbxReader(target);
        var random = new Random(431);
        for (int i = 0; i < Cases; i++)
        {
            byte[] data = valid.ToArray();
            data[random.Next(data.Length)] ^= (byte)random.Next(1, 256);
            using var input = new BinaryReader(new MemoryStream(data));
            try
            {
                var result = parser.ReadInnerHeader(input);
                Assert.Contains(result.algo, new[] { ProtectedStreamAlgorithm.Salsa20, ProtectedStreamAlgorithm.ChaCha20 });
                CryptographicOperations.ZeroMemory(result.key);
                foreach (var binary in result.binaries) CryptographicOperations.ZeroMemory(binary.Data);
            }
            catch (Exception error) when (IsParserRejection(error)) { }
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void BlockMutationCorpusNeverAcceptsCorruption(bool authenticated)
    {
        byte[]? key = authenticated ? new byte[64] : null;
        var limits = new KdbxResourceLimits { MaxBlockBytes = 128 };
        byte[] plain = new byte[513];
        new Random(426).NextBytes(plain);
        using var output = new MemoryStream();
        using (var blocks = new BlockWriteStream(output, key, limits, default))
        {
            blocks.Write(plain);
            blocks.Complete();
        }
        byte[] valid = output.ToArray();
        var random = new Random(427);
        for (int i = 0; i < Cases; i++)
        {
            byte[] mutated = valid.ToArray();
            mutated[random.Next(mutated.Length)] ^= (byte)random.Next(1, 256);
            using var blocks = new BlockReadStream(new MemoryStream(mutated), key, limits, default);
            using var decoded = new MemoryStream();
            var error = Record.Exception(() => { blocks.CopyTo(decoded); blocks.RequireEnd(); });
            Assert.NotNull(error);
            Assert.True(IsParserRejection(error));
        }
    }

    [Fact]
    public void XmlMutationCorpus()
    {
        byte[] valid = "<KeePassFile><Meta/><Root><Group><Name>QA</Name></Group></Root></KeePassFile>"u8.ToArray();
        var random = new Random(428);
        for (int i = 0; i < Cases; i++)
        {
            byte[] mutated = valid.ToArray();
            mutated[random.Next(mutated.Length)] ^= (byte)random.Next(1, 256);
            using var target = new KdbxDatabase();
            using var input = new MemoryStream(mutated);
            var parser = new KdbxXmlReader(target, new ProtectedStream(ProtectedStreamAlgorithm.Salsa20, new byte[32]), true);
            try { parser.ReadFrom(input); }
            catch (Exception error) when (IsParserRejection(error)) { }
        }
    }

    [Fact]
    public void KeyFileRejectsIncorrectV2Hashes()
    {
        string dir = Directory.CreateTempSubdirectory("kdbx-qa-").FullName;
        try
        {
            string path = Path.Combine(dir, "sample.keyx");
            var random = new Random(429);
            byte[] key = new byte[32];
            for (int i = 0; i < Cases; i++)
            {
                random.NextBytes(key);
                byte[] hash = SHA256.HashData(key)[..4];
                hash[0] ^= 1;
                File.WriteAllText(path, $"<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash=\"{Convert.ToHexString(hash)}\">{Convert.ToHexString(key)}</Data></Key></KeyFile>");
                using var composite = new CompositeKey();
                Assert.Equal(KdbxErrorCode.Credential, Assert.Throws<KdbxException>(() => composite.AddKeyFile(path)).Code);
            }
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void ArbitraryBinaryKeyFileCorpus()
    {
        string dir = Directory.CreateTempSubdirectory("kdbx-qa-").FullName;
        try
        {
            string path = Path.Combine(dir, "random.keyx");
            var random = new Random(432);
            for (int i = 0; i < Cases; i++)
            {
                byte[] bytes = new byte[random.Next(1, 129)];
                random.NextBytes(bytes);
                bytes[0] = 0xFF; // neither valid XML nor an ASCII hex key
                File.WriteAllBytes(path, bytes);
                using var key = new CompositeKey();
                key.AddKeyFile(path);
                byte[] component = bytes.Length == 32 ? bytes : SHA256.HashData(bytes);
                Assert.Equal(SHA256.HashData(component), key.GetRawKey());
            }
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void KeyFileXmlDepthIsBounded()
    {
        string dir = Directory.CreateTempSubdirectory("kdbx-qa-").FullName;
        try
        {
            string path = Path.Combine(dir, "deep.keyx");
            File.WriteAllText(path, "<KeyFile>" + string.Concat(Enumerable.Repeat("<x>", 200)) +
                string.Concat(Enumerable.Repeat("</x>", 200)) + "</KeyFile>");
            using var key = new CompositeKey();
            Assert.Equal(KdbxErrorCode.ResourceLimit, Assert.Throws<KdbxException>(() => key.AddKeyFile(path)).Code);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void InvalidUtf8VariantValueIsClassifiedAsFormat()
    {
        byte[] valid = new VariantMap(new Dictionary<string, object> { ["s"] = "x" }).Serialize();
        valid[^2] = 0xFF;
        var error = Assert.Throws<DecoderFallbackException>(() => VariantMap.Read(valid));
        Assert.True(KdbxFailure.TryClassify(error, out var code));
        Assert.Equal(KdbxErrorCode.Format, code);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(40)]
    [InlineData(300)]
    public void InjectedStreamWriteFailureIsNotSuccess(int offset)
    {
        using var db = Create(compress: false);
        db.RootGroup.AddEntry(new Entry { Title = "QA", Notes = new string('X', 5000) });
        using var underlying = new MemoryStream();
        using var stream = new FaultStream(underlying, offset, true);
        Assert.ThrowsAny<IOException>(() => new KdbxWriter(db).WriteTo(stream));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(40)]
    [InlineData(300)]
    public void InjectedStreamReadFailureDoesNotInstallModel(int offset)
    {
        using var db = Create(compress: false);
        db.RootGroup.AddEntry(new Entry { Title = "QA", Notes = new string('X', 5000) });
        using var output = new MemoryStream();
        new KdbxWriter(db).WriteTo(output);
        output.Position = 0;
        using var input = new FaultStream(output, offset, false);
        using var key = new CompositeKey("qa-password");
        using var target = new KdbxDatabase(key);
        Assert.ThrowsAny<IOException>(() => new KdbxReader(target).ReadFrom(input));
        Assert.Throws<InvalidOperationException>(() => _ = target.RootGroup);
    }

    [Fact]
    public void DestinationConflictAtCommitPreservesOtherWritersFile()
    {
        string dir = Directory.CreateTempSubdirectory("kdbx-qa-").FullName;
        try
        {
            string path = Path.Combine(dir, "vault.kdbx");
            using var db = Create();
            db.Progress = (stage, _) => { if (stage == KdbxOperationStage.Commit) File.WriteAllText(path, "other writer"); };
            Assert.Equal(KdbxErrorCode.Conflict, Assert.Throws<KdbxException>(() => db.SaveAs(path)).Code);
            Assert.Equal("other writer", File.ReadAllText(path));
            Assert.Empty(Directory.GetFiles(dir, ".kdbx-*.tmp"));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void ReplacementFailurePreservesOriginalOrRejectsConflict()
    {
        // Windows FileShare denies replacement. Unix unlink/rename semantics differ.
        if (!OperatingSystem.IsWindows())
        {
            // On Unix validate the portable no-overwrite guarantee instead.
            DestinationConflictAtCommitPreservesOtherWritersFile();
            return;
        }
        string dir = Directory.CreateTempSubdirectory("kdbx-qa-").FullName;
        try
        {
            string path = Path.Combine(dir, "vault.kdbx");
            using var db = Create();
            db.SaveAs(path);
            byte[] original = File.ReadAllBytes(path);
            using (var locked = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                db.RootGroup.AddEntry(new Entry { Title = "not committed" });
                var error = Record.Exception(db.Save);
                Assert.True(error is IOException or UnauthorizedAccessException);
            }
            Assert.Equal(original, File.ReadAllBytes(path));
            Assert.Empty(Directory.GetFiles(dir, ".kdbx-*.tmp"));
            db.Save(); // no leaked admission lease or stale fingerprint
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void FailedWriteBeforeCommitPreservesTrackedFileAndReleasesResources()
    {
        string dir = Directory.CreateTempSubdirectory("kdbx-qa-").FullName;
        try
        {
            string path = Path.Combine(dir, "vault.kdbx");
            using var db = Create(compress: false);
            db.SaveAs(path);
            byte[] original = File.ReadAllBytes(path);
            db.RootGroup.AddEntry(new Entry { Title = "QA", Notes = new string('X', 100_000) });
            db.Progress = (stage, _) =>
            {
                if (stage == KdbxOperationStage.WriteFile) throw new IOException("Injected pre-commit write failure.");
            };
            Assert.Throws<IOException>(db.Save);
            Assert.Equal(original, File.ReadAllBytes(path));
            Assert.Empty(Directory.GetFiles(dir, ".kdbx-*.tmp"));
            db.Progress = null;
            db.Save();
            using var reopened = KdbxDatabase.Open(path, "qa-password");
            Assert.NotNull(reopened.FindEntry("QA"));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task CompetingOperationsAndDisposeRespectActiveSave()
    {
        string dir = Directory.CreateTempSubdirectory("kdbx-qa-").FullName;
        try
        {
            string path = Path.Combine(dir, "vault.kdbx");
            using var db = Create();
            using var reached = new ManualResetEventSlim();
            using var release = new ManualResetEventSlim();
            db.Progress = (stage, _) =>
            {
                if (stage != KdbxOperationStage.Commit) return;
                reached.Set();
                if (!release.Wait(TimeSpan.FromSeconds(30))) throw new TimeoutException("QA commit barrier timed out.");
            };
            Task saving = db.SaveAsAsync(path);
            Task<Exception?>? disposing = null;
            try
            {
                Assert.True(reached.Wait(TimeSpan.FromSeconds(15)));
                Assert.Equal(KdbxErrorCode.Conflict, Assert.Throws<KdbxException>(() => db.SaveAs(path)).Code);
                Assert.False(File.Exists(path));
                // Disposal must reject active work without waiting for the commit barrier.
                disposing = Task.Run<Exception?>(() => Record.Exception(db.Dispose));
                var error = await disposing.WaitAsync(TimeSpan.FromSeconds(10));
                Assert.Equal(KdbxErrorCode.Conflict, Assert.IsType<KdbxException>(error).Code);
                Assert.False(File.Exists(path));
            }
            finally
            {
                release.Set();
                await saving;
                if (disposing is not null) await disposing;
            }
            Assert.True(File.Exists(path));
            Assert.NotNull(db.RootGroup);
            db.Dispose();
            db.Dispose();
            Assert.Throws<ObjectDisposedException>(() => _ = db.RootGroup);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void RepeatedManyEntryRoundTrips()
    {
        string dir = Directory.CreateTempSubdirectory("kdbx-qa-").FullName;
        try
        {
            string path = Path.Combine(dir, "many.kdbx");
            int count = Full ? 5000 : 100;
            using var db = Create();
            for (int i = 0; i < count; i++)
                db.RootGroup.AddEntry(new Entry { Title = $"QA-{i}", UserName = "synthetic", Password = $"public-test-{i}" });
            db.SaveAs(path);
            for (int cycle = 0; cycle < (Full ? 5 : 2); cycle++)
            {
                using var opened = KdbxDatabase.Open(path, "qa-password");
                Assert.Equal(count, opened.RootGroup.Entries.Count);
                Assert.Equal($"public-test-{count - 1}", opened.RootGroup.Entries[count - 1].Password);
                opened.Metadata.Description = $"QA cycle {cycle}";
                opened.Save();
            }
        }
        finally { Directory.Delete(dir, true); }
    }

    [Theory]
    [InlineData(CipherAlgorithm.Aes256Cbc, KdbxFormat.Kdbx3, true)]
    [InlineData(CipherAlgorithm.ChaCha20, KdbxFormat.Kdbx4, false)]
    [InlineData(CipherAlgorithm.Twofish256Cbc, KdbxFormat.Kdbx4, true)]
    public void RepeatedRoundTripAndMeasurements(CipherAlgorithm cipher, KdbxFormat format, bool compress)
    {
        string dir = Directory.CreateTempSubdirectory("kdbx-qa-").FullName;
        try
        {
            string path = Path.Combine(dir, "vault.kdbx");
            string? results = Environment.GetEnvironmentVariable("KDBX_QA_RESULTS");
            var report = new StringBuilder("cipher,format,compressed,attachment_bytes,iteration,file_bytes,save_ms,open_ms,thread_allocated_bytes,working_set_bytes,process_peak_working_set_bytes,total_allocated_bytes,gc0,gc1,gc2,heap_after_last_gc_bytes,loh_after_last_gc_bytes\n");
            foreach (int size in Full ? (format == KdbxFormat.Kdbx3 ? new[] { 1, 16 } : new[] { 1, 16, 64 }) : new[] { 1 })
            {
                byte[] attachment = new byte[size * 1024 * 1024];
                new Random(430).NextBytes(attachment);
                for (int i = 0; i < (Full ? 3 : 2); i++)
                {
                    using var db = Create(cipher, format, compress);
                    var entry = new Entry { Title = "QA", Password = "synthetic" };
                    entry.Binaries.Add(new EntryBinary { Name = "qa.bin", Data = attachment });
                    db.RootGroup.AddEntry(entry);
                    long allBefore = GC.GetTotalAllocatedBytes(precise: true);
                    int gc0 = GC.CollectionCount(0), gc1 = GC.CollectionCount(1), gc2 = GC.CollectionCount(2);
                    long before = GC.GetAllocatedBytesForCurrentThread();
                    var timer = Stopwatch.StartNew();
                    db.SaveAs(path);
                    double save = timer.Elapsed.TotalMilliseconds;
                    timer.Restart();
                    using var read = KdbxDatabase.Open(path, "qa-password");
                    double open = timer.Elapsed.TotalMilliseconds;
                    long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
                    long allAllocated = GC.GetTotalAllocatedBytes(precise: true) - allBefore;
                    var memory = GC.GetGCMemoryInfo();
                    long loh = memory.GenerationInfo.Length > 3 ? memory.GenerationInfo[3].SizeAfterBytes : 0;
                    int collections0 = GC.CollectionCount(0) - gc0, collections1 = GC.CollectionCount(1) - gc1, collections2 = GC.CollectionCount(2) - gc2;
                    Assert.Equal(attachment, read.RootGroup.Entries.Single().Binaries.Single().Data);
                    using var process = Process.GetCurrentProcess();
                    report.AppendLine(FormattableString.Invariant($"{cipher},{format},{compress},{attachment.Length},{i},{new FileInfo(path).Length},{save:F3},{open:F3},{allocated},{process.WorkingSet64},{process.PeakWorkingSet64},{allAllocated},{collections0},{collections1},{collections2},{memory.HeapSizeBytes},{loh}"));
                    File.Delete(path);
                }
            }
            if (!string.IsNullOrWhiteSpace(results))
                File.WriteAllText(Path.Combine(results, $"benchmark-{cipher}-{format}.csv"), report.ToString());
        }
        finally { Directory.Delete(dir, true); }
    }

    private sealed class FaultStream(Stream inner, int failAt, bool writing) : Stream
    {
        public override bool CanRead => !writing;
        public override bool CanWrite => writing;
        public override bool CanSeek => inner.CanSeek;
        public override long Length => inner.Length;
        public override long Position { get => inner.Position; set => inner.Position = value; }
        public override void Flush() => inner.Flush();
        public override long Seek(long offset, SeekOrigin origin) => inner.Seek(offset, origin);
        public override void SetLength(long value) => inner.SetLength(value);
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        public override int Read(Span<byte> buffer)
        {
            if (buffer.IsEmpty) return 0;
            if (Position >= failAt) throw new IOException("Injected QA read failure.");
            return inner.Read(buffer[..(int)Math.Min(buffer.Length, failAt - Position)]);
        }
        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (buffer.Length > failAt - Position) throw new IOException("Injected QA write failure.");
            inner.Write(buffer);
        }
    }
}
