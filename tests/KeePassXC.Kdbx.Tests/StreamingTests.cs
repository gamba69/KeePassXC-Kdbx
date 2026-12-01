using System.Security.Cryptography;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

public sealed class StreamingTests
{
    private static KdbxDatabase Create(KdbxFormat format, CipherAlgorithm cipher, bool compress) =>
        KdbxDatabase.Create("123", new KdbxSettings
        {
            Format = format, Cipher = cipher, IsCompressed = compress,
            Kdf = new AesKdf(new byte[32], 10)
        });

    [Theory]
    [InlineData(KdbxFormat.Kdbx3, CipherAlgorithm.Aes256Cbc, false)]
    [InlineData(KdbxFormat.Kdbx3, CipherAlgorithm.ChaCha20, true)]
    [InlineData(KdbxFormat.Kdbx3, CipherAlgorithm.Twofish256Cbc, true)]
    [InlineData(KdbxFormat.Kdbx4, CipherAlgorithm.Aes256Cbc, true)]
    [InlineData(KdbxFormat.Kdbx4, CipherAlgorithm.ChaCha20, false)]
    [InlineData(KdbxFormat.Kdbx4, CipherAlgorithm.Twofish256Cbc, false)]
    public void MultiBlockRoundTrip(KdbxFormat format, CipherAlgorithm cipher, bool compress)
    {
        using var source = Create(format, cipher, compress);
        source.ResourceLimits.MaxBlockBytes = 16384;
        byte[] data = new byte[180_013];
        new Random(123).NextBytes(data);
        var entry = new Entry { Title = "Streaming", Password = "synthetic", Notes = new string('界', 2000) };
        entry.Binaries.Add(new EntryBinary { Name = "sample.bin", Data = data });
        source.RootGroup.AddEntry(entry);
        using var encoded = new MemoryStream();
        new KdbxWriter(source).WriteTo(encoded);
        encoded.Position = 0;
        using var key = new CompositeKey("123");
        using var restored = new KdbxDatabase(key);
        restored.ResourceLimits.MaxBlockBytes = 16384;
        new KdbxReader(restored).ReadFrom(encoded);
        var actual = Assert.Single(restored.RootGroup.Entries);
        Assert.Equal(entry.Password, actual.Password);
        Assert.Equal(entry.Notes, actual.Notes);
        Assert.Equal(data, Assert.Single(actual.Binaries).Data);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void BlockWriterRespectsSmallBlockSizeAndAuthenticatedTerminator(bool v4)
    {
        byte[]? key = v4 ? new byte[64] : null;
        var limits = new KdbxResourceLimits { MaxBlockBytes = 7, MaxBlocks = 4 };
        byte[] data = Enumerable.Range(0, 20).Select(i => (byte)i).ToArray();
        using var stream = new MemoryStream();
        using (var writer = new BlockWriteStream(stream, key, limits, default))
        {
            writer.Write(data.AsSpan(0, 3));
            writer.Write(data.AsSpan(3));
            writer.Complete();
        }
        byte[] encoded = stream.ToArray();
        Assert.Equal(20 + 4 * (v4 ? 36 : 40), encoded.Length);
        using var output = new MemoryStream();
        using var reader = new BlockReadStream(new MemoryStream(encoded), key, limits, default);
        reader.CopyTo(output);
        reader.RequireEnd();
        Assert.Equal(data, output.ToArray());
        encoded[^5] ^= 1; // terminator digest, not a data block
        using var bad = new BlockReadStream(new MemoryStream(encoded), key, limits, default);
        Assert.Throws<InvalidDataException>(() => bad.CopyTo(Stream.Null));
    }

    [Fact]
    public void BadHmacDoesNotExposeBlockBytes()
    {
        using var stream = new MemoryStream();
        var limits = new KdbxResourceLimits();
        using (var writer = new BlockWriteStream(stream, new byte[64], limits, default))
        {
            writer.Write(new byte[] { 1, 2, 3 });
            writer.Complete();
        }
        byte[] bytes = stream.ToArray();
        bytes[0] ^= 1;
        using var reader = new BlockReadStream(new MemoryStream(bytes), new byte[64], limits, default);
        byte[] destination = [9, 9, 9];
        Assert.Throws<InvalidDataException>(() => reader.Read(destination));
        Assert.Equal(new byte[] { 9, 9, 9 }, destination);
    }

    [Theory]
    [InlineData("payload")]
    [InlineData("characters")]
    [InlineData("nodes")]
    [InlineData("blocks")]
    [InlineData("file")]
    public void WriteLimitFailsWithoutPublishingFile(string limit)
    {
        string directory = Directory.CreateTempSubdirectory("kdbx-stream-").FullName;
        try
        {
            string path = Path.Combine(directory, "vault.kdbx");
            using var db = Create(KdbxFormat.Kdbx4, CipherAlgorithm.Aes256Cbc, false);
            db.RootGroup.AddEntry(new Entry { Notes = new string('x', 5000) });
            switch (limit)
            {
                case "payload": db.ResourceLimits.MaxPayloadBytes = 1024; break;
                case "characters": db.ResourceLimits.MaxXmlCharacters = 1024; break;
                case "nodes": db.ResourceLimits.MaxXmlNodes = 20; break;
                case "blocks": db.ResourceLimits.MaxBlocks = 1; break;
                case "file": db.ResourceLimits.MaxFileBytes = 1024; break;
            }
            Assert.Equal(KdbxErrorCode.ResourceLimit, Assert.Throws<KdbxException>(() => db.SaveAs(path)).Code);
            Assert.Empty(Directory.GetFiles(directory));
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public async Task CancellationFromPayloadProgressPreservesTrackedFile()
    {
        string directory = Directory.CreateTempSubdirectory("kdbx-progress-").FullName;
        try
        {
            string path = Path.Combine(directory, "vault.kdbx");
            using var db = Create(KdbxFormat.Kdbx4, CipherAlgorithm.ChaCha20, false);
            db.SaveAs(path);
            byte[] original = File.ReadAllBytes(path);
            db.RootGroup.AddEntry(new Entry { Notes = new string('x', 200000) });
            using var cts = new CancellationTokenSource();
            var stages = new List<KdbxOperationStage>();
            db.Progress = (stage, bytes) =>
            {
                stages.Add(stage);
                if (stage == KdbxOperationStage.WritePayload && bytes >= 65536) cts.Cancel();
            };
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => db.SaveAsync(cts.Token));
            Assert.Contains(KdbxOperationStage.DeriveKey, stages);
            Assert.Contains(KdbxOperationStage.WritePayload, stages);
            Assert.DoesNotContain(KdbxOperationStage.Commit, stages);
            Assert.Equal(original, File.ReadAllBytes(path));
            Assert.Single(Directory.GetFiles(directory));
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public async Task CancelledWaitingKdfNeverStartsAndSlotIsReleased()
    {
        using var key = new CompositeKey("123");
        using var blocker = new BlockingKdf();
        Task first = Task.Run(() => { using var result = DerivedKey.Derive(key, blocker); });
        try
        {
            await blocker.Started.Task.WaitAsync(TimeSpan.FromSeconds(90));
            using var cts = new CancellationTokenSource();
            var waiting = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            int ran = 0;
            Task second = Task.Run(() =>
            {
                using var derived = DerivedKey.Derive(key, new AesKdf(new byte[32], 1), cts.Token, (stage, _) =>
                {
                    if (stage == KdbxOperationStage.WaitForKdf) waiting.TrySetResult(true);
                    if (stage == KdbxOperationStage.DeriveKey) Interlocked.Increment(ref ran);
                });
            });
            try
            {
                await waiting.Task.WaitAsync(TimeSpan.FromSeconds(10));
                cts.Cancel();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => second);
                Assert.Equal(0, ran);
            }
            finally { cts.Cancel(); }
        }
        finally { blocker.Release.Set(); await first; }
        using var final = DerivedKey.Derive(key, new AesKdf(new byte[32], 1));
        Assert.Equal(32, final.GetRawKey().Length);
    }

    private sealed class BlockingKdf : IKdf, IDisposable
    {
        internal TaskCompletionSource<bool> Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal ManualResetEventSlim Release { get; } = new(false);
        public byte[] Transform(byte[] rawKey)
        {
            Started.TrySetResult(true);
            if (!Release.Wait(TimeSpan.FromSeconds(90))) throw new TimeoutException();
            return SHA256.HashData(rawKey);
        }
        public void Dispose() => Release.Dispose();
    }
}
