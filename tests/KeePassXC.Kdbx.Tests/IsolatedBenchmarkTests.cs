using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

[Collection("Resource admission")]
public sealed class IsolatedBenchmarkTests
{
    // One case per test host when invoked by scripts/benchmark.ps1. Ordinary
    // validation also executes a small smoke case; no time-based assertions.
    [Fact]
    public void MeasureSelectedCase()
    {
        string? output = Environment.GetEnvironmentVariable("KDBX_BENCHMARK_OUTPUT");
        int major = int.Parse(Environment.GetEnvironmentVariable("KDBX_BENCHMARK_MAJOR") ?? "4", System.Globalization.CultureInfo.InvariantCulture);
        int minor = int.Parse(Environment.GetEnvironmentVariable("KDBX_BENCHMARK_MINOR") ?? "1", System.Globalization.CultureInfo.InvariantCulture);
        int mib = int.Parse(Environment.GetEnvironmentVariable("KDBX_BENCHMARK_MIB") ?? "1", System.Globalization.CultureInfo.InvariantCulture);
        var cipher = Enum.Parse<CipherAlgorithm>(Environment.GetEnvironmentVariable("KDBX_BENCHMARK_CIPHER") ?? "ChaCha20");
        bool compress = bool.Parse(Environment.GetEnvironmentVariable("KDBX_BENCHMARK_COMPRESS") ?? "false");
        Assert.True((major == 3 && minor == 1 && mib is 1 or 16) || (major == 4 && minor is 0 or 1 && mib is 1 or 16 or 64));
        byte[] data = new byte[mib * 1024 * 1024];
        new Random(430).NextBytes(data);
        string dir = Directory.CreateTempSubdirectory("kdbx-benchmark-").FullName;
        try
        {
            string path = Path.Combine(dir, "vault.kdbx");
            using var db = KdbxDatabase.Create("synthetic-benchmark", new KdbxSettings
            {
                Format = major == 3 ? KdbxFormat.Kdbx3 : KdbxFormat.Kdbx4,
                SaveVersionMode = KdbxSaveVersionMode.Explicit,
                TargetVersion = new KdbxVersion((ushort)major, (ushort)minor),
                Cipher = cipher, IsCompressed = compress, Kdf = new AesKdf(new byte[32], 32)
            });
            var entry = new Entry { Title = "benchmark", Password = "synthetic" };
            entry.Binaries.Add(new EntryBinary { Name = "sample", Data = data });
            db.RootGroup.AddEntry(entry);
            // Independent component measurements are not additive pipeline timings.
            double kdf = Time(() => CryptographicOperations.ZeroMemory(db.Settings.Kdf.Transform(new byte[32])));
            double argon = Time(() => CryptographicOperations.ZeroMemory(new Argon2Kdf(new byte[32], 2, 16 * 1024, 2).Transform(new byte[32])));
            double encryption = Time(() =>
            {
                var engine = new SymmetricCipher(cipher, new byte[cipher == CipherAlgorithm.Aes128Cbc ? 16 : 32], new byte[ProtectedStream.GetIvSize(cipher)]);
                using var target = engine.CreateEncryptingStream(new LeaveOpenWriteStream(Stream.Null));
                target.Write(data);
            });
            double gzip = Time(() =>
            {
                using var target = new GZipStream(Stream.Null, CompressionMode.Compress, leaveOpen: true);
                target.Write(data);
            });
            double xml = Time(() => new KdbxXmlWriter(db, new ProtectedStream(ProtectedStreamAlgorithm.Salsa20, new byte[32]), major == 4).WriteTo(Stream.Null));
            double file = Time(() =>
            {
                string raw = Path.Combine(dir, "synthetic.bin");
                File.WriteAllBytes(raw, data);
                using (var stream = File.OpenRead(raw))
                    BoundedInput.Copy(stream, Stream.Null, data.Length);
                File.Delete(raw);
            });
            // Warm the actual save/open path without including it in the sample.
            db.SaveAs(path);
            using (var warm = KdbxDatabase.Open(path, "synthetic-benchmark")) Assert.Equal(data, warm.RootGroup.Entries.Single().Binaries.Single().Data);
            long threadBefore = GC.GetAllocatedBytesForCurrentThread(), allBefore = GC.GetTotalAllocatedBytes(true);
            int gc0 = GC.CollectionCount(0), gc1 = GC.CollectionCount(1), gc2 = GC.CollectionCount(2);
            double save = Time(db.Save);
            using var opened = new KdbxDatabase(path, "synthetic-benchmark");
            double open = Time(opened.Open);
            long thread = GC.GetAllocatedBytesForCurrentThread() - threadBefore, all = GC.GetTotalAllocatedBytes(true) - allBefore;
            var memory = GC.GetGCMemoryInfo();
            long loh = memory.GenerationInfo.Length > 3 ? memory.GenerationInfo[3].SizeAfterBytes : 0;
            using var process = Process.GetCurrentProcess();
            string row = FormattableString.Invariant($"{major}.{minor},{cipher},{compress},{mib},{new FileInfo(path).Length},{save:F3},{open:F3},{kdf:F3},{argon:F3},{encryption:F3},{gzip:F3},{xml:F3},{file:F3},{thread},{all},{GC.CollectionCount(0)-gc0},{GC.CollectionCount(1)-gc1},{GC.CollectionCount(2)-gc2},{memory.HeapSizeBytes},{loh},{process.WorkingSet64},{process.PeakWorkingSet64}");
            Assert.Equal(data, opened.RootGroup.Entries.Single().Binaries.Single().Data);
            if (!string.IsNullOrWhiteSpace(output)) File.WriteAllText(output, "version,cipher,compressed,mib,file_bytes,save_ms,open_ms,aes_kdf_ms,argon2id_ms,cipher_write_ms,gzip_write_ms,xml_write_ms,raw_file_roundtrip_ms,thread_allocated_bytes,total_allocated_bytes,gc0,gc1,gc2,heap_after_last_gc_bytes,loh_after_last_gc_bytes,working_set_bytes,process_peak_working_set_bytes\n" + row + "\n");
        }
        finally { Directory.Delete(dir, true); }
    }

    private static double Time(Action action)
    {
        var watch = Stopwatch.StartNew();
        action();
        return watch.Elapsed.TotalMilliseconds;
    }
}
