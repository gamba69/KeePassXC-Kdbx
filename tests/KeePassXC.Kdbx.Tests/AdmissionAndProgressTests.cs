using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

// Global policy changes must never race other test collections.
[CollectionDefinition("Resource admission", DisableParallelization = true)]
public sealed class AdmissionCollection { }

[Collection("Resource admission")]
public sealed class AdmissionAndProgressTests
{
    private static void RestoreDefaults() => KdbxConcurrency.Configure(2, 1, 1024 * 1024, 32);

    [Fact]
    public void DirectArgon2RespectsSharedMemoryBudget()
    {
        KdbxConcurrency.Configure(2, 1, 64, 0);
        try
        {
            var kdf = new Argon2Kdf(new byte[16], 1, 128, 1);
            Assert.Equal(KdbxErrorCode.ResourceLimit, Assert.Throws<KdbxException>(() => kdf.Transform(new byte[32])).Code);
            Assert.Equal(32, new Argon2Kdf(new byte[16], 1, 64, 1).Transform(new byte[32]).Length);
        }
        finally { RestoreDefaults(); }
    }

    [Fact]
    public void DirectKdfCannotBypassBusySlot()
    {
        KdbxConcurrency.Configure(2, 1, 1024, 0);
        try
        {
            using (ResourceAdmission.EnterKdf(new AesKdf(new byte[32], 1), default))
            {
                Exception? error = null;
                var thread = new Thread(() =>
                {
                    try { new AesKdf(new byte[32], 1).Transform(new byte[32]); }
                    catch (Exception ex) { error = ex; }
                });
                thread.Start();
                Assert.True(thread.Join(TimeSpan.FromSeconds(10)));
                Assert.Equal(KdbxErrorCode.ResourceLimit, Assert.IsType<KdbxException>(error).Code);
            }
            Assert.Equal(32, new AesKdf(new byte[32], 1).Transform(new byte[32]).Length);
        }
        finally { RestoreDefaults(); }
    }

    [Fact]
    public void ConfigurationIsRejectedWhileActiveAndRecursiveKdfFails()
    {
        using var lease = ResourceAdmission.EnterKdf(new AesKdf(new byte[32], 1), default);
        Assert.Equal(KdbxErrorCode.Conflict, Assert.Throws<KdbxException>(() => KdbxConcurrency.Configure(1, 1, 1024, 0)).Code);
        Assert.Equal(KdbxErrorCode.Conflict, Assert.Throws<KdbxException>(() => new AesKdf(new byte[32], 1).Transform(new byte[32])).Code);
    }

    [Fact]
    public void DirectCancellationIsObserved()
    {
        var ct = new CancellationToken(true);
        Assert.ThrowsAny<OperationCanceledException>(() => new AesKdf(new byte[32], 1).Transform(new byte[32], ct));
        Assert.ThrowsAny<OperationCanceledException>(() => new Argon2Kdf(new byte[16], 1, 32, 1).Transform(new byte[32], ct));
    }

    [Fact]
    public void SharedMemoryBudgetCountsSimultaneousReservations()
    {
        KdbxConcurrency.Configure(2, 2, 128, 0);
        try
        {
            using var lease = ResourceAdmission.EnterKdf(new Argon2Kdf(new byte[16], 1, 96, 1), default);
            Exception? error = null;
            var thread = new Thread(() =>
            {
                try { new Argon2Kdf(new byte[16], 1, 64, 1).Transform(new byte[32]); }
                catch (Exception ex) { error = ex; }
            });
            thread.Start();
            Assert.True(thread.Join(TimeSpan.FromSeconds(10)));
            Assert.Equal(KdbxErrorCode.ResourceLimit, Assert.IsType<KdbxException>(error).Code);
        }
        finally { RestoreDefaults(); }
    }

    [Fact]
    public void FileOperationQueueRejectsOverflowAndCancelledWaiterReleasesSlot()
    {
        KdbxConcurrency.Configure(1, 1, 1024, 0);
        try
        {
            using (ResourceAdmission.EnterOperation(default))
            {
                Exception? error = null;
                var thread = new Thread(() =>
                {
                    try { using var other = ResourceAdmission.EnterOperation(default); }
                    catch (Exception ex) { error = ex; }
                });
                thread.Start();
                Assert.True(thread.Join(TimeSpan.FromSeconds(10)));
                Assert.Equal(KdbxErrorCode.ResourceLimit, Assert.IsType<KdbxException>(error).Code);
            }
            KdbxConcurrency.Configure(1, 1, 1024, 1);
            using (ResourceAdmission.EnterOperation(default))
            {
                using var cts = new CancellationTokenSource();
                Exception? error = null;
                using var started = new ManualResetEventSlim();
                var thread = new Thread(() =>
                {
                    started.Set();
                    try { using var other = ResourceAdmission.EnterOperation(cts.Token); }
                    catch (Exception ex) { error = ex; }
                });
                thread.Start();
                Assert.True(started.Wait(TimeSpan.FromSeconds(10)));
                cts.Cancel();
                Assert.True(thread.Join(TimeSpan.FromSeconds(10)));
                Assert.IsAssignableFrom<OperationCanceledException>(error);
            }
            using var final = ResourceAdmission.EnterOperation(default);
        }
        finally { RestoreDefaults(); }
    }

    [Fact]
    public void CallbackCannotStartAnotherDatabaseOperationOnSameThread()
    {
        string directory = Directory.CreateTempSubdirectory("kdbx-admission-").FullName;
        try
        {
            using var first = KdbxDatabase.Create("123", new KdbxSettings { Kdf = new AesKdf(new byte[32], 1) });
            using var second = KdbxDatabase.Create("123", new KdbxSettings { Kdf = new AesKdf(new byte[32], 1) });
            string other = Path.Combine(directory, "other.kdbx");
            first.DetailedProgress = update =>
            {
                if (update.Stage == KdbxOperationStage.Started)
                    Assert.Equal(KdbxErrorCode.Conflict, Assert.Throws<KdbxException>(() => second.SaveAs(other)).Code);
            };
            first.SaveAs(Path.Combine(directory, "first.kdbx"));
            Assert.False(File.Exists(other));
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public void DetailedProgressReportsTerminalSuccessAndKnownInputLength()
    {
        string directory = Directory.CreateTempSubdirectory("kdbx-admission-").FullName;
        try
        {
            string path = Path.Combine(directory, "vault.kdbx");
            using var db = KdbxDatabase.Create("123", new KdbxSettings { Kdf = new AesKdf(new byte[32], 1) });
            var events = new List<KdbxOperationProgress>();
            db.DetailedProgress = update =>
            {
                events.Add(update);
                if (update.Stage == KdbxOperationStage.Completed) throw new InvalidOperationException("Synthetic observer failure.");
            };
            db.SaveAs(path);
            Assert.Equal(KdbxOperationStage.Started, events[0].Stage);
            Assert.Equal(KdbxOperationStage.Completed, events[^1].Stage);
            Assert.All(events, e => Assert.Equal(events[0].OperationId, e.OperationId));
            Assert.True(File.Exists(path));
            Guid firstId = events[0].OperationId;
            events.Clear();
            db.Open();
            Assert.NotEqual(firstId, events[0].OperationId);
            Assert.Contains(events, e => e.Stage == KdbxOperationStage.VerifySource && e.TotalBytes == new FileInfo(path).Length && e.BytesProcessed == e.TotalBytes);
            Assert.Equal(KdbxOperationStage.Completed, events[^1].Stage);
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public async Task DetailedProgressReportsCancellationAndFailure()
    {
        string directory = Directory.CreateTempSubdirectory("kdbx-admission-").FullName;
        try
        {
            string path = Path.Combine(directory, "vault.kdbx");
            using var db = KdbxDatabase.Create("123", new KdbxSettings { Kdf = new AesKdf(new byte[32], 1) });
            var events = new List<KdbxOperationProgress>();
            db.DetailedProgress = events.Add;
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => db.SaveAsAsync(path, new CancellationToken(true)));
            Assert.Equal(KdbxOperationStage.Cancelled, events[^1].Stage);
            Assert.False(File.Exists(path));
            events.Clear();
            File.WriteAllText(path, "synthetic existing file");
            Assert.Throws<KdbxException>(() => db.SaveAs(path));
            Assert.Equal(KdbxOperationStage.Failed, events[^1].Stage);
            Assert.Equal<KdbxErrorCode?>(KdbxErrorCode.Conflict, events[^1].ErrorCode);
            Assert.Equal("synthetic existing file", File.ReadAllText(path));
        }
        finally { Directory.Delete(directory, recursive: true); }
    }
}
