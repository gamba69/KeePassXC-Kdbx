using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.IntegrationTests;

public sealed class OperationLifetimeTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("kdbx-lifetime-").FullName;

    private static KdbxDatabase Create() => KdbxDatabase.Create("test-password",
        new KdbxSettings { Kdf = new AesKdf(new byte[32], 1) });

    private string PathFor(string name) => Path.Combine(_directory, name + ".kdbx");

    [Fact]
    public async Task CompetingOperationAndDisposeFailWhileWorkerIsActive()
    {
        using var db = Create();
        using var release = new ManualResetEventSlim();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        db.DetailedProgress = update =>
        {
            if (update.Stage != KdbxOperationStage.Started) return;
            started.TrySetResult();
            if (!release.Wait(TimeSpan.FromSeconds(15))) throw new TimeoutException();
        };
        Task saving = db.SaveAsAsync(PathFor("first"));
        try
        {
            var conflict = await Assert.ThrowsAsync<KdbxException>(() => db.SaveAsAsync(PathFor("second")));
            Assert.Equal(KdbxErrorCode.Conflict, conflict.Code);
            await started.Task.WaitAsync(TimeSpan.FromSeconds(10));
            var disposing = Task.Run(() => Record.Exception(db.Dispose));
            var error = await disposing.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(KdbxErrorCode.Conflict, Assert.IsType<KdbxException>(error).Code);
        }
        finally
        {
            release.Set();
            await saving;
        }
        db.DetailedProgress = null;
        await db.SaveAsync();
        Assert.False(File.Exists(PathFor("second")));
        db.Dispose();
        db.Dispose();
    }

    [Fact]
    public async Task AsyncCallbackReentryFailsWithoutSchedulingAnotherOperation()
    {
        using var first = Create();
        using var second = Create();
        Task? nested = null;
        first.DetailedProgress = update =>
        {
            if (update.Stage != KdbxOperationStage.Started) return;
            nested = second.SaveAsAsync(PathFor("nested"));
            Assert.True(nested.IsCompleted);
        };
        await first.SaveAsAsync(PathFor("outer"));
        Assert.NotNull(nested);
        var error = await Assert.ThrowsAsync<KdbxException>(() => nested!);
        Assert.Equal(KdbxErrorCode.Conflict, error.Code);
        Assert.False(File.Exists(PathFor("nested")));
        await second.SaveAsAsync(PathFor("independent"));
    }

    [Fact]
    public async Task PreCancelledOperationsReleaseReservationAndReportTerminalState()
    {
        using var db = Create();
        var stages = new List<KdbxOperationStage>();
        db.DetailedProgress = update => stages.Add(update.Stage);
        var ct = new CancellationToken(true);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => db.SaveAsAsync(PathFor("cancelled"), ct));
        Assert.Equal(new[] { KdbxOperationStage.Started, KdbxOperationStage.Cancelled }, stages);
        stages.Clear();
        Assert.ThrowsAny<OperationCanceledException>(() => db.SaveAs(PathFor("cancelled"), ct));
        Assert.Equal(new[] { KdbxOperationStage.Started, KdbxOperationStage.Cancelled }, stages);
        Assert.False(File.Exists(PathFor("cancelled")));
        await db.SaveAsAsync(PathFor("retry"));
    }

    [Fact]
    public async Task OpenFactoriesCopyCallerKeyAndSupportCancellation()
    {
        string path = PathFor("factory");
        using (var db = Create()) db.SaveAs(path);
        using (var key = new CompositeKey("test-password"))
        {
            Task<KdbxDatabase> opening = KdbxDatabase.OpenWithKeyAsync(path, key);
            key.Dispose();
            using var opened = await opening;
            Assert.NotNull(opened.RootGroup);
        }
        using var syncKey = new CompositeKey("test-password");
        using var sync = KdbxDatabase.OpenWithKey(path, syncKey);
        using var passwordDb = KdbxDatabase.OpenWithPassword(path, "test-password");
        Assert.NotNull(passwordDb.RootGroup);
        using var asyncDb = await KdbxDatabase.OpenWithPasswordAsync(path, "test-password");
        Assert.NotNull(asyncDb.RootGroup);
        var ct = new CancellationToken(true);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => KdbxDatabase.OpenWithPasswordAsync(path, "test-password", ct: ct));
        Assert.ThrowsAny<OperationCanceledException>(() => KdbxDatabase.OpenWithPassword(path, "test-password", ct: ct));
        Assert.ThrowsAny<OperationCanceledException>(() => sync.Open(ct));
        Assert.NotNull(sync.RootGroup);
    }

    [Fact]
    public async Task AsyncExportRetainsSourceAndRequiresAcknowledgment()
    {
        using var db = Create();
        string source = PathFor("source");
        await db.SaveAsAsync(source);
        db.Settings.CompatibilityPolicy = KdbxCompatibilityPolicy.AllowDataLoss;
        string target = PathFor("export");
        var error = await Assert.ThrowsAsync<KdbxException>(() => db.ExportWithDataLossAsync(target, false));
        Assert.Equal(KdbxErrorCode.DataLossRisk, error.Code);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => db.ExportWithDataLossAsync(target, true, new CancellationToken(true)));
        Assert.False(File.Exists(target));
        await db.ExportWithDataLossAsync(target, true);
        Assert.Equal(source, db.FileInfo!.FullName);
        using var exported = await KdbxDatabase.OpenWithPasswordAsync(target, "test-password");
        Assert.NotNull(exported.RootGroup);
    }

    [Fact]
    public async Task CancellationAtCommitPreservesOriginalAndReleasesReservation()
    {
        using var db = Create();
        string path = PathFor("commit");
        db.SaveAs(path);
        byte[] original = File.ReadAllBytes(path);
        db.RootGroup.AddEntry(new Entry { Title = "Changed" });
        using var cts = new CancellationTokenSource();
        db.DetailedProgress = update =>
        {
            if (update.Stage == KdbxOperationStage.Commit) cts.Cancel();
        };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => db.SaveAsync(cts.Token));
        Assert.Equal(original, File.ReadAllBytes(path));
        Assert.Empty(Directory.GetFiles(_directory, ".kdbx-*.tmp"));
        db.DetailedProgress = null;
        await db.SaveAsync();
        using var reopened = KdbxDatabase.Open(path, "test-password");
        Assert.NotNull(reopened.FindEntry("Changed"));
    }

    [Fact]
    public async Task ObserverFailureReleasesReservationForRetry()
    {
        using var db = Create();
        string path = PathFor("observer");
        var stages = new List<KdbxOperationStage>();
        db.DetailedProgress = update =>
        {
            stages.Add(update.Stage);
            if (update.Stage == KdbxOperationStage.Started) throw new InvalidOperationException("Synthetic observer failure.");
        };
        await Assert.ThrowsAsync<InvalidOperationException>(() => db.SaveAsAsync(path));
        Assert.Equal(new[] { KdbxOperationStage.Started, KdbxOperationStage.Failed }, stages);
        Assert.False(File.Exists(path));
        db.DetailedProgress = null;
        await db.SaveAsAsync(path);
    }

    [Fact]
    public void DisposeClearsObserverReferencesAndRejectsFurtherFileOperations()
    {
        using var db = Create();
        db.Progress = (_, _) => { };
        db.DetailedProgress = _ => { };
        db.Dispose();
        Assert.Null(db.Progress);
        Assert.Null(db.DetailedProgress);
        Assert.Throws<ObjectDisposedException>(() => db.SaveAs(PathFor("disposed")));
    }

    public void Dispose() => Directory.Delete(_directory, recursive: true);
}
