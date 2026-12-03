using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace KeePassXC.Kdbx;

/// <summary>
/// Represents a KeePass KDBX database and provides operations for creating, opening, searching,
/// and saving it.
/// </summary>
public sealed class KdbxDatabase : IDisposable
{

    /// <summary>
    /// Gets the file associated with the database, or <see langword="null"/> when no path is set.
    /// </summary>
    public FileInfo? FileInfo { get; private set; }

    /// <summary>
    /// Gets the database metadata.
    /// </summary>
    /// <exception cref="InvalidOperationException">The database has not been created or opened.</exception>
    public Metadata Metadata { get { EnsureActive(); return _data?.Metadata ?? throw new InvalidOperationException("Database is not open."); } }

    /// <summary>
    /// Gets the root group.
    /// </summary>
    /// <exception cref="InvalidOperationException">The database has not been created or opened.</exception>
    public Group RootGroup { get { EnsureActive(); return _data?.RootGroup ?? throw new InvalidOperationException("Database is not open."); } }

    /// <summary>Gets the deletion tombstones stored in the database root.</summary>
    public List<DeletedObject> DeletedObjects { get { EnsureActive(); return _data?.DeletedObjects ?? throw new InvalidOperationException("Database is not open."); } }

    private DatabaseData? _data;

    internal PreservedContent Preserved => _data?.Preserved ?? throw new InvalidOperationException("Database is not open.");

    /// <summary>Whether the database contains opaque extensions or unreferenced binaries retained for same-version saves.</summary>
    public bool HasPreservedContent { get { EnsureActive(); return _data?.Preserved.Any ?? false; } }

    /// <summary>Gets or sets the resource policy for opening and saving databases.</summary>
    public KdbxResourceLimits ResourceLimits { get; set; } = new();

    /// <summary>
    /// Gets or sets the settings used when saving the database.
    /// </summary>
    public KdbxSettings Settings { get; set; } = new();

    /// <summary>
    /// Gets the version read from the database or selected for a newly created database.
    /// </summary>
    public KdbxVersion Version { get; internal set; } = new();

    /// <summary>
    /// Gets a value indicating whether tracked database content has changed since it was opened or saved.
    /// </summary>
    public bool HasChanges { get; private set; }

    private CompositeKey _key = new();
    private readonly object _operationGate = new();
    private bool _operationActive;
    private readonly long[] _reportedBytes = new long[7];
    private Action<KdbxOperationStage, long>? _activeProgress;
    private Action<KdbxOperationProgress>? _activeDetailedProgress;
    private Guid _operationId;
    private long _operationStart;
    private sealed class OperationContext
    {
        internal volatile bool Active = true;
    }

    private static readonly AsyncLocal<OperationContext?> CurrentOperation = new();

    /// <summary>Optional synchronous progress callback. Counts are bytes per stage (zero for non-byte stages).
    /// Do not modify the database, dispose it or start library operations from the callback.
    /// Exceptions from the callback abort the operation before commit. UI hosts should marshal asynchronously.
    /// </summary>
    public Action<KdbxOperationStage, long>? Progress { get; set; }

    /// <summary>Optional detailed progress observer. Nonterminal observer failures abort the operation;
    /// terminal observer failures are ignored so they cannot turn a committed save into a failure.
    /// Callbacks run synchronously on the operation thread; do not reenter the library or mutate the model.
    /// </summary>
    public Action<KdbxOperationProgress>? DetailedProgress { get; set; }

    internal void ReportProgress(KdbxOperationStage stage, long bytes) => ReportProgressCore(stage, bytes, null);

    private void ReportProgressCore(KdbxOperationStage stage, long bytes, long? total)
    {
        if (_activeProgress is null && _activeDetailedProgress is null) return;
        int index = (int)stage;
        if (_reportedBytes[index] >= 0 && bytes - _reportedBytes[index] < 64 * 1024 && bytes != total) return;
        if (_reportedBytes[index] == bytes && total is null) return;
        _reportedBytes[index] = bytes;
        _activeProgress?.Invoke(stage, bytes);
        NotifyDetailed(stage, bytes, total);
    }

    private void NotifyDetailed(KdbxOperationStage stage, long bytes = 0, long? total = null,
        KdbxErrorCode? error = null, bool terminal = false)
    {
        if (_activeDetailedProgress is not { } callback) return;
        var update = new KdbxOperationProgress(_operationId, stage, bytes, total,
            System.Diagnostics.Stopwatch.GetElapsedTime(_operationStart), error);
        if (terminal)
        {
            try { callback(update); }
            catch (Exception) { /* A terminal observer cannot change the outcome. */ }
        }
        else callback(update);
    }
    private static readonly object CommitGate = new();
    private volatile bool _disposed;
    private byte[]? _fileFingerprint;
    private string? _fingerprintPath;

    /// <summary>True if reading detected data the current writer cannot preserve. Saving is refused.</summary>
    public bool HasUnsupportedContent { get; private set; }

    private void EnsureActive() => ObjectDisposedException.ThrowIf(_disposed, this);

    internal void MarkUnsupportedContent() => HasUnsupportedContent = true;

    // Reserve before scheduling a worker; never hold this gate during I/O or callbacks.
    private void ReserveOperation()
    {
        if (CurrentOperation.Value?.Active == true)
            throw new KdbxException(KdbxErrorCode.Conflict);
        lock (_operationGate)
        {
            EnsureActive();
            if (_operationActive) throw new KdbxException(KdbxErrorCode.Conflict);
            _operationActive = true;
        }
    }

    private void ReleaseOperation()
    {
        lock (_operationGate) _operationActive = false;
    }

    private void RunOperation(Action action, CancellationToken ct = default)
    {
        ReserveOperation();
        try { ExecuteOperation(action, ct); }
        finally { ReleaseOperation(); }
    }

    private async Task RunOperationAsync(Action action, CancellationToken ct)
    {
        ReserveOperation();
        // Even pre-cancelled accepted operations deliver their terminal notification.
        try { await Task.Run(() => ExecuteOperation(action, ct)).ConfigureAwait(false); }
        finally { ReleaseOperation(); }
    }

    private void ExecuteOperation(Action action, CancellationToken ct)
    {
        var previous = CurrentOperation.Value;
        var context = new OperationContext();
        CurrentOperation.Value = context;
        try
        {
            _activeProgress = Progress;
            _activeDetailedProgress = DetailedProgress;
            _operationId = Guid.NewGuid();
            _operationStart = System.Diagnostics.Stopwatch.GetTimestamp();
            Array.Fill(_reportedBytes, -1L);
            try
            {
                NotifyDetailed(KdbxOperationStage.Started);
                ct.ThrowIfCancellationRequested();
                NotifyDetailed(KdbxOperationStage.WaitForResources);
                using (ResourceAdmission.EnterOperation(ct))
                    action();
                NotifyDetailed(KdbxOperationStage.Completed, terminal: true);
            }
            catch (OperationCanceledException)
            {
                NotifyDetailed(KdbxOperationStage.Cancelled, terminal: true);
                throw;
            }
            catch (Exception ex)
            {
                if (ex is KdbxException classified)
                    NotifyDetailed(KdbxOperationStage.Failed, error: classified.Code, terminal: true);
                else if (KdbxFailure.TryClassify(ex, out var code))
                {
                    NotifyDetailed(KdbxOperationStage.Failed, error: code, terminal: true);
                    throw new KdbxException(code);
                }
                else NotifyDetailed(KdbxOperationStage.Failed, terminal: true);
                throw;
            }
            finally
            {
                _activeProgress = null;
                _activeDetailedProgress = null;
            }
        }
        finally
        {
            // Captured execution contexts must not retain an active marker after completion.
            context.Active = false;
            CurrentOperation.Value = previous;
        }
    }

    internal CompositeKey Key => _key;

    // Identity remains authoritative for membership and non-UUID searches. UUID
    // buckets are maintained by Entry.Uuid and attach/detach operations.
    private readonly HashSet<Entry> _entryIndex = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<Guid, Entry> _uniqueEntriesByUuid = new();
    // Allocate collision buckets only for identifiers that are actually ambiguous.
    private readonly Dictionary<Guid, HashSet<Entry>> _duplicateEntriesByUuid = new();

    // ── Constructors ──────────────────────────────────────────────────────────

    /// <summary>
    /// Initializes a database without a file path or key.
    /// </summary>
    public KdbxDatabase() { }

    /// <summary>
    /// Initializes a database with a composite key.
    /// </summary>
    /// <param name="key">The caller-owned composite key; an independent snapshot is taken.</param>
    public KdbxDatabase(CompositeKey key)
    {
        _key = (key ?? throw new ArgumentNullException(nameof(key))).Copy();
    }

    /// <summary>
    /// Initializes a database associated with a file path.
    /// </summary>
    /// <param name="path">The path to the KDBX file.</param>
    public KdbxDatabase(string path)
    {
        FileInfo = new(path);
    }

    /// <summary>
    /// Initializes a database associated with a file path and composite key.
    /// </summary>
    /// <param name="path">The path to the KDBX file.</param>
    /// <param name="key">The caller-owned composite key; an independent snapshot is taken.</param>
    public KdbxDatabase(string path, CompositeKey key)
    {
        FileInfo = new(path);
        _key = (key ?? throw new ArgumentNullException(nameof(key))).Copy();
    }

    /// <summary>
    /// Initializes a database associated with a file path and password.
    /// </summary>
    /// <param name="path">The path to the KDBX file.</param>
    /// <param name="password">The database password.</param>
    public KdbxDatabase(string path, string password)
    {
        FileInfo = new(path);
        _key = new(password);
    }

    /// <summary>
    /// Initializes a database associated with a file path, password, and key file.
    /// </summary>
    /// <param name="path">The path to the KDBX file.</param>
    /// <param name="password">The database password.</param>
    /// <param name="keyFile">The path to the key file.</param>
    /// <exception cref="IOException">The key file cannot be read.</exception>
    public KdbxDatabase(string path, string password, string keyFile)
    {
        FileInfo = new(path);
        _key = new(password, keyFile);
    }

    // ── Factory ───────────────────────────────────────────────────────────────

    /// <summary>
    /// Creates a new in-memory database protected by a password.
    /// </summary>
    /// <param name="password">The database password.</param>
    /// <returns>The initialized database.</returns>
    public static KdbxDatabase Create(string password) => Create(password, settings: null);

    /// <summary>
    /// Creates a new in-memory database protected by a password.
    /// </summary>
    /// <param name="password">The database password.</param>
    /// <param name="settings">The database settings, or <see langword="null"/> to use defaults.</param>
    /// <returns>The initialized database.</returns>
    public static KdbxDatabase Create(string password, KdbxSettings? settings)
    {
        using var key = new CompositeKey(password);
        return CreateWithKey(key, settings);
    }

    /// <summary>
    /// Creates a new in-memory database protected by a password and key file.
    /// </summary>
    /// <param name="password">The database password.</param>
    /// <param name="keyFile">The path to the key file.</param>
    /// <returns>The initialized database.</returns>
    /// <exception cref="IOException">The key file cannot be read.</exception>
    public static KdbxDatabase Create(string password, string keyFile) => Create(password, keyFile, settings: null);

    /// <summary>
    /// Creates a new in-memory database protected by a password and key file.
    /// </summary>
    /// <param name="password">The database password.</param>
    /// <param name="keyFile">The path to the key file.</param>
    /// <param name="settings">The database settings, or <see langword="null"/> to use defaults.</param>
    /// <returns>The initialized database.</returns>
    /// <exception cref="IOException">The key file cannot be read.</exception>
    public static KdbxDatabase Create(string password, string keyFile, KdbxSettings? settings)
    {
        using var key = new CompositeKey(password, keyFile);
        return CreateWithKey(key, settings);
    }

    /// <summary>Creates a new database with an independently copied composite key and borrowed challenge providers.</summary>
    /// <param name="key">Caller-owned composite key.</param>
    /// <param name="settings">Optional database settings.</param>
    /// <returns>The initialized database.</returns>
    public static KdbxDatabase CreateWithKey(CompositeKey key, KdbxSettings? settings = null)
    {
        var db = new KdbxDatabase(key);
        try
        {
            db.Settings = settings ?? new KdbxSettings();
            db.Version = db.Settings.SaveVersionMode == KdbxSaveVersionMode.Explicit && db.Settings.TargetVersion is { } target
                ? target : db.Settings.SaveVersionMode == KdbxSaveVersionMode.Latest ? KdbxFormatCapabilities.Latest : KdbxFormatCapabilities.ForGeneration(db.Settings.Format);
            db._data = new DatabaseData(new Metadata(), new Group { Name = "Root" });
            db.RootGroup.SetDatabase(db);
            return db;
        }
        catch { db.Dispose(); throw; }
    }

    // ── Read / Write ──────────────────────────────────────────────────────────

    /// <summary>
    /// Opens a database from a file using a password and optional key file.
    /// </summary>
    /// <param name="path">The path to the KDBX file.</param>
    /// <param name="password">The database password.</param>
    /// <param name="keyFile">The optional path to a key file.</param>
    /// <returns>The opened database.</returns>
    /// <exception cref="IOException">The database or key file cannot be read.</exception>
    /// <exception cref="KdbxException">The database is malformed, unsupported, exceeds limits, or cannot be authenticated.</exception>
    public static KdbxDatabase Open(string path, string password, string? keyFile = null) =>
        OpenWithPassword(path, password, keyFile, CancellationToken.None);

    /// <summary>Opens a password-protected database with cooperative cancellation.</summary>
    public static KdbxDatabase OpenWithPassword(string path, string password, string? keyFile = null, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        var db = keyFile != null
               ? new KdbxDatabase(path, password, keyFile)
               : new KdbxDatabase(path, password);
        try { db.Open(ct); return db; }
        catch { db.Dispose(); throw; }
    }

    /// <summary>
    /// Opens the database from <see cref="FileInfo"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">No file path is associated with the database.</exception>
    /// <exception cref="IOException">The database file cannot be read.</exception>
    /// <exception cref="KdbxException">The database is malformed, unsupported, exceeds limits, or cannot be authenticated.</exception>
    public void Open() => Open(CancellationToken.None);

    /// <summary>Opens the associated file with cooperative cancellation.</summary>
    public void Open(CancellationToken ct) => RunOperation(() => OpenCore(ct), ct);

    /// <summary>Opens a file with a caller-owned composite key; the returned database owns its snapshot.</summary>
    public static KdbxDatabase OpenWithKey(string path, CompositeKey key, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        var db = new KdbxDatabase(path, key);
        try { db.Open(ct); return db; }
        catch { db.Dispose(); throw; }
    }

    /// <summary>Opens a password-protected file asynchronously and disposes the database if opening fails.</summary>
    public static async Task<KdbxDatabase> OpenWithPasswordAsync(string path, string password, string? keyFile = null, CancellationToken ct = default)
    {
        if (CurrentOperation.Value?.Active == true) throw new KdbxException(KdbxErrorCode.Conflict);
        return await Task.Run(() => OpenWithPassword(path, password, keyFile, ct), ct).ConfigureAwait(false);
    }

    /// <summary>Opens a file asynchronously using an independent snapshot of the caller's key.</summary>
    public static async Task<KdbxDatabase> OpenWithKeyAsync(string path, CompositeKey key, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        var db = new KdbxDatabase(path, key);
        try { await db.OpenAsync(ct).ConfigureAwait(false); return db; }
        catch { db.Dispose(); throw; }
    }

    private void OpenCore(CancellationToken ct)
    {
        if (FileInfo == null) throw new InvalidOperationException("No file path set.");
        string path = FileInfo.FullName;
        var previousData = _data;
        var previousSettings = Settings;
        var previousVersion = Version;
        bool previousChanges = HasChanges;
        bool previousUnsupported = HasUnsupportedContent;
        byte[]? previousFingerprint = _fileFingerprint;
        string? previousFingerprintPath = _fingerprintPath;
        var limits = ResourceLimits.Snapshot();
        try
        {
            HasUnsupportedContent = false;
            byte[] fingerprint;
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                long sourceLength = stream.Length;
                ReportProgressCore(KdbxOperationStage.VerifySource, 0, sourceLength);
                fingerprint = FileFingerprint.Compute(stream, limits.MaxFileBytes, ct,
                    bytes => ReportProgressCore(KdbxOperationStage.VerifySource, bytes, sourceLength));
                stream.Position = 0;
                try { new KdbxReader(this, ct).ReadFrom(stream); }
                catch (Exception ex) when (ex is ArgumentException or OverflowException or InvalidCastException or KeyNotFoundException)
                {
                    throw KdbxFailure.Mark(KdbxErrorCode.Format, "Invalid KDBX data.");
                }
            }
            FileFingerprint.RequireMatch(path, fingerprint, limits.MaxFileBytes, ct);
            ct.ThrowIfCancellationRequested();
            _fileFingerprint = fingerprint;
            _fingerprintPath = path;
            HasChanges = false;
            if (previousData is not null && !ReferenceEquals(previousData, _data)) Detach(previousData);
        }
        catch
        {
            if (_data is not null && !ReferenceEquals(previousData, _data)) Detach(_data);
            _data = previousData;
            Settings = previousSettings;
            Version = previousVersion;
            HasChanges = previousChanges;
            HasUnsupportedContent = previousUnsupported;
            _fileFingerprint = previousFingerprint;
            _fingerprintPath = previousFingerprintPath;
            ClearEntryIndex();
            if (previousData is not null) WireDatabase(previousData.RootGroup);
            throw;
        }
    }

    /// <summary>
    /// Saves the database to <see cref="FileInfo"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// No file path is associated with the database, or the settings are invalid for the selected format.
    /// </exception>
    /// <exception cref="IOException">The database file cannot be written.</exception>
    public void Save() => Save(CancellationToken.None);

    /// <summary>Saves the tracked file with cooperative cancellation before commit.</summary>
    public void Save(CancellationToken ct) => RunOperation(() => SaveTo(RequirePath(), ct), ct);

    /// <summary>
    /// Saves the database to a new path, refusing to replace an unrelated existing file.
    /// </summary>
    /// <param name="path">The destination file path.</param>
    /// <exception cref="InvalidOperationException">The settings are invalid for the selected format.</exception>
    /// <exception cref="IOException">The database file cannot be written.</exception>
    public void SaveAs(string path) => SaveAs(path, CancellationToken.None);

    /// <summary>Saves to a new path with cooperative cancellation before commit.</summary>
    public void SaveAs(string path, CancellationToken ct) => RunOperation(() => SaveTo(path, ct), ct);

    /// <summary>
    /// Asynchronously opens the database from <see cref="FileInfo"/>.
    /// </summary>
    /// <param name="ct">A token used to cancel file reading.</param>
    /// <returns>A task that represents the asynchronous operation.</returns>
    /// <exception cref="InvalidOperationException">No file path is associated with the database.</exception>
    /// <exception cref="IOException">The database file cannot be read.</exception>
    /// <exception cref="KdbxException">The database is malformed, unsupported, exceeds limits, or cannot be authenticated.</exception>
    /// <exception cref="OperationCanceledException">The operation is canceled.</exception>
    public Task OpenAsync(CancellationToken ct = default) =>
        RunOperationAsync(() => OpenCore(ct), ct);

    /// <summary>
    /// Asynchronously saves the database to <see cref="FileInfo"/>.
    /// </summary>
    /// <param name="ct">A token used to cancel file writing.</param>
    /// <returns>A task that represents the asynchronous operation.</returns>
    /// <exception cref="InvalidOperationException">
    /// No file path is associated with the database, or the settings are invalid for the selected format.
    /// </exception>
    /// <exception cref="IOException">The database file cannot be written.</exception>
    /// <exception cref="OperationCanceledException">The operation is canceled.</exception>
    public Task SaveAsync(CancellationToken ct = default) =>
        RunOperationAsync(() => SaveTo(RequirePath(), ct), ct);

    /// <summary>
    /// Asynchronously saves to a new path, refusing to replace an unrelated existing file.
    /// </summary>
    /// <param name="path">The destination file path.</param>
    /// <param name="ct">A token used to cancel file writing.</param>
    /// <returns>A task that represents the asynchronous operation.</returns>
    /// <exception cref="InvalidOperationException">The settings are invalid for the selected format.</exception>
    /// <exception cref="IOException">The database file cannot be written.</exception>
    /// <exception cref="OperationCanceledException">The operation is canceled.</exception>
    public Task SaveAsAsync(string path, CancellationToken ct = default) =>
        RunOperationAsync(() => SaveTo(path, ct), ct);

    /// <summary>Returns the selected output wire version for the current model and settings.
    /// Does not perform I/O. A selected version is not a guarantee of save compatibility.</summary>
    public KdbxVersion GetTargetVersion()
    {
        EnsureActive();
        return KdbxFormatCapabilities.Assess(this, ResourceLimits.Snapshot(), default).Target;
    }

    /// <summary>Returns stable, non-secret feature identifiers that prevent a compatible save.
    /// This is a format preflight, not a guarantee of I/O success or complete XML fidelity.</summary>
    public string[] GetSaveCompatibilityIssues()
    {
        EnsureActive();
        return KdbxFormatCapabilities.Assess(this, ResourceLimits.Snapshot(), default).Issues;
    }

    /// <summary>Returns stable advisory reference-integrity codes without changing database data.
    /// Historical and UI references may legitimately be stale; these diagnostics do not automatically block saving.
    /// Binary references and invalid live identifiers remain subject to mandatory format validation.</summary>
    public string[] GetReferenceIssues()
    {
        EnsureActive();
        return ReferenceIntegrity.Inspect(this, ResourceLimits.Snapshot(), default);
    }

    /// <summary>Returns a structured compatibility preflight without exposing secret values.
    /// For an export preview, retained opaque XML and pool data are explicitly identified as omitted.
    /// This is not a guarantee of successful I/O.</summary>
    public KdbxCompatibilityIssue[] GetCompatibilityReport(bool exportWithDataLoss = false)
    {
        EnsureActive();
        using var projection = exportWithDataLoss ? new PreservedContent() : null;
        var (target, issues) = KdbxFormatCapabilities.Assess(this, ResourceLimits.Snapshot(), default, projection);
        var report = new List<KdbxCompatibilityIssue>();
        foreach (string code in issues)
            report.Add(new(code, "Error", code.Split('.')[0], Version, target, false, false,
                code.StartsWith("Content.", StringComparison.Ordinal) || code.StartsWith("Header.", StringComparison.Ordinal),
                "Resolve the incompatibility before writing."));
        if (exportWithDataLoss && (Settings.CompatibilityPolicy != KdbxCompatibilityPolicy.AllowDataLoss || !KdbxFormatCapabilities.CanWrite(Version)))
            report.Add(new("Export.NotPermitted", "Error", "Export", Version, target, false, false, true, "Select AllowDataLoss on a supported source version."));
        if (Preserved.HasOpaqueXml)
            report.Add(new(exportWithDataLoss ? "Export.OpaqueXmlOmitted" : "Content.OpaqueXml", exportWithDataLoss ? "Warning" : "Info",
                "XML", Version, target, !exportWithDataLoss && issues.Length == 0, !exportWithDataLoss && issues.Length == 0,
                exportWithDataLoss || issues.Length != 0, exportWithDataLoss ? "Opaque XML extensions will not be exported." : "Preserve the source version or use a trusted compatibility declaration."));
        foreach (var (location, uuid) in Preserved.OpaqueModelOwners().Distinct())
            report.Add(new(exportWithDataLoss ? "Export.OpaqueOwnerOmitted" : "Content.OpaqueOwner", exportWithDataLoss ? "Warning" : "Info",
                location, Version, target, !exportWithDataLoss && issues.Length == 0, !exportWithDataLoss && issues.Length == 0,
                exportWithDataLoss || issues.Length != 0, exportWithDataLoss ? "Opaque content of this owner will be omitted." : "Keep the opaque owner and its anchors.", uuid));
        if (exportWithDataLoss)
            report.Add(new("Export.TypedProjection", "Warning", "XML", Version, target, false, issues.Length == 0, true,
                "Only the typed model is exported; optional presence and opaque layout metadata can be normalized."));
        if (Preserved.RetainedBinaryCount != 0)
            report.Add(new(exportWithDataLoss ? "Export.RetainedBinariesOmitted" : "Content.RetainedBinaries", exportWithDataLoss ? "Warning" : "Info",
                "BinaryPool", Version, target, !exportWithDataLoss && issues.Length == 0, !exportWithDataLoss && issues.Length == 0,
                exportWithDataLoss || issues.Length != 0, exportWithDataLoss ? "Unreferenced or pinned pool data not in the typed model will not be exported." : "Keep the source version."));
        return report.ToArray();
    }

    /// <summary>Exports only the typed model into a new encrypted file. Requires AllowDataLoss and explicit acknowledgment
    /// after inspecting GetCompatibilityReport(true). Unsupported or ambiguous input, unknown cryptographic headers,
    /// invalid typed content and existing destinations are refused. The original database state is not changed.</summary>
    public void ExportWithDataLoss(string path, bool acknowledgeDataLoss) =>
        ExportWithDataLoss(path, acknowledgeDataLoss, CancellationToken.None);

    /// <summary>Exports the typed projection with cooperative cancellation before commit.</summary>
    public void ExportWithDataLoss(string path, bool acknowledgeDataLoss, CancellationToken ct) =>
        RunOperation(() => ExportCore(path, acknowledgeDataLoss, ct), ct);

    /// <summary>Asynchronously exports the typed projection without changing the source database.</summary>
    public Task ExportWithDataLossAsync(string path, bool acknowledgeDataLoss, CancellationToken ct = default) =>
        RunOperationAsync(() => ExportCore(path, acknowledgeDataLoss, ct), ct);

    private void ExportCore(string path, bool acknowledgeDataLoss, CancellationToken ct)
    {
        if (!acknowledgeDataLoss || Settings.CompatibilityPolicy != KdbxCompatibilityPolicy.AllowDataLoss ||
            !KdbxFormatCapabilities.CanWrite(Version)) throw new KdbxException(KdbxErrorCode.DataLossRisk);
        using var projection = new PreservedContent();
        SaveTo(path, ct, projection);
    }

    private string RequirePath() => FileInfo?.FullName ?? throw new InvalidOperationException("No file path set.");

    private void SaveTo(string path, CancellationToken ct, PreservedContent? projection = null)
    {
        ct.ThrowIfCancellationRequested();
        if (HasUnsupportedContent)
            throw new KdbxException(KdbxErrorCode.DataLossRisk);
        // The temporary file is on the same filesystem as the destination. Never delete the old
        // vault before replacement. Fail closed on filesystems that do not support replacement.
        var limits = ResourceLimits.Snapshot();
        if (Settings.Kdf is Argon2Kdf argon && (argon.MemoryKib > limits.MaxArgon2MemoryKib ||
            argon.Iterations > limits.MaxArgon2Iterations || argon.Parallelism > limits.MaxArgon2Parallelism ||
            (long)argon.MemoryKib * argon.Iterations > limits.MaxArgon2Work) ||
            Settings.Kdf is AesKdf aes && aes.Rounds > limits.MaxAesRounds)
            throw new KdbxException(KdbxErrorCode.ResourceLimit);
        var target = KdbxFormatCapabilities.Assess(this, limits, ct, projection).Target;
        var destination = new FileInfo(path);
        if (projection is not null && (FileInfo is not null && FileFingerprint.SamePath(destination.FullName, FileInfo.FullName) ||
            _fingerprintPath is not null && FileFingerprint.SamePath(destination.FullName, _fingerprintPath)))
            throw new KdbxException(KdbxErrorCode.Conflict);
        bool tracked = projection is null && _fileFingerprint is not null && FileFingerprint.SamePath(destination.FullName, _fingerprintPath);
        void VerifyDestination()
        {
            if (tracked) FileFingerprint.RequireMatch(destination.FullName, _fileFingerprint!, limits.MaxFileBytes, ct);
            else if (File.Exists(destination.FullName) || Directory.Exists(destination.FullName))
                throw new KdbxException(KdbxErrorCode.Conflict);
        }
        ReportProgress(KdbxOperationStage.VerifySource, 0);
        lock (CommitGate) VerifyDestination();
        string temporary = Path.Combine(destination.DirectoryName!, $".kdbx-{Guid.NewGuid():N}.tmp");
        bool created = false;
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                created = true;
                new KdbxWriter(this, projection).WriteTo(stream, ct, target);
                if (stream.Length > limits.MaxFileBytes) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX output exceeds its size limit.");
                stream.Flush(flushToDisk: true);
            }
            byte[] fingerprint;
            using (var stream = File.OpenRead(temporary))
                fingerprint = FileFingerprint.Compute(stream, limits.MaxFileBytes, ct);
            ReportProgress(KdbxOperationStage.Commit, 0);
            lock (CommitGate)
            {
                VerifyDestination();
                ct.ThrowIfCancellationRequested();
                if (tracked) File.Replace(temporary, destination.FullName, null);
                else File.Move(temporary, destination.FullName);
            }
            created = false;
            if (projection is not null) return;
            _fileFingerprint = fingerprint;
            _fingerprintPath = destination.FullName;
            Version = target;
            Settings.Format = target.Major == 4 ? KdbxFormat.Kdbx4 : KdbxFormat.Kdbx3;
            FileInfo = destination;
            HasChanges = false;
        }
        finally
        {
            if (created)
            {
                try { File.Delete(temporary); }
                catch (IOException) { } // Preserve the original failure; orphan contains encrypted data only (possibly incomplete).
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    // ── IDisposable ───────────────────────────────────────────────────────────

    private void Dispose(bool disposing)
    {
        if (disposing)
        {
            _key.Dispose();
            if (_data is not null) Detach(_data);
            _data = null;
            ClearEntryIndex();
        }
    }

    /// <summary>
    /// Releases sensitive key material and database data held by this instance.
    /// </summary>
    /// <exception cref="KdbxException">An operation is active; await it before disposing.</exception>
    public void Dispose()
    {
        lock (_operationGate)
        {
            if (_disposed) return;
            if (_operationActive) throw new KdbxException(KdbxErrorCode.Conflict);
            _disposed = true;
            Dispose(true);
            _fileFingerprint = null;
            _fingerprintPath = null;
            Progress = null;
            DetailedProgress = null;
        }
        GC.SuppressFinalize(this);
    }

    // Detached model objects remain caller-owned; never overwrite their arrays or managed strings.
    private static void Detach(DatabaseData data)
    {
        data.Preserved.Dispose();
        var pending = new Stack<Group>();
        var seen = new HashSet<Group>(ReferenceEqualityComparer.Instance);
        pending.Push(data.RootGroup);
        while (pending.TryPop(out var group))
        {
            if (!seen.Add(group)) continue;
            group.SetDatabase(null);
            foreach (var entry in group.Entries) entry.SetDatabase(null);
            foreach (var child in group.Groups) pending.Push(child);
        }
    }

    // ── Reference resolution ──────────────────────────────────────────────────

    // Resolves the value of a field, following {REF:...} references.
    // Returns the raw value if it is not a reference or if resolution fails.
    internal string ResolveField(Entry entry, string fieldName, int maxDepth = 10)
    {
        var value = entry.Strings.GetValueOrDefault(fieldName)?.Value ?? "";
        return ResolveValue(value, maxDepth);
    }

    // ── Index management ──────────────────────────────────────────────────────

    internal void SetChanged() => HasChanges = true;

    internal void IndexEntry(Entry entry)
    {
        if (_entryIndex.Add(entry)) AddEntryUuid(entry);
    }

    internal void UnindexEntry(Entry entry)
    {
        if (_entryIndex.Remove(entry)) RemoveEntryUuid(entry, entry.Uuid);
    }

    internal void ReindexEntry(Entry entry, Guid previousUuid)
    {
        // Detached objects (including history snapshots) are not searchable.
        if (!_entryIndex.Contains(entry)) return;
        RemoveEntryUuid(entry, previousUuid);
        AddEntryUuid(entry);
        SetChanged();
    }

    private void AddEntryUuid(Entry entry)
    {
        Guid uuid = entry.Uuid;
        if (_duplicateEntriesByUuid.TryGetValue(uuid, out var duplicates))
        {
            duplicates.Add(entry);
            return;
        }
        if (_uniqueEntriesByUuid.TryAdd(uuid, entry)) return;
        var first = _uniqueEntriesByUuid[uuid];
        _uniqueEntriesByUuid.Remove(uuid);
        _duplicateEntriesByUuid.Add(uuid, new HashSet<Entry>(ReferenceEqualityComparer.Instance) { first, entry });
    }

    private void RemoveEntryUuid(Entry entry, Guid uuid)
    {
        if (_duplicateEntriesByUuid.TryGetValue(uuid, out var duplicates))
        {
            duplicates.Remove(entry);
            if (duplicates.Count == 1)
            {
                _duplicateEntriesByUuid.Remove(uuid);
                _uniqueEntriesByUuid.Add(uuid, duplicates.First());
            }
        }
        else _uniqueEntriesByUuid.Remove(uuid);
    }

    private void ClearEntryIndex()
    {
        _entryIndex.Clear();
        _uniqueEntriesByUuid.Clear();
        _duplicateEntriesByUuid.Clear();
    }

    // Indexes entries inside a group (db/pg references already set by AddGroup).
    internal void IndexGroup(Group group)
    {
        foreach (var entry in group.Entries)
            IndexEntry(entry);
        foreach (var sub in group.Groups)
            IndexGroup(sub);
    }

    internal void UnindexGroup(Group group)
    {
        foreach (var entry in group.Entries)
            UnindexEntry(entry);
        foreach (var sub in group.Groups)
            UnindexGroup(sub);
    }

    // ── Recycle Bin ───────────────────────────────────────────────────────────

    // ── Search ────────────────────────────────────────────────────────────────

    /// <summary>
    /// Finds the first entry whose title exactly matches the specified value.
    /// </summary>
    /// <param name="title">The title to find.</param>
    /// <returns>The first matching entry, or <see langword="null"/> if no match is found.</returns>
    public Entry? FindEntry(string title) => RootGroup.FindEntry(title);

    /// <summary>
    /// Finds the first entry that satisfies a predicate.
    /// </summary>
    /// <param name="predicate">The condition used to select an entry.</param>
    /// <returns>The first matching entry, or <see langword="null"/> if no match is found.</returns>
    public Entry? FindEntry(Func<Entry, bool> predicate) => RootGroup.FindEntry(predicate);

    /// <summary>
    /// Enumerates all entries that satisfy a predicate.
    /// </summary>
    /// <param name="predicate">The condition used to select entries.</param>
    /// <returns>A recursive, depth-first sequence of matching entries.</returns>
    public IEnumerable<Entry> FindAllEntries(Func<Entry, bool> predicate) => RootGroup.FindAllEntries(predicate);

    /// <summary>
    /// Finds the first group whose name exactly matches the specified value.
    /// </summary>
    /// <param name="name">The group name to find.</param>
    /// <returns>The first matching group, or <see langword="null"/> if no match is found.</returns>
    public Group? FindGroup(string name) => RootGroup.FindGroup(name);

    /// <summary>
    /// Finds the first group that satisfies a predicate.
    /// </summary>
    /// <param name="predicate">The condition used to select a group.</param>
    /// <returns>The first matching group, or <see langword="null"/> if no match is found.</returns>
    public Group? FindGroup(Func<Group, bool> predicate) => RootGroup.FindGroup(predicate);

    /// <summary>
    /// Enumerates all groups that satisfy a predicate.
    /// </summary>
    /// <param name="predicate">The condition used to select groups.</param>
    /// <returns>A recursive, depth-first sequence of matching groups.</returns>
    public IEnumerable<Group> FindAllGroups(Func<Group, bool> predicate) => RootGroup.FindAllGroups(predicate);

    // ── Recycle Bin ───────────────────────────────────────────────────────────

    /// <summary>
    /// Determines whether the recycle bin is enabled in the database metadata.
    /// </summary>
    /// <returns><see langword="true"/> when the recycle bin is enabled; otherwise, <see langword="false"/>.</returns>
    public bool IsRecycleBinEnabled() =>
        Metadata.RecycleBinEnabled;

    /// <summary>
    /// Gets the configured recycle-bin group.
    /// </summary>
    /// <returns>The recycle-bin group, or <see langword="null"/> if it is disabled or cannot be found.</returns>
    public Group? GetRecycleBin()
    {
        if (!IsRecycleBinEnabled() || Metadata.RecycleBinUuid == Guid.Empty)
            return null;
        var bin = FindGroup(Metadata.RecycleBinUuid, RootGroup);
        return ReferenceEquals(bin, RootGroup) ? null : bin;
    }

    internal Group GetOrCreateRecycleBin()
    {
        var bin = GetRecycleBin();
        if (bin != null) return bin;

        if (Metadata.RecycleBinUuid == Guid.Empty || Metadata.RecycleBinUuid == RootGroup.Uuid)
            Metadata.RecycleBinUuid = Guid.NewGuid();
        Metadata.RecycleBinChanged = Times.UtcNowSeconds();
        bin = new Group
        {
            Uuid = Metadata.RecycleBinUuid,
            Name = "Recycle Bin",
            IsExpanded = false,
            EnableAutoType = false,
            EnableSearching = false,
        };
        RootGroup.AddGroup(bin);
        return bin;
    }

    internal bool IsInRecycleBin(Group? group)
    {
        var bin = GetRecycleBin();
        if (bin is null) return false;
        for (var current = group; current is not null; current = current.ParentGroup)
            if (ReferenceEquals(current, bin)) return true;
        return false;
    }

    internal bool CanRecordPreviousParent()
    {
        // Minimum-compatible mode must not introduce a new 4.1 requirement merely by moving an item.
        if (Settings.SaveVersionMode == KdbxSaveVersionMode.MinimumCompatible) return false;
        return KdbxFormatCapabilities.SupportsV41Features(KdbxFormatCapabilities.Select(this, new KdbxVersion(3, 1)));
    }

    internal Group ResolveRestoreDestination(Guid? previous, Group? destination, Group? moving)
    {
        if (destination is null)
        {
            destination = previous is { } uuid ? FindGroup(uuid, RootGroup) : null;
            if (destination is null || IsInRecycleBin(destination) || ReferenceEquals(destination, moving) || moving?.IsAncestorOf(destination) == true)
                destination = RootGroup;
        }
        if (!ReferenceEquals(destination.Database, this) || IsInRecycleBin(destination) || ReferenceEquals(destination, moving) || moving?.IsAncestorOf(destination) == true)
            throw new InvalidOperationException("Invalid recycle-bin restoration destination.");
        return destination;
    }

    internal void ClearDeletedGroupReferences(Guid uuid)
    {
        if (Metadata.RecycleBinUuid == uuid)
        {
            Metadata.RecycleBinUuid = Guid.Empty;
            Metadata.RecycleBinChanged = Times.UtcNowSeconds();
        }
        if (Metadata.EntryTemplatesGroup == uuid)
        {
            Metadata.EntryTemplatesGroup = Guid.Empty;
            Metadata.EntryTemplatesGroupChanged = Times.UtcNowSeconds();
        }
        if (Metadata.LastSelectedGroup == uuid) Metadata.LastSelectedGroup = Guid.Empty;
        if (Metadata.LastTopVisibleGroup == uuid) Metadata.LastTopVisibleGroup = Guid.Empty;
    }

    internal void RecordDeleted(Guid uuid)
    {
        // KDBX 4 timestamps have whole-second resolution.
        var now = DateTime.UtcNow;
        now = new DateTime(now.Ticks - now.Ticks % TimeSpan.TicksPerSecond, DateTimeKind.Utc);
        var existing = DeletedObjects.Find(item => item.Uuid == uuid);
        if (existing is null) DeletedObjects.Add(new DeletedObject { Uuid = uuid, DeletionTime = now });
        else existing.DeletionTime = now;
    }

    // ── Load wiring ───────────────────────────────────────────────────────────

    // Called by KdbxXmlReader after parsing. Sets _data, wires _db references,
    // and populates _entryIndex. The _pg references are already set during parsing
    // via Group.AddEntry / Group.AddGroup.
    internal void SetupLoadedData(DatabaseData data)
    {
        _data = data;
        ClearEntryIndex();
        WireDatabase(data.RootGroup);
    }

    // Recursively sets _db on all groups/entries and populates _entryIndex.
    private void WireDatabase(Group group)
    {
        group.SetDatabase(this);
        foreach (var entry in group.Entries)
        {
            entry.SetDatabase(this);
            IndexEntry(entry);
        }
        foreach (var sub in group.Groups)
            WireDatabase(sub);
    }

    private static Group? FindGroup(Guid uuid, Group? root)
    {
        if (root == null) return null;
        if (root.Uuid == uuid) return root;
        foreach (var sub in root.Groups)
        {
            var found = FindGroup(uuid, sub);
            if (found != null) return found;
        }
        return null;
    }

    private string ResolveValue(string value, int depth)
    {
        if (depth <= 0 || !FieldReference.TryParse(value, out var refInfo))
            return value;

        var target = FindReferencedEntry(refInfo);
        if (target == null) return value;
        if (refInfo.WantedField == 'I') return Convert.ToHexString(target.Uuid.ToByteArray());

        var fieldKey = FieldReference.FieldCodeToKey(refInfo.WantedField);
        if (fieldKey == null) return value;

        var resolved = target.Strings.GetValueOrDefault(fieldKey)?.Value ?? "";
        return ResolveValue(resolved, depth - 1);
    }

    private Entry? FindReferencedEntry(FieldReference refInfo)
    {
        if (refInfo.SearchIn == 'I')
        {
            if (!TryParseHexGuid(refInfo.SearchValue, out var uuid) || uuid == Guid.Empty) return null;
            // Ambiguous identifiers live exclusively in the collision buckets.
            return _uniqueEntriesByUuid.GetValueOrDefault(uuid);
        }

        var fieldKey = FieldReference.FieldCodeToKey(refInfo.SearchIn);
        if (fieldKey == null) return null;

        return _entryIndex.FirstOrDefault(e =>
            e.Strings.GetValueOrDefault(fieldKey)?.Value == refInfo.SearchValue);
    }

    // REF UUIDs are the hex encoding of the XML UUID bytes, not Guid.ToString("N").
    private static bool TryParseHexGuid(string hex, out Guid result)
    {
        result = Guid.Empty;
        if (hex.Length != 32) return false;
        try { result = new Guid(Convert.FromHexString(hex)); return true; }
        catch (FormatException) { return false; }
    }
}
