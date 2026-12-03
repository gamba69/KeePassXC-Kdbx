using System;
using System.Collections.Generic;
using System.Linq;

namespace KeePassXC.Kdbx;

/// <summary>
/// Represents a credential entry in a KDBX database.
/// </summary>
public class Entry
{
    /// <summary>Gets or sets the optional KDBX QualityCheck value.</summary>
    public bool? QualityCheck { get; set; }

    /// <summary>Gets or sets the optional KDBX PreviousParentGroup value.</summary>
    public Guid? PreviousParentGroup { get; set; }

    /// <summary>Gets or sets the encrypted custom data items.</summary>
    public List<CustomDataItem> CustomData { get; set; } = [];


    /// <summary>Gets whether auto-type is enabled by this entry and its inherited group policy.</summary>
    public bool EffectiveAutoTypeEnabled => AutoType.Enabled && (_pg?.EffectiveAutoTypeEnabled ?? true);

    /// <summary>Gets whether searching is enabled by the inherited group policy.</summary>
    public bool EffectiveSearchingEnabled => _pg?.EffectiveSearchingEnabled ?? true;

    /// <summary>Gets the entry sequence or its inherited group sequence; empty means host default.</summary>
    public string EffectiveAutoTypeSequence => string.IsNullOrEmpty(AutoType.DefaultSequence)
        ? _pg?.EffectiveAutoTypeSequence ?? "" : AutoType.DefaultSequence;

    private KdbxDatabase? _db = null;
    private Group? _pg = null;

    /// <summary>
    /// Initializes a detached entry with a new identifier and current timestamps.
    /// </summary>
    public Entry() { }

    /// <summary>
    /// Gets the database containing this entry, or <see langword="null"/> when it is detached.
    /// </summary>
    public KdbxDatabase? Database => _db;

    /// <summary>
    /// Gets the group containing this entry, or <see langword="null"/> when it is detached.
    /// </summary>
    public Group? ParentGroup => _pg;

    /// <summary>
    /// Gets or sets the entry identifier.
    /// </summary>
    public Guid Uuid
    {
        get => _uuid;
        set
        {
            if (_uuid == value) return;
            var previous = _uuid;
            _uuid = value;
            _db?.ReindexEntry(this, previous);
        }
    }
    private Guid _uuid = Guid.NewGuid();

    /// <summary>
    /// Gets or sets the standard KeePass icon identifier.
    /// </summary>
    public int IconId { get; set; }

    /// <summary>
    /// Gets or sets the custom icon identifier.
    /// </summary>
    public Guid CustomIconUuid { get; set; }

    /// <summary>
    /// Gets or sets the foreground color in KDBX color notation.
    /// </summary>
    public string ForegroundColor { get; set; } = "";

    /// <summary>
    /// Gets or sets the background color in KDBX color notation.
    /// </summary>
    public string BackgroundColor { get; set; } = "";

    /// <summary>
    /// Gets or sets the URL override used by KeePass.
    /// </summary>
    public string OverrideUrl { get; set; } = "";

    /// <summary>
    /// Gets or sets the entry tags in their KDBX serialized form.
    /// </summary>
    public string Tags { get; set; } = "";

    /// <summary>
    /// Gets or sets the entry timestamps.
    /// </summary>
    public Times Times { get; set; } = Times.Create();

    /// <summary>
    /// Gets or sets the entry's named string fields.
    /// </summary>
    public Dictionary<string, EntryString> Strings { get; set; } = new();

    /// <summary>
    /// Gets or sets the binary attachments.
    /// </summary>
    public List<EntryBinary> Binaries { get; set; } = [];

    /// <summary>
    /// Gets or sets the auto-type configuration.
    /// </summary>
    public AutoType AutoType { get; set; } = new();

    /// <summary>
    /// Gets or sets previous snapshots of the entry.
    /// </summary>
    public List<Entry> History { get; set; } = [];

    /// <summary>
    /// Gets or sets the standard <c>Title</c> field.
    /// </summary>
    public string Title
    {
        get => Strings.GetValueOrDefault("Title")?.Value ?? "";
        set => SetString("Title", value, defaultProtected: false);
    }
    /// <summary>
    /// Gets or sets the standard <c>UserName</c> field.
    /// </summary>
    public string UserName
    {
        get => Strings.GetValueOrDefault("UserName")?.Value ?? "";
        set => SetString("UserName", value, defaultProtected: false);
    }
    /// <summary>
    /// Gets or sets the standard <c>Password</c> field.
    /// </summary>
    /// <remarks>New password fields follow the attached database memory-protection policy; detached entries default to protected.</remarks>
    public string Password
    {
        get => Strings.GetValueOrDefault("Password")?.Value ?? "";
        set => SetString("Password", value, defaultProtected: true);
    }
    /// <summary>
    /// Gets or sets the standard <c>URL</c> field.
    /// </summary>
    public string Url
    {
        get => Strings.GetValueOrDefault("URL")?.Value ?? "";
        set => SetString("URL", value, defaultProtected: false);
    }
    /// <summary>
    /// Gets or sets the standard <c>Notes</c> field.
    /// </summary>
    public string Notes
    {
        get => Strings.GetValueOrDefault("Notes")?.Value ?? "";
        set => SetString("Notes", value, defaultProtected: false);
    }

    private void SetString(string key, string value, bool defaultProtected)
    {
        if (Strings.TryGetValue(key, out var existing))
            existing.Value = value;
        else
        {
            bool protect = defaultProtected;
            if (_db is { } db)
            {
                var meta = db.Metadata;
                protect = key switch
                {
                    "Title" => meta.ProtectTitle ?? defaultProtected,
                    "UserName" => meta.ProtectUserName ?? defaultProtected,
                    "Password" => meta.ProtectPassword,
                    "URL" => meta.ProtectUrl ?? defaultProtected,
                    "Notes" => meta.ProtectNotes ?? defaultProtected,
                    _ => defaultProtected
                };
            }
            Strings[key] = new EntryString { Value = value, Protected = protect };
        }
    }

    // ── CRUD ──────────────────────────────────────────────────────────────────

    /// <summary>
    /// Removes the entry from its group, moving it to the recycle bin when enabled.
    /// </summary>
    /// <remarks>This method has no effect when the entry is detached.</remarks>
    public void Delete()
    {
        if (_pg == null) return;
        if (_db?.IsRecycleBinEnabled() == true && !_db.IsInRecycleBin(_pg))
        {
            MoveTo(_db.GetOrCreateRecycleBin());
        }
        else
        {
            _db?.RecordDeleted(Uuid);
            _pg.RemoveEntry(this);
        }
    }

    /// <summary>
    /// Moves the entry to another group.
    /// </summary>
    /// <param name="group">The destination group.</param>
    /// <exception cref="InvalidOperationException">The destination group cannot accept the entry.</exception>
    public void MoveTo(Group group)
    {
        ArgumentNullException.ThrowIfNull(group);
        if (ReferenceEquals(_pg, group)) return;
        if (_db != null && !ReferenceEquals(_db, group.Database))
            throw new InvalidOperationException("Cannot move an attached entry across database boundaries.");
        var previous = _pg;
        bool rememberParent = previous != null && _db?.CanRecordPreviousParent() == true;
        previous?.RemoveEntry(this);
        group.AddEntry(this);
        if (rememberParent) PreviousParentGroup = previous!.Uuid;
        Times.LocationChanged = global::KeePassXC.Kdbx.Times.UtcNowSeconds();
    }

    /// <summary>Restores this recycled entry to its previous parent, or to the root if unavailable.</summary>
    /// <param name="destination">Optional explicit destination outside the recycle bin.</param>
    public void RestoreFromRecycleBin(Group? destination = null)
    {
        var db = _db ?? throw new InvalidOperationException("Entry is not attached to a database.");
        if (!db.IsInRecycleBin(_pg)) throw new InvalidOperationException("Entry is not in the recycle bin.");
        MoveTo(db.ResolveRestoreDestination(PreviousParentGroup, destination, null));
    }

    /// <summary>
    /// Applies an update and records the previous state in entry history.
    /// </summary>
    /// <param name="update">The update to apply.</param>
    public void Update(Action<Entry> update)
    {
        var snapshot = DeepCopy();
        update(this);
        History.Add(snapshot);
        Times.LastModificationTime = global::KeePassXC.Kdbx.Times.UtcNowSeconds();
        TrimHistory();
        _db?.SetChanged();
    }

    /// <summary>
    /// Creates a detached deep copy with a new identifier and no history.
    /// </summary>
    /// <returns>The cloned entry.</returns>
    public Entry Clone()
    {
        var clone = DeepCopy();
        clone.Uuid = Guid.NewGuid();
        clone.History.Clear();
        return clone;
    }

    /// <summary>Restores a historical snapshot, first backing up the current state and retaining the live UUID and location.</summary>
    /// <param name="index">The zero-based history index.</param>
    public void RestoreHistory(int index)
    {
        var snapshot = History[index].DeepCopy();
        Update(entry =>
        {
            entry.IconId = snapshot.IconId;
            entry.CustomIconUuid = snapshot.CustomIconUuid;
            entry.ForegroundColor = snapshot.ForegroundColor;
            entry.BackgroundColor = snapshot.BackgroundColor;
            entry.OverrideUrl = snapshot.OverrideUrl;
            entry.Tags = snapshot.Tags;
            entry.QualityCheck = snapshot.QualityCheck;
            entry.CustomData = snapshot.CustomData;
            entry.Strings = snapshot.Strings;
            entry.Binaries = snapshot.Binaries;
            entry.AutoType = snapshot.AutoType;
            entry.Times.ExpiryTime = snapshot.Times.ExpiryTime;
            entry.Times.Expires = snapshot.Times.Expires;
        });
    }

    // ── Internal ──────────────────────────────────────────────────────────────

    internal void SetDatabase(KdbxDatabase? db) { _db = db; }
    internal void SetParentGroup(Group? group) { _pg = group; }

    // ── Private ───────────────────────────────────────────────────────────────

    // Full copy preserving UUID — used for history snapshots and as base for Clone.
    // Does not copy _db/_pg references.
    private Entry DeepCopy()
    {
        var copy = new Entry
        {
            Uuid = this.Uuid,
            IconId = this.IconId,
            CustomIconUuid = this.CustomIconUuid,
            ForegroundColor = this.ForegroundColor,
            BackgroundColor = this.BackgroundColor,
            OverrideUrl = this.OverrideUrl,
            Tags = this.Tags,
            Times = this.Times.Clone(),
            QualityCheck = this.QualityCheck,
            PreviousParentGroup = this.PreviousParentGroup,
            CustomData = this.CustomData.Select(item => item.Copy()).ToList(),
            AutoType = CloneAutoType(this.AutoType),
        };
        foreach (var (k, v) in this.Strings)
            copy.Strings[k] = new EntryString { Value = v.Value, Protected = v.Protected };
        foreach (var b in this.Binaries)
            copy.Binaries.Add(new EntryBinary { Name = b.Name, Data = b.Data[..], IsProtected = b.IsProtected });
        // History is intentionally not copied — snapshots must not nest.
        return copy;
    }

    private void TrimHistory()
    {
        int maxItems = _db?.Metadata.HistoryMaxItems ?? 10;
        long maxSize = _db?.Metadata.HistoryMaxSize ?? 6_291_456;
        while (maxItems >= 0 && History.Count > maxItems) RemoveOldest();
        if (maxSize < 0) return;
        long size = 0;
        foreach (var item in History) size = checked(size + item.EstimateHistorySize());
        while (History.Count != 0 && size > maxSize) size -= RemoveOldest().EstimateHistorySize();

        Entry RemoveOldest()
        {
            int index = 0;
            for (int i = 1; i < History.Count; i++)
                if (History[i].Times.LastModificationTime < History[index].Times.LastModificationTime) index = i;
            var item = History[index];
            History.RemoveAt(index);
            return item;
        }
    }

    // An explicit deterministic estimate, not CLR allocation accounting or KeePass's exact estimator.
    private long EstimateHistorySize()
    {
        long size = 256;
        Add(ForegroundColor); Add(BackgroundColor); Add(OverrideUrl); Add(Tags); Add(AutoType.DefaultSequence);
        foreach (var (key, value) in Strings) { Add(key); Add(value.Value); size += 32; }
        foreach (var bin in Binaries) { Add(bin.Name); size += bin.Data.LongLength + 32; }
        foreach (var item in CustomData) { Add(item.Key); Add(item.Value); size += 32; }
        foreach (var association in AutoType.Associations) { Add(association.Window); Add(association.Sequence); size += 32; }
        return size;
        void Add(string value) => size += (long)value.Length * sizeof(char);
    }

    private static AutoType CloneAutoType(AutoType at) => new()
    {
        Enabled = at.Enabled,
        DataTransferObfuscation = at.DataTransferObfuscation,
        DefaultSequence = at.DefaultSequence,
        Associations = at.Associations
            .Select(a => new AutoTypeAssociation { Window = a.Window, Sequence = a.Sequence })
            .ToList(),
    };
}
