using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;

namespace KeePassXC.Kdbx;

/// <summary>
/// Represents a group of entries and child groups in a KDBX database.
/// </summary>
public class Group
{
    /// <summary>Gets or sets the optional KDBX DefaultAutoTypeSequence value.</summary>
    public string? DefaultAutoTypeSequence { get; set; }

    /// <summary>Gets or sets the optional KDBX LastTopVisibleEntry value.</summary>
    public Guid? LastTopVisibleEntry { get; set; }

    /// <summary>Gets or sets the optional KDBX PreviousParentGroup value.</summary>
    public Guid? PreviousParentGroup { get; set; }

    /// <summary>Gets or sets the optional KDBX Tags value.</summary>
    public string? Tags { get; set; }

    /// <summary>Gets or sets the encrypted custom data items.</summary>
    public List<CustomDataItem> CustomData { get; set; } = [];


    private KdbxDatabase? _db = null;
    private Group? _pg = null;

    /// <summary>
    /// Initializes a detached group with a new identifier and current timestamps.
    /// </summary>
    public Group() { }

    /// <summary>
    /// Gets the database containing this group, or <see langword="null"/> when it is detached.
    /// </summary>
    public KdbxDatabase? Database => _db;

    /// <summary>
    /// Gets the parent group, or <see langword="null"/> for a root or detached group.
    /// </summary>
    public Group? ParentGroup => _pg;

    /// <summary>
    /// Gets or sets the group identifier.
    /// </summary>
    public Guid Uuid { get; set; } = Guid.NewGuid();

    /// <summary>
    /// Gets or sets the group name.
    /// </summary>
    public string Name { get; set; } = "";

    /// <summary>
    /// Gets or sets the group notes.
    /// </summary>
    public string Notes { get; set; } = "";

    /// <summary>
    /// Gets or sets the standard KeePass icon identifier.
    /// </summary>
    public int IconId { get; set; }

    /// <summary>
    /// Gets or sets the custom icon identifier.
    /// </summary>
    public Guid CustomIconUuid { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the group is expanded in the user interface.
    /// </summary>
    public bool IsExpanded { get; set; } = true;

    /// <summary>
    /// Gets or sets the nullable auto-type policy inherited by descendants.
    /// </summary>
    public bool? EnableAutoType { get; set; }

    /// <summary>
    /// Gets or sets the nullable search policy inherited by descendants.
    /// </summary>
    public bool? EnableSearching { get; set; }

    /// <summary>
    /// Gets or sets the group timestamps.
    /// </summary>
    public Times Times { get; set; } = Times.Create();

    private readonly List<Entry> _entries = [];
    private readonly List<Group> _groups = [];
    private readonly List<object> _children = [];

    /// <summary>Gets the direct Entry and Group children in their original mixed order.</summary>
    public ReadOnlyCollection<object> Children => _children.AsReadOnly();

    /// <summary>Gets the inherited auto-type policy (enabled if no ancestor overrides it).</summary>
    public bool EffectiveAutoTypeEnabled => ResolvePolicy(g => g.EnableAutoType);

    /// <summary>Gets the inherited search policy (enabled if no ancestor overrides it).</summary>
    public bool EffectiveSearchingEnabled => ResolvePolicy(g => g.EnableSearching);

    /// <summary>Gets the nearest non-empty inherited default auto-type sequence, or an empty string.</summary>
    public string EffectiveAutoTypeSequence
    {
        get
        {
            for (Group? current = this; current != null; current = current.ParentGroup)
                if (!string.IsNullOrEmpty(current.DefaultAutoTypeSequence)) return current.DefaultAutoTypeSequence;
            return "";
        }
    }

    private bool ResolvePolicy(Func<Group, bool?> policy)
    {
        for (Group? current = this; current != null; current = current.ParentGroup)
            if (policy(current) is { } value) return value;
        return true;
    }

    /// <summary>Changes the position of an existing direct child within the mixed child list.</summary>
    /// <param name="child">The direct entry or group.</param>
    /// <param name="index">The final zero-based position.</param>
    public void ReorderChild(object child, int index)
    {
        ArgumentNullException.ThrowIfNull(child);
        int old = _children.IndexOf(child);
        if (old < 0) throw new ArgumentException("Object is not a direct child.", nameof(child));
        if (index < 0 || index >= _children.Count) throw new ArgumentOutOfRangeException(nameof(index));
        if (old == index) return;
        _children.RemoveAt(old);
        _children.Insert(index, child);
        _entries.Clear();
        _groups.Clear();
        foreach (var item in _children)
        {
            if (item is Entry entry) _entries.Add(entry);
            else _groups.Add((Group)item);
        }
        if (child is Entry e) e.Times.LocationChanged = global::KeePassXC.Kdbx.Times.UtcNowSeconds();
        else ((Group)child).Times.LocationChanged = global::KeePassXC.Kdbx.Times.UtcNowSeconds();
        _db?.SetChanged();
    }

    /// <summary>
    /// Gets a read-only view of the entries directly contained by this group.
    /// </summary>
    public ReadOnlyCollection<Entry> Entries => _entries.AsReadOnly();

    /// <summary>
    /// Gets a read-only view of the child groups directly contained by this group.
    /// </summary>
    public ReadOnlyCollection<Group> Groups => _groups.AsReadOnly();

    // ── CRUD ──────────────────────────────────────────────────────────────────

    /// <summary>
    /// Adds a detached entry to this group.
    /// </summary>
    /// <param name="entry">The entry to add.</param>
    /// <exception cref="InvalidOperationException">The entry already belongs to a group.</exception>
    public void AddEntry(Entry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (entry.ParentGroup != null)
            throw new InvalidOperationException("Entry is already in a group.");
        _entries.Add(entry);
        _children.Add(entry);
        entry.SetDatabase(_db);
        entry.SetParentGroup(this);
        if (_db != null)
        {
            _db.IndexEntry(entry);
            _db.SetChanged();
        }
    }

    /// <summary>
    /// Removes an entry from this group.
    /// </summary>
    /// <param name="entry">The entry to remove.</param>
    /// <exception cref="InvalidOperationException">The entry does not belong to this group.</exception>
    public void RemoveEntry(Entry entry)
    {
        if (entry.ParentGroup != this)
            throw new InvalidOperationException("Entry is not in this group.");
        _entries.Remove(entry);
        _children.Remove(entry);
        if (LastTopVisibleEntry == entry.Uuid) LastTopVisibleEntry = Guid.Empty;
        entry.SetParentGroup(null);
        if (_db != null)
        {
            _db.UnindexEntry(entry);
            entry.SetDatabase(null);
            _db.SetChanged();
        }
    }

    /// <summary>
    /// Adds a detached child group to this group.
    /// </summary>
    /// <param name="group">The child group to add.</param>
    /// <exception cref="InvalidOperationException">The group already has a parent.</exception>
    public void AddGroup(Group group)
    {
        ArgumentNullException.ThrowIfNull(group);
        if (ReferenceEquals(this, group) || group.IsAncestorOf(this))
            throw new InvalidOperationException("A group cannot contain itself or an ancestor.");
        if (group.ParentGroup != null || group._db != null)
            throw new InvalidOperationException("Group is already in a database or group.");
        _groups.Add(group);
        _children.Add(group);
        group.SetParentGroup(this);
        group.SetDatabaseRecursive(_db);
        if (_db != null)
        {
            _db.IndexGroup(group);
            _db.SetChanged();
        }
    }

    /// <summary>
    /// Removes a child group from this group.
    /// </summary>
    /// <param name="group">The child group to remove.</param>
    /// <exception cref="InvalidOperationException">The group is not a child of this group.</exception>
    public void RemoveGroup(Group group)
    {
        if (group.ParentGroup != this)
            throw new InvalidOperationException("Group is not in this group.");
        _groups.Remove(group);
        _children.Remove(group);
        group.SetParentGroup(null);
        if (_db != null)
        {
            _db.UnindexGroup(group);
            group.SetDatabaseRecursive(null);
            _db.SetChanged();
        }
    }

    // ── Navigation ────────────────────────────────────────────────────────────

    /// <summary>
    /// Removes the group from its parent, moving it to the recycle bin when enabled.
    /// </summary>
    /// <remarks>This method has no effect when the group has no parent.</remarks>
    public void Delete()
    {
        if (_pg == null) return;
        if (_db?.IsRecycleBinEnabled() == true && !_db.IsInRecycleBin(this))
        {
            var bin = _db.GetOrCreateRecycleBin();
            if (IsAncestorOf(bin)) throw new InvalidOperationException("Cannot recycle a group containing the recycle bin.");
            MoveTo(bin);
        }
        else
        {
            if (_db is { } db)
            {
                var pending = new Stack<Group>();
                pending.Push(this);
                while (pending.TryPop(out var group))
                {
                    db.RecordDeleted(group.Uuid);
                    db.ClearDeletedGroupReferences(group.Uuid);
                    foreach (var entry in group.Entries) db.RecordDeleted(entry.Uuid);
                    foreach (var child in group.Groups) pending.Push(child);
                }
            }
            _pg.RemoveGroup(this);
        }
    }

    /// <summary>
    /// Moves the group under another parent.
    /// </summary>
    /// <param name="parent">The destination parent group.</param>
    /// <exception cref="InvalidOperationException">
    /// The destination is this group or one of its descendants, or cannot accept the group.
    /// </exception>
    public void MoveTo(Group parent)
    {
        ArgumentNullException.ThrowIfNull(parent);
        if (parent == this)
            throw new InvalidOperationException("Cannot move a group into itself.");
        if (this.IsAncestorOf(parent))
            throw new InvalidOperationException("Cannot move a group into one of its descendants.");
        if (ReferenceEquals(_pg, parent)) return;
        if (_db != null && (_pg is null || !ReferenceEquals(_db, parent.Database)))
            throw new InvalidOperationException("Cannot move a database root or move a group across database boundaries.");
        if (_db?.GetRecycleBin() == this) throw new InvalidOperationException("Cannot move the recycle bin.");
        var previous = _pg;
        bool rememberParent = previous != null && _db?.CanRecordPreviousParent() == true;
        previous?.RemoveGroup(this);
        parent.AddGroup(this);
        if (rememberParent) PreviousParentGroup = previous!.Uuid;
        Times.LocationChanged = global::KeePassXC.Kdbx.Times.UtcNowSeconds();
    }

    /// <summary>Restores this recycled group to its previous parent, or to the root if that parent is unavailable.</summary>
    /// <param name="destination">Optional explicit destination outside the recycle bin.</param>
    public void RestoreFromRecycleBin(Group? destination = null)
    {
        var db = _db ?? throw new InvalidOperationException("Group is not attached to a database.");
        if (!db.IsInRecycleBin(this) || ReferenceEquals(this, db.GetRecycleBin()))
            throw new InvalidOperationException("Group is not a recyclable item.");
        MoveTo(db.ResolveRestoreDestination(PreviousParentGroup, destination, this));
    }

    /// <summary>
    /// Creates a detached deep copy of this group and all descendants with new identifiers.
    /// </summary>
    /// <returns>The cloned group hierarchy.</returns>
    public Group Clone()
    {
        var clone = new Group
        {
            Uuid = Guid.NewGuid(),
            Name = this.Name,
            Notes = this.Notes,
            IconId = this.IconId,
            CustomIconUuid = this.CustomIconUuid,
            IsExpanded = this.IsExpanded,
            EnableAutoType = this.EnableAutoType,
            EnableSearching = this.EnableSearching,
            Times = this.Times.Clone(),
            DefaultAutoTypeSequence = this.DefaultAutoTypeSequence,
            LastTopVisibleEntry = this.LastTopVisibleEntry.HasValue ? Guid.Empty : null,
            PreviousParentGroup = this.PreviousParentGroup,
            Tags = this.Tags,
            CustomData = this.CustomData.Select(item => item.Copy()).ToList(),
        };
        foreach (var child in _children)
        {
            if (child is Entry entry)
            {
                var copy = entry.Clone();
                clone.AddEntry(copy);
                if (LastTopVisibleEntry == entry.Uuid) clone.LastTopVisibleEntry = copy.Uuid;
            }
            else clone.AddGroup(((Group)child).Clone());
        }
        return clone;
    }

    // ── Search ────────────────────────────────────────────────────────────────

    /// <summary>
    /// Finds the first descendant entry whose title exactly matches the specified value.
    /// </summary>
    /// <param name="title">The title to find.</param>
    /// <returns>The first matching entry, or <see langword="null"/> if no match is found.</returns>
    public Entry? FindEntry(string title) =>
        FindEntry(e => e.Title == title);

    /// <summary>
    /// Finds the first descendant entry that satisfies a predicate.
    /// </summary>
    /// <param name="predicate">The condition used to select an entry.</param>
    /// <returns>The first matching entry, or <see langword="null"/> if no match is found.</returns>
    public Entry? FindEntry(Func<Entry, bool> predicate)
    {
        foreach (var entry in _entries)
            if (predicate(entry)) return entry;
        foreach (var sub in _groups)
        {
            var found = sub.FindEntry(predicate);
            if (found != null) return found;
        }
        return null;
    }

    /// <summary>
    /// Enumerates all descendant entries that satisfy a predicate.
    /// </summary>
    /// <param name="predicate">The condition used to select entries.</param>
    /// <returns>A depth-first sequence of matching entries.</returns>
    public IEnumerable<Entry> FindAllEntries(Func<Entry, bool> predicate)
    {
        foreach (var entry in _entries)
            if (predicate(entry)) yield return entry;
        foreach (var sub in _groups)
            foreach (var e in sub.FindAllEntries(predicate))
                yield return e;
    }

    /// <summary>
    /// Finds the first descendant group whose name exactly matches the specified value.
    /// </summary>
    /// <param name="name">The group name to find.</param>
    /// <returns>The first matching group, or <see langword="null"/> if no match is found.</returns>
    public Group? FindGroup(string name) =>
        FindGroup(g => g.Name == name);

    /// <summary>
    /// Finds the first descendant group that satisfies a predicate.
    /// </summary>
    /// <param name="predicate">The condition used to select a group.</param>
    /// <returns>The first matching group, or <see langword="null"/> if no match is found.</returns>
    public Group? FindGroup(Func<Group, bool> predicate)
    {
        foreach (var sub in _groups)
        {
            if (predicate(sub)) return sub;
            var found = sub.FindGroup(predicate);
            if (found != null) return found;
        }
        return null;
    }

    /// <summary>
    /// Enumerates all descendant groups that satisfy a predicate.
    /// </summary>
    /// <param name="predicate">The condition used to select groups.</param>
    /// <returns>A depth-first sequence of matching groups.</returns>
    public IEnumerable<Group> FindAllGroups(Func<Group, bool> predicate)
    {
        foreach (var sub in _groups)
        {
            if (predicate(sub)) yield return sub;
            foreach (var g in sub.FindAllGroups(predicate))
                yield return g;
        }
    }

    /// <summary>
    /// Determines whether this group is an ancestor of another group.
    /// </summary>
    /// <param name="group">The possible descendant.</param>
    /// <returns><see langword="true"/> if this group is an ancestor; otherwise, <see langword="false"/>.</returns>
    public bool IsAncestorOf(Group group)
    {
        for (var current = group._pg; current != null; current = current._pg)
        {
            if (ReferenceEquals(current, this)) return true;
        }
        return false;
    }

    // ── Internal ──────────────────────────────────────────────────────────────

    internal void SetDatabase(KdbxDatabase? db) { _db = db; }
    internal void SetParentGroup(Group? group) { _pg = group; }

    internal void SetDatabaseRecursive(KdbxDatabase? db)
    {
        _db = db;
        foreach (var entry in _entries)
            entry.SetDatabase(db);
        foreach (var sub in _groups)
            sub.SetDatabaseRecursive(db);
    }
}
