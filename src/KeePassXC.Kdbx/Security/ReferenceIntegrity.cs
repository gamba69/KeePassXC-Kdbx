namespace KeePassXC.Kdbx;

// Reference diagnostics are deliberately non-destructive. In particular, KeePass
// can keep historical/UI UUIDs after the target has been deleted. Do not silently
// clear these links or treat every stale link as an unsupported format.
internal static class ReferenceIntegrity
{
    internal static string[] Inspect(KdbxDatabase db, KdbxResourceLimits limits, CancellationToken ct)
    {
        var issues = new SortedSet<string>(StringComparer.Ordinal);
        var groups = new HashSet<Guid>();
        var live = new HashSet<Guid>();
        var icons = new HashSet<Guid>();
        var deleted = new HashSet<Guid>();
        var seen = new HashSet<object>(ReferenceEqualityComparer.Instance);
        var nodes = new List<object>();
        var pending = new Stack<(object Node, int Depth, Guid? HistoryOwner)>();
        long count = 0;
        foreach (var icon in db.Metadata.CustomIcons)
        {
            Charge();
            if (icon.Uuid == Guid.Empty || !icons.Add(icon.Uuid)) issues.Add("Reference.InvalidIconUuid");
        }
        pending.Push((db.RootGroup, 2, null));
        while (pending.TryPop(out var item))
        {
            Charge();
            if (item.Depth > limits.MaxXmlDepth || !seen.Add(item.Node))
                throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX reference scan complexity limit exceeded.");
            nodes.Add(item.Node);
            if (item.Node is Group group)
            {
                groups.Add(group.Uuid);
                Live(group.Uuid);
                foreach (var child in group.Children) Push(child, item.Depth + 1, null);
            }
            else if (item.Node is Entry entry)
            {
                if (item.HistoryOwner is { } owner)
                {
                    if (entry.Uuid != owner) issues.Add("Reference.HistoryUuidMismatch");
                }
                else Live(entry.Uuid);
                foreach (var history in entry.History) Push(history, item.Depth + 2, entry.Uuid);
            }
        }
        foreach (var item in db.DeletedObjects)
        {
            Charge();
            if (item.Uuid == Guid.Empty || !deleted.Add(item.Uuid)) issues.Add("Reference.InvalidDeletedUuid");
            if (live.Contains(item.Uuid)) issues.Add("Reference.LiveTombstone");
        }
        Check(db.Metadata.RecycleBinUuid, groups, "Reference.RecycleBinMissing");
        Check(db.Metadata.EntryTemplatesGroup, groups, "Reference.TemplatesGroupMissing");
        Check(db.Metadata.LastSelectedGroup, groups, "Reference.LastSelectedGroupMissing");
        Check(db.Metadata.LastTopVisibleGroup, groups, "Reference.LastTopVisibleGroupMissing");
        foreach (var node in nodes)
        {
            ct.ThrowIfCancellationRequested();
            if (node is Group group)
            {
                Check(group.CustomIconUuid, icons, "Reference.CustomIconMissing");
                Check(group.PreviousParentGroup, groups, "Reference.PreviousParentMissing");
                if (group.LastTopVisibleEntry is { } id && id != Guid.Empty &&
                    !group.Entries.Any(candidate => candidate.Uuid == id)) issues.Add("Reference.LastTopVisibleEntryMissing");
            }
            else if (node is Entry entry)
            {
                Check(entry.CustomIconUuid, icons, "Reference.CustomIconMissing");
                Check(entry.PreviousParentGroup, groups, "Reference.PreviousParentMissing");
            }
        }
        return issues.ToArray();

        void Check(Guid? id, HashSet<Guid> targets, string code)
        {
            if (id is { } value && value != Guid.Empty && !targets.Contains(value)) issues.Add(code);
        }
        void Live(Guid id)
        {
            if (id == Guid.Empty || !live.Add(id)) issues.Add("Reference.InvalidLiveUuid");
            if (icons.Contains(id)) issues.Add("Reference.IconUuidCollision");
        }
        void Charge()
        {
            ct.ThrowIfCancellationRequested();
            if (++count > limits.MaxXmlNodes) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX reference scan node limit exceeded.");
        }
        void Push(object node, int depth, Guid? historyOwner)
        {
            if (count + pending.Count >= limits.MaxXmlNodes) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX reference scan node limit exceeded.");
            pending.Push((node, depth, historyOwner));
        }
    }
}
