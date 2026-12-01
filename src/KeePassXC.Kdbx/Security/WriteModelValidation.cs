namespace KeePassXC.Kdbx;

internal static class WriteModelValidation
{
    internal static void Validate(KdbxDatabase db, KdbxResourceLimits limits, CancellationToken ct)
    {
        var pending = new Stack<(object Node, int Depth)>();
        var seen = new HashSet<object>(ReferenceEqualityComparer.Instance);
        long nodes = 0;
        long binaryBytes = 0;
        long binaryCount = 0;
        var uniqueBinaries = new HashSet<(byte[] Data, bool Protected)>();
        pending.Push((db.RootGroup, 2));
        foreach (var icon in db.Metadata.CustomIcons) Charge(icon.Data);
        while (pending.TryPop(out var item))
        {
            ct.ThrowIfCancellationRequested();
            // Bound recursive group/history traversal before the XML writer builds its DOM.
            if (item.Depth > limits.MaxXmlDepth || ++nodes > limits.MaxXmlNodes || !seen.Add(item.Node))
                throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX model complexity limit exceeded or repeated model object.");
            if (item.Node is Group group)
            {
                foreach (var sub in group.Groups) pending.Push((sub, item.Depth + 1));
                foreach (var childEntry in group.Entries) pending.Push((childEntry, item.Depth + 1));
            }
            else if (item.Node is Entry entry)
            {
                foreach (var binary in entry.Binaries)
                {
                    if (db.Settings.Format == KdbxFormat.Kdbx3 && binary.IsProtected)
                        throw KdbxFailure.Mark(KdbxErrorCode.DataLossRisk, "KDBX 3 cannot preserve binary protection flags.");
                    if (uniqueBinaries.Add((binary.Data, binary.IsProtected))) Charge(binary.Data);
                }
                foreach (var history in entry.History) pending.Push((history, item.Depth + 2));
            }
            if ((long)pending.Count + nodes > limits.MaxXmlNodes)
                throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX model node limit exceeded.");
        }

        void Charge(byte[] data)
        {
            if (++binaryCount > limits.MaxBinaries || (binaryBytes += data.Length) > limits.MaxBinaryBytes)
                throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX model binary budget exceeded.");
        }
    }
}
