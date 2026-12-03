namespace KeePassXC.Kdbx;

internal static class WriteModelValidation
{
    internal static void Validate(KdbxDatabase db, KdbxResourceLimits limits, CancellationToken ct, KdbxVersion? target = null, PreservedContent? projection = null)
    {
        var preserved = projection ?? db.Preserved;
        var pending = new Stack<(object Node, int Depth, bool History)>();
        var identities = new HashSet<Guid>();
        var seen = new HashSet<object>(ReferenceEqualityComparer.Instance);
        long nodes = 0;
        long binaryBytes = 0;
        long binaryCount = 0;
        long textCharacters = 0;
        pending.Push((db.RootGroup, 2, false));
        if (db.Metadata.HistoryMaxItems < -1 || db.Metadata.HistoryMaxSize < -1 ||
            db.Metadata.MasterKeyChangeRec is < -1 || db.Metadata.MasterKeyChangeForce is < -1)
            throw KdbxFailure.Mark(KdbxErrorCode.Format, "Invalid KDBX metadata policy.");
        ChargeText(db.Metadata.Name);
        ChargeText(db.Metadata.Description);
        ChargeText(db.Metadata.DefaultUserName);
        ChargeText(db.Metadata.Generator);
        ChargeText(db.Metadata.Color);
        ChargeCustom(db.Metadata.CustomData);
        foreach (var item in db.DeletedObjects)
        {
            ct.ThrowIfCancellationRequested();
            if (++nodes > limits.MaxXmlNodes) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "Model node limit exceeded.");
        }
        foreach (var binary in preserved.OrphanBinaries)
        {
            ct.ThrowIfCancellationRequested();
            Charge(binary.Data);
        }
        for (int id = 0; id < preserved.PinnedBinaries.Count; id++)
        {
            ct.ThrowIfCancellationRequested();
            if (!preserved.IsBinaryHole(id)) Charge(preserved.PinnedBinaries[id].Data);
        }
        foreach (var icon in db.Metadata.CustomIcons) { ChargeIdentity(icon.Uuid); Charge(icon.Data); ChargeText(icon.Name); }
        while (pending.TryPop(out var item))
        {
            ct.ThrowIfCancellationRequested();
            // Bound recursive group/history traversal before recursive XML serialization.
            if (item.Depth > limits.MaxXmlDepth || ++nodes > limits.MaxXmlNodes || !seen.Add(item.Node))
                throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX model complexity limit exceeded or repeated model object.");
            if (item.Node is Group group)
            {
                ChargeIdentity(group.Uuid);
                if (group.IconId < 0) throw KdbxFailure.Mark(KdbxErrorCode.Format, "Invalid KDBX group icon ID.");
                ChargeText(group.Name);
                ChargeText(group.Notes);
                ChargeText(group.DefaultAutoTypeSequence);
                ChargeText(group.Tags);
                ChargeCustom(group.CustomData);
                foreach (var sub in group.Groups) pending.Push((sub, item.Depth + 1, false));
                foreach (var childEntry in group.Entries) pending.Push((childEntry, item.Depth + 1, false));
            }
            else if (item.Node is Entry entry)
            {
                if (!item.History) ChargeIdentity(entry.Uuid);
                if (entry.IconId < 0 || entry.AutoType.DataTransferObfuscation is not (0 or 1))
                    throw KdbxFailure.Mark(KdbxErrorCode.Format, "Invalid KDBX entry icon or auto-type policy.");
                ChargeText(entry.ForegroundColor);
                ChargeText(entry.BackgroundColor);
                ChargeText(entry.OverrideUrl);
                ChargeText(entry.Tags);
                ChargeCustom(entry.CustomData);
                ChargeText(entry.AutoType.DefaultSequence);
                foreach (var association in entry.AutoType.Associations)
                {
                    ChargeText(association.Window);
                    ChargeText(association.Sequence);
                }
                foreach (var (key, value) in entry.Strings)
                {
                    ChargeText(key);
                    ChargeText(value.Value, value.Protected);
                }
                foreach (var binary in entry.Binaries)
                {
                    ChargeText(binary.Name);
                    if ((target?.Major == 3 || (target is null && db.Settings.Format == KdbxFormat.Kdbx3)) && binary.IsProtected)
                        throw KdbxFailure.Mark(KdbxErrorCode.DataLossRisk, "KDBX 3 cannot preserve binary protection flags.");
                    // Reopening materializes independent arrays per occurrence even when
                    // the encrypted pool deduplicates by value or the host aliases arrays.
                    Charge(binary.Data);
                }
                foreach (var history in entry.History) pending.Push((history, item.Depth + 2, true));
            }
            if ((long)pending.Count + nodes > limits.MaxXmlNodes)
                throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX model node limit exceeded.");
        }

        void ChargeIdentity(Guid uuid)
        {
            ct.ThrowIfCancellationRequested();
            if (uuid == Guid.Empty || !identities.Add(uuid))
                throw KdbxFailure.Mark(KdbxErrorCode.Format, "Empty or duplicate live KDBX object identifier.");
        }

        void ChargeCustom(List<CustomDataItem> items)
        {
            var keys = new HashSet<string>(StringComparer.Ordinal);
            foreach (var item in items)
            {
                ct.ThrowIfCancellationRequested();
                if (++nodes > limits.MaxXmlNodes) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "Model node limit exceeded.");
                if (!keys.Add(item.Key)) throw KdbxFailure.Mark(KdbxErrorCode.DataLossRisk, "Duplicate custom data key.");
                ChargeText(item.Key);
                ChargeText(item.Value);
            }
        }

        void ChargeText(string? value, bool protectedValue = false)
        {
            ct.ThrowIfCancellationRequested();
            if ((textCharacters += value?.Length ?? 0) > limits.MaxXmlCharacters)
                throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX model text budget exceeded.");
            if (value is not null) StrictText.Validate(value, protectedValue);
        }

        void Charge(byte[] data)
        {
            if (++binaryCount > limits.MaxBinaries || (binaryBytes += data.Length) > limits.MaxBinaryBytes)
                throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX model binary budget exceeded.");
        }
    }
}
