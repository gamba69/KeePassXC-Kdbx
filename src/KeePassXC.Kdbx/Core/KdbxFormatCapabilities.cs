namespace KeePassXC.Kdbx;

/// <summary>Determines how a save selects the KDBX wire version.</summary>
public enum KdbxSaveVersionMode
{
    /// <summary>Preserve the source version unless the legacy Format setting changes generation.</summary>
    Preserve,
    /// <summary>Select the oldest writable version compatible with the represented model and settings.</summary>
    MinimumCompatible,
    /// <summary>Select the latest writable version without changing cryptographic settings.</summary>
    Latest,
    /// <summary>Use the exact version specified by KdbxSettings.TargetVersion.</summary>
    Explicit
}

/// <summary>Central wire-version policy. A readable version is not necessarily losslessly writable.</summary>
public static class KdbxFormatCapabilities
{
    /// <summary>Gets the newest implemented wire version.</summary>
    public static KdbxVersion Latest => new(4, 1);

    /// <summary>Whether the major version can be parsed. Unknown minor versions are read-only.</summary>
    public static bool CanRead(KdbxVersion version) => version.Major is 3 or 4;

    /// <summary>Whether the exact wire version is eligible for output, subject to model validation.</summary>
    public static bool CanWrite(KdbxVersion version) => version.Major switch
    {
        3 => version.Minor == 1,
        4 => version.Minor <= 1,
        _ => false
    };

    /// <summary>Whether the wire version supports Argon2, inner headers, and protected binary flags.</summary>
    public static bool SupportsV4Features(KdbxVersion version) => CanWrite(version) && version.Major == 4;

    /// <summary>Whether the wire version supports named icons, group tags and other 4.1 features.</summary>
    public static bool SupportsV41Features(KdbxVersion version) => CanWrite(version) && version.Major == 4 && version.Minor == 1;

    internal static KdbxVersion ForGeneration(KdbxFormat format) => format switch
    {
        KdbxFormat.Kdbx3 => new(3, 1),
        KdbxFormat.Kdbx4 => Latest,
        _ => throw new InvalidOperationException("Unknown KDBX generation.")
    };

    internal static KdbxVersion Select(KdbxDatabase db, KdbxVersion minimum) => db.Settings.SaveVersionMode switch
    {
        KdbxSaveVersionMode.Preserve => db.Version.IsZero || ForGeneration(db.Settings.Format).Major != db.Version.Major
            ? ForGeneration(db.Settings.Format) : db.Version,
        KdbxSaveVersionMode.MinimumCompatible => minimum,
        KdbxSaveVersionMode.Latest => Latest,
        KdbxSaveVersionMode.Explicit => db.Settings.TargetVersion ?? throw new InvalidOperationException("Explicit mode requires TargetVersion."),
        _ => throw new InvalidOperationException("Unknown KDBX save version mode.")
    };

    // Stable, non-secret feature identifiers, never names or values from a vault.
    internal static (KdbxVersion Target, string[] Issues) Assess(KdbxDatabase db, KdbxResourceLimits limits, CancellationToken ct, PreservedContent? projection = null)
    {
        var preserved = projection ?? db.Preserved;
        bool protectedBinary = false;
        bool namedIcon = false;
        bool xmlV4 = db.Metadata.SettingsChanged.HasValue;
        bool xmlV41 = false;
        bool unsupportedCustomTime = false;
        bool subsecondTimestamp = false;
        bool duplicateBinaryName = false;
        long nodes = 0;
        foreach (var date in new[] { db.Metadata.SettingsChanged, db.Metadata.NameChanged, db.Metadata.DescriptionChanged,
            db.Metadata.DefaultUserNameChanged, db.Metadata.MasterKeyChanged, db.Metadata.RecycleBinChanged, db.Metadata.EntryTemplatesGroupChanged })
            if (date is { } value) subsecondTimestamp |= HasSubsecond(value);
        ScanCustom(db.Metadata.CustomData, true);
        foreach (var item in db.DeletedObjects)
        {
            ct.ThrowIfCancellationRequested();
            if (++nodes > limits.MaxXmlNodes) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "Model node limit exceeded.");
            subsecondTimestamp |= HasSubsecond(item.DeletionTime);
        }
        foreach (var icon in db.Metadata.CustomIcons)
        {
            ct.ThrowIfCancellationRequested();
            if (++nodes > limits.MaxXmlNodes) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "Model node limit exceeded.");
            namedIcon |= !string.IsNullOrEmpty(icon.Name) || icon.LastModificationTime.HasValue;
            if (icon.LastModificationTime is { } modified) subsecondTimestamp |= HasSubsecond(modified);
        }
        var pending = new Stack<(object Node, int Depth)>();
        var seen = new HashSet<object>(ReferenceEqualityComparer.Instance);
        pending.Push((db.RootGroup, 2));
        while (pending.TryPop(out var item))
        {
            ct.ThrowIfCancellationRequested();
            if (++nodes > limits.MaxXmlNodes || item.Depth > limits.MaxXmlDepth || !seen.Add(item.Node))
                throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "Model complexity limit exceeded.");
            if (item.Node is Group group)
            {
                subsecondTimestamp |= HasSubsecondTimes(group.Times);
                xmlV4 |= group.CustomData.Count != 0;
                xmlV41 |= group.PreviousParentGroup.HasValue || group.Tags is not null;
                ScanCustom(group.CustomData, false);
                foreach (var child in group.Groups) Push(child, item.Depth + 1);
                foreach (var childEntry in group.Entries) Push(childEntry, item.Depth + 1);
            }
            else if (item.Node is Entry entry)
            {
                subsecondTimestamp |= HasSubsecondTimes(entry.Times);
                xmlV4 |= entry.CustomData.Count != 0;
                xmlV41 |= entry.PreviousParentGroup.HasValue || entry.QualityCheck.HasValue;
                ScanCustom(entry.CustomData, false);
                HashSet<string>? binaryNames = entry.Binaries.Count > 1 ? new(StringComparer.Ordinal) : null;
                foreach (var binary in entry.Binaries)
                {
                    ct.ThrowIfCancellationRequested();
                    if (++nodes > limits.MaxXmlNodes) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "Model node limit exceeded.");
                    if (binaryNames is not null && !binaryNames.Add(binary.Name)) duplicateBinaryName = true;
                    protectedBinary |= binary.IsProtected;
                }
                foreach (var history in entry.History) Push(history, item.Depth + 2);
            }
        }
        foreach (var binary in preserved.OrphanBinaries)
        {
            ct.ThrowIfCancellationRequested();
            protectedBinary |= binary.IsProtected;
        }
        foreach (var binary in preserved.PinnedBinaries)
        {
            ct.ThrowIfCancellationRequested();
            protectedBinary |= binary.IsProtected;
        }
        bool publicData = db.Settings.HasPublicCustomData;
        bool needsV4 = db.Settings.Kdf is Argon2Kdf || protectedBinary || publicData || xmlV4;
        var minimum = namedIcon || xmlV41 ? Latest : needsV4 ? new KdbxVersion(4, 0) : new KdbxVersion(3, 1);
        if (preserved.Any && minimum < db.Version) minimum = db.Version;
        var target = Select(db, minimum);
        var issues = new List<string>();
        if (!Enum.IsDefined(db.Settings.CompatibilityPolicy)) issues.Add("Policy.Invalid");
        if (!CanWrite(target)) issues.Add("Version.NotWritable");
        if (db.HasUnsupportedContent) issues.Add("Content.Unsupported");
        if (db.Settings.HasUnsupportedHeaderContent) issues.Add("Header.UnsupportedContent");
        if (preserved.Any && target != db.Version && !preserved.CanMigrate(db.Settings, db.Version, target, ct)) issues.Add("Content.PreservedRequiresSourceVersion");
        if (preserved.HasDetachedOwner(db.Metadata, seen)) issues.Add("Content.PreservedOwnerMissing");
        if (preserved.HasMissingNestedAnchor(ct, db.DeletedObjects)) issues.Add("Content.PreservedNestedAnchorMissing");
        if (db.Settings.Kdf is not (AesKdf or Argon2Kdf)) issues.Add("Kdf.Unsupported");
        if (target.Major == 3 && db.Settings.Kdf is not AesKdf) issues.Add("Kdf.RequiresV4");
        if (!SupportsV4Features(target) && protectedBinary) issues.Add("Binary.ProtectionRequiresV4");
        if (duplicateBinaryName) issues.Add("Binary.DuplicateName");
        if (!SupportsV4Features(target) && publicData) issues.Add("Header.PublicCustomDataRequiresV4");
        if (target.Major == 4 && subsecondTimestamp) issues.Add("Time.PrecisionRequiresV3");
        if (target.Major != 3 && db.Settings.HasLegacyHeaderComment) issues.Add("Header.CommentRequiresV3");
        if (!SupportsV4Features(target) && xmlV4) issues.Add("Xml.MetadataRequiresV4");
        if (!SupportsV41Features(target) && xmlV41) issues.Add("Xml.MetadataRequiresV41");
        if (unsupportedCustomTime) issues.Add("Xml.CustomDataTimeUnsupported");
        if (!SupportsV41Features(target) && namedIcon) issues.Add("Icon.MetadataRequiresV41");
        if (!Enum.IsDefined(db.Settings.Cipher)) issues.Add("Cipher.Unsupported");
        if (!Enum.IsDefined(db.Settings.InnerStreamAlgorithm)) issues.Add("InnerStream.Unsupported");
        return (target, issues.ToArray());

        void ScanCustom(List<CustomDataItem> items, bool metadata)
        {
            foreach (var item in items)
            {
                ct.ThrowIfCancellationRequested();
                if (++nodes > limits.MaxXmlNodes) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "Model node limit exceeded.");
                if (item.LastModificationTime is not { } modified) continue;
                if (metadata) xmlV41 = true;
                else unsupportedCustomTime = true;
                subsecondTimestamp |= HasSubsecond(modified);
            }
        }

        void Push(object node, int depth)
        {
            if (nodes + pending.Count >= limits.MaxXmlNodes) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "Model node limit exceeded.");
            pending.Push((node, depth));
        }
    }

    private static bool HasSubsecond(DateTime date) => date.Ticks % TimeSpan.TicksPerSecond != 0;

    private static bool HasSubsecondTimes(Times times) => HasSubsecond(times.CreationTime) ||
        HasSubsecond(times.LastModificationTime) || HasSubsecond(times.LastAccessTime) ||
        HasSubsecond(times.ExpiryTime) || HasSubsecond(times.LocationChanged);
}
