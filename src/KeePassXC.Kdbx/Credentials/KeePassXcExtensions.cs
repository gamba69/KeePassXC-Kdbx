namespace KeePassXC.Kdbx;

/// <summary>Recognized KeePassXC extension families. Detection does not imply validation or execution.</summary>
[Flags]
public enum KeePassXcExtensionKind
{
    /// <summary>No recognized extension.</summary>
    None = 0,
    /// <summary>KeeShare sharing reference.</summary>
    KeeShare = 1,
    /// <summary>SSH agent configuration attachment.</summary>
    SshAgent = 2,
    /// <summary>Browser integration metadata or additional URL attributes.</summary>
    Browser = 4
}

/// <summary>Non-secret discovery of known KeePassXC extension carriers. Original values remain in the ordinary model.</summary>
public static class KeePassXcExtensions
{
    /// <summary>Detects extension carriers on an entry without inspecting secrets or executing their contents.</summary>
    /// <param name="entry">The entry to inspect.</param>
    /// <returns>Recognized extension families.</returns>
    public static KeePassXcExtensionKind Detect(Entry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var result = DetectCustom(entry.CustomData);
        if (entry.Binaries.Any(b => b.Name == "KeeAgent.settings")) result |= KeePassXcExtensionKind.SshAgent;
        if (entry.Strings.Keys.Any(key => IsBrowser(key) || key.StartsWith("KP2A_URL", StringComparison.Ordinal))) result |= KeePassXcExtensionKind.Browser;
        return result;
    }

    /// <summary>Detects extension carriers on a group (not its descendants).</summary>
    /// <param name="group">The group to inspect.</param>
    /// <returns>Recognized extension families.</returns>
    public static KeePassXcExtensionKind Detect(Group group)
    {
        ArgumentNullException.ThrowIfNull(group);
        return DetectCustom(group.CustomData);
    }

    /// <summary>Detects database-level extension carriers.</summary>
    /// <param name="metadata">The metadata to inspect.</param>
    /// <returns>Recognized extension families.</returns>
    public static KeePassXcExtensionKind Detect(Metadata metadata)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        return DetectCustom(metadata.CustomData);
    }

    private static KeePassXcExtensionKind DetectCustom(IEnumerable<CustomDataItem> items)
    {
        var result = KeePassXcExtensionKind.None;
        foreach (var item in items)
        {
            if (item.Key == "KeeShare/Reference") result |= KeePassXcExtensionKind.KeeShare;
            if (IsBrowser(item.Key)) result |= KeePassXcExtensionKind.Browser;
        }
        return result;
    }

    private static bool IsBrowser(string key) => key.StartsWith("KPXC_BROWSER_", StringComparison.Ordinal) || key is
        "KeePassXC-Browser Settings" or "keepassxc-browser Settings" or "BrowserSkipAutoSubmit" or "BrowserHideEntry" or
        "BrowserOnlyHttpAuth" or "BrowserNotHttpAuth" or "BrowserOmitWww" or "BrowserRestrictKey";
}
