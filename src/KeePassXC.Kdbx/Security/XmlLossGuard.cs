using System.Xml.Linq;

namespace KeePassXC.Kdbx;

// Conservative inventory of the 0.2 writer's XML vocabulary, not a full KDBX schema.
// Unknown content must not silently disappear. Values are never included in diagnostics.
internal static class XmlLossGuard
{
    internal static bool HasUnsupportedContent(XElement root, bool isV4, CancellationToken ct)
    {
        Span<byte> scalar = stackalloc byte[16];
        foreach (var element in root.DescendantsAndSelf())
        {
            ct.ThrowIfCancellationRequested();
            string name = element.Name.LocalName;
            if (element.Name.Namespace != XNamespace.None) return true;
            string parent = element.Parent?.Name.LocalName ?? "";
            string children = name switch
            {
                "KeePassFile" => "Meta Root",
                "Meta" => "DatabaseName DatabaseDescription DefaultUserName RecycleBinEnabled RecycleBinUUID HistoryMaxItems HistoryMaxSize MemoryProtection CustomIcons Binaries",
                "MemoryProtection" => "ProtectPassword",
                "CustomIcons" => "Icon",
                "Icon" => "UUID Data Name LastModificationTime",
                "Root" => "Group",
                "Group" => "UUID Name Notes IconID CustomIconUUID IsExpanded EnableAutoType EnableSearching Times Entry Group",
                "Entry" => "UUID IconID CustomIconUUID ForegroundColor BackgroundColor OverrideURL Tags Times String Binary AutoType History",
                "Times" => "CreationTime LastModificationTime LastAccessTime ExpiryTime Expires UsageCount LocationChanged",
                "String" => "Key Value",
                "Binary" when parent == "Entry" => "Key Value",
                "Binaries" => "Binary",
                "AutoType" => "Enabled DataTransferObfuscation DefaultSequence Association",
                "Association" => "Window KeystrokeSequence",
                "History" => "Entry",
                _ => ""
            };
            if (isV4 && name == "Binaries") return true; // not parsed in KDBX 4
            var allowed = children.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            var seen = new HashSet<XName>();
            bool seenGroup = false;
            foreach (var child in element.Elements())
            {
                if (child.Name.Namespace != XNamespace.None || !allowed.Contains(child.Name.LocalName, StringComparer.Ordinal)) return true;
                bool repeated = (name, child.Name.LocalName) is
                    ("Group", "Group" or "Entry") or ("Entry", "String" or "Binary") or
                    ("History", "Entry") or ("CustomIcons", "Icon") or ("Binaries", "Binary") or ("AutoType", "Association");
                if (!repeated && !seen.Add(child.Name)) return true;
                // The writer serializes entries before subgroups, so mixed ordering cannot be retained.
                if (name == "Group")
                {
                    if (child.Name == "Group") seenGroup = true;
                    if (child.Name == "Entry" && seenGroup) return true;
                }
            }
            foreach (var attribute in element.Attributes())
            {
                if (attribute.Name.Namespace != XNamespace.None) return true;
                bool accepted = (name, parent, attribute.Name.LocalName) is
                    ("Value", "String", "Protected") or ("Value", "Binary", "Ref") or
                    ("Binary", "Binaries", "ID" or "Compressed");
                if (!accepted) return true;
                if ((attribute.Name.LocalName is "Protected" or "Compressed") && !IsBoolean(attribute.Value)) return true;
            }
            if (allowed.Length != 0 && element.Nodes().OfType<XText>().Any(t => !string.IsNullOrWhiteSpace(t.Value))) return true;
            if (name is "String" || (name == "Binary" && parent == "Entry"))
                if (element.Element("Key") is null || element.Element("Value") is null) return true;
            if (name == "Icon" && element.Element("Data") is null) return true;
            if (name == "Value" && parent == "Binary" && !string.IsNullOrWhiteSpace(element.Value)) return true;
            if (isV4 && name is ("CreationTime" or "LastModificationTime" or "LastAccessTime" or "ExpiryTime" or "LocationChanged") && element.Value.Length != 0)
                if (!Convert.TryFromBase64String(element.Value, scalar, out int count) || count != 8) return true;
            if (name is "ProtectPassword" or "RecycleBinEnabled" or "IsExpanded" or "EnableAutoType" or "EnableSearching" or "Expires" or "Enabled")
                if (!IsBoolean(element.Value) && element.Value.Length != 0) return true;
            if (name is "IconID" or "HistoryMaxItems" or "UsageCount" or "DataTransferObfuscation")
                if (!int.TryParse(element.Value, out _)) return true;
            if (name == "HistoryMaxSize" && !long.TryParse(element.Value, out _)) return true;
            if (name is "UUID" or "CustomIconUUID" or "RecycleBinUUID")
            {
                if (!Convert.TryFromBase64String(element.Value, scalar, out int bytes) || bytes != 16) return true;
            }
        }
        return false;
    }

    private static bool IsBoolean(string value) => value.Equals("True", StringComparison.OrdinalIgnoreCase) || value.Equals("False", StringComparison.OrdinalIgnoreCase);
}
