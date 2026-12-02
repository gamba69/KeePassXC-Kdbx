using System.Xml.Linq;

namespace KeePassXC.Kdbx;

// Conservative inventory of the current writer's XML vocabulary, not a full KDBX schema.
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
                "Meta" => (isV4 ? "" : "HeaderHash ") + "DatabaseName DatabaseDescription DefaultUserName RecycleBinEnabled RecycleBinUUID HistoryMaxItems HistoryMaxSize MemoryProtection CustomIcons Binaries Generator SettingsChanged DatabaseNameChanged DatabaseDescriptionChanged DefaultUserNameChanged MaintenanceHistoryDays Color MasterKeyChanged MasterKeyChangeRec MasterKeyChangeForce MasterKeyChangeForceOnce RecycleBinChanged EntryTemplatesGroup EntryTemplatesGroupChanged LastSelectedGroup LastTopVisibleGroup CustomData",
                "MemoryProtection" => "ProtectPassword ProtectTitle ProtectUserName ProtectURL ProtectNotes",
                "CustomIcons" => "Icon",
                "Icon" => "UUID Data Name LastModificationTime",
                "Root" => "Group DeletedObjects",
                "DeletedObjects" => "DeletedObject",
                "DeletedObject" => "UUID DeletionTime",
                "CustomData" => "Item",
                "Item" => "Key Value LastModificationTime",
                "Group" => "UUID Name Notes IconID CustomIconUUID IsExpanded EnableAutoType EnableSearching Times Entry Group DefaultAutoTypeSequence LastTopVisibleEntry PreviousParentGroup Tags CustomData",
                "Entry" => "UUID IconID CustomIconUUID ForegroundColor BackgroundColor OverrideURL Tags Times String Binary AutoType History QualityCheck PreviousParentGroup CustomData",
                "Times" => "CreationTime LastModificationTime LastAccessTime ExpiryTime Expires UsageCount LocationChanged",
                "String" => "Key Value",
                "Binary" when parent == "Entry" => "Key Value",
                "Binaries" => "Binary",
                "AutoType" => "Enabled DataTransferObfuscation DefaultSequence Association",
                "Association" => "Window KeystrokeSequence",
                "History" => "Entry",
                _ => ""
            };
            if (isV4 && name == "Binaries") return true;
            if (!isV4 && (name == "SettingsChanged" || (name == "CustomData" && parent is "Entry" or "Group"))) return true;
            if (name == "LastModificationTime" && parent == "Item" && element.Parent?.Parent?.Parent?.Name != "Meta") return true;
            if (name == "CustomData" && element.Elements("Item").Select(x => (string?)x.Element("Key") ?? "").Distinct(StringComparer.Ordinal).Count() != element.Elements("Item").Count()) return true;
            var allowed = children.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            var seen = new HashSet<XName>();
            foreach (var child in element.Elements())
            {
                if (child.Name.Namespace != XNamespace.None || !allowed.Contains(child.Name.LocalName, StringComparer.Ordinal)) return true;
                bool repeated = (name, child.Name.LocalName) is
                    ("Group", "Group" or "Entry") or ("Entry", "String" or "Binary") or
                    ("CustomData", "Item") or ("DeletedObjects", "DeletedObject") or ("History", "Entry") or ("CustomIcons", "Icon") or ("Binaries", "Binary") or ("AutoType", "Association");
                if (!repeated && !seen.Add(child.Name)) return true;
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
            if (name == "Item" && (element.Element("Key") is null || element.Element("Value") is null)) return true;
            if (name == "DeletedObject" && (element.Element("UUID") is null || string.IsNullOrEmpty(element.Element("DeletionTime")?.Value))) return true;
            if (name == "Value" && parent == "Binary" && element.Attribute("Ref") is not null && !string.IsNullOrWhiteSpace(element.Value)) return true;
            if (isV4 && name is ("CreationTime" or "LastModificationTime" or "LastAccessTime" or "ExpiryTime" or "LocationChanged" or "SettingsChanged" or "DatabaseNameChanged" or "DatabaseDescriptionChanged" or "DefaultUserNameChanged" or "MasterKeyChanged" or "RecycleBinChanged" or "EntryTemplatesGroupChanged" or "DeletionTime") && element.Value.Length != 0)
                if (!Convert.TryFromBase64String(element.Value, scalar, out int count) || count != 8) return true;
            if (name is "ProtectPassword" or "RecycleBinEnabled" or "IsExpanded" or "EnableAutoType" or "EnableSearching" or "Expires" or "Enabled" or "ProtectTitle" or "ProtectUserName" or "ProtectURL" or "ProtectNotes" or "MasterKeyChangeForceOnce" or "QualityCheck")
                if (!IsBoolean(element.Value) && element.Value.Length != 0 && !((name is "EnableAutoType" or "EnableSearching") && element.Value.Equals("null", StringComparison.OrdinalIgnoreCase))) return true;
            if (name == "IconID" && (!int.TryParse(element.Value, out int iconId) || iconId < 0)) return true;
            if (name == "HistoryMaxItems" && (!int.TryParse(element.Value, out int historyItems) || historyItems < -1)) return true;
            if (name == "DataTransferObfuscation" && (!int.TryParse(element.Value, out int obfuscation) || obfuscation is not (0 or 1))) return true;
            if (name == "MaintenanceHistoryDays" && !uint.TryParse(element.Value, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out _)) return true;
            if (name == "UsageCount" && !ulong.TryParse(element.Value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out _)) return true;
            if (name is "HistoryMaxSize" or "MasterKeyChangeRec" or "MasterKeyChangeForce")
                if (!long.TryParse(element.Value, out long policy) || policy < -1) return true;
            if (name is "UUID" or "CustomIconUUID" or "RecycleBinUUID" or "EntryTemplatesGroup" or "LastSelectedGroup" or "LastTopVisibleGroup" or "LastTopVisibleEntry" or "PreviousParentGroup")
            {
                if (!Convert.TryFromBase64String(element.Value, scalar, out int bytes) || bytes != 16) return true;
            }
        }
        return false;
    }

    private static bool IsBoolean(string value) => value.Equals("True", StringComparison.OrdinalIgnoreCase) || value.Equals("False", StringComparison.OrdinalIgnoreCase);
}
