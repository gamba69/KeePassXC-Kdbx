using System.Security.Cryptography;
using System.Xml.Linq;
using System.Xml;
using System.Runtime.CompilerServices;

namespace KeePassXC.Kdbx;

// Owns only opaque data, never caller-owned model arrays. The XML template contains
// no plaintext representation of protected values; those are kept in owned byte arrays.
internal sealed class PreservedContent : IDisposable
{
    internal object Document { get; } = new();
    internal object Root { get; } = new();
    private readonly Dictionary<object, List<Fragment>> _extensions = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<object, List<string?>> _layouts = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<object, XElement> _attributes = new(ReferenceEqualityComparer.Instance);
    internal List<(bool IsProtected, byte[] Data)> OrphanBinaries { get; } = [];
    internal HashSet<int> OpaqueBinaryReferences { get; } = [];
    internal List<(bool IsProtected, byte[] Data)> PinnedBinaries { get; } = [];
    internal HashSet<int> PinnedBinaryIds { get; } = [];
    internal bool IsBinaryHole(int index) => index < PinnedBinaries.Count && !PinnedBinaryIds.Contains(index);
    internal bool HasOpaqueXml => _extensions.Count != 0 || _attributes.Count != 0;
    internal IEnumerable<(string Location, Guid Uuid)> OpaqueModelOwners()
    {
        var owners = _extensions.Keys.Concat(_attributes.Keys)
            .Concat(_nested.Where(pair => pair.Value.Values.Any(HasOpaque)).Select(pair => pair.Key))
            .Concat(_historyOwners.Keys).Distinct(ReferenceEqualityComparer.Instance);
        foreach (var owner in owners)
            if (owner is Entry entry) yield return ("Entry", entry.Uuid);
            else if (owner is Group group) yield return ("Group", group.Uuid);
    }
    internal int RetainedBinaryCount => OrphanBinaries.Count + PinnedBinaryIds.Count;
    internal bool CanMigrate(KdbxSettings settings, KdbxVersion source, KdbxVersion target, CancellationToken ct)
    {
        if (!KdbxFormatCapabilities.CanWrite(source) || !KdbxFormatCapabilities.CanWrite(target) || settings.CompatibilityPolicy != KdbxCompatibilityPolicy.Preserve || _extensions.Count == 0 ||
            _attributes.Count != 0 || _nested.Count != 0 || _historyOwners.Count != 0 || RetainedBinaryCount != 0 || OpaqueBinaryReferences.Count != 0) return false;
        foreach (var fragment in _extensions.Values.SelectMany(list => list))
        {
            ct.ThrowIfCancellationRequested();
            // Only explicitly recognized namespaced, unprotected, reference-free direct fragments.
            if (fragment.Values.Count != 0 || fragment.Template.Name.Namespace == XNamespace.None) return false;
            var handlers = settings.ExtensionHandlers.Where(h => h.NamespaceUri == fragment.Template.Name.NamespaceName && h.LocalName == fragment.Template.Name.LocalName).ToArray();
            if (handlers.Length != 1 || !handlers[0].CanPreserve(source, target)) return false;
        }
        return true;
    }
    internal bool Any => _extensions.Count != 0 || _attributes.Count != 0 || OrphanBinaries.Count != 0 || PinnedBinaries.Count != 0;
    private readonly Dictionary<object, Dictionary<string, NestedNode>> _nested = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<object, object> _historyOwners = new(ReferenceEqualityComparer.Instance);
    internal object? GetHistoryOwner(object owner) => _historyOwners.GetValueOrDefault(owner);
    internal void CaptureHistory(object owner, object anchor, List<string?> layout)
    {
        CaptureLayout(anchor, layout);
        if (_layouts.ContainsKey(anchor)) _historyOwners.Add(owner, anchor);
    }
    private readonly HashSet<object> _nestedOwners = new(ReferenceEqualityComparer.Instance);
    private readonly ConditionalWeakTable<object, HashSet<string>> _presentContainers = new();
    private readonly ConditionalWeakTable<object, HashSet<string>> _absentContainers = new();

    internal void NoteContainer(object owner, string name, bool present)
    {
        var map = present ? _presentContainers : _absentContainers;
        map.GetValue(owner, _ => new HashSet<string>(StringComparer.Ordinal)).Add(name);
    }

    internal bool WasPresent(object owner, string name) => _presentContainers.TryGetValue(owner, out var names) && names.Contains(name);
    internal bool WasAbsent(object owner, string name) => _absentContainers.TryGetValue(owner, out var names) && names.Contains(name);

    // Preserve extensions of recognized composite fields, with keyed anchors for repeated
    // custom data items, icons, strings, binaries, tombstones and unique associations.
    // Ambiguous or missing anchors must refuse output.
    internal bool CaptureNested(object owner, XElement field, ProtectedStream stream, CancellationToken ct, Action<XElement>? onScalar = null)
    {
        if (field.Name.Namespace != XNamespace.None || field.Name.LocalName is not
            ("Times" or "MemoryProtection" or "AutoType" or "CustomData" or "CustomIcons" or "String" or "Binary" or "DeletedObjects")) return true;
        if ((field.Name.LocalName is "CustomData" or "CustomIcons") && !field.HasAttributes && !field.HasElements && string.IsNullOrWhiteSpace(field.Value))
        {
            NoteContainer(owner, field.Name.LocalName, true);
            return true;
        }
        bool safe = true;
        var patch = CaptureNode(field);
        if (patch is not null)
        {
            if (!_nested.TryGetValue(owner, out var fields)) _nested.Add(owner, fields = new(StringComparer.Ordinal));
            if (!fields.TryAdd(NestedToken(field), patch)) safe = false;
        }
        return safe;

        NestedNode? CaptureNode(XElement node)
        {
            ct.ThrowIfCancellationRequested();
            // All selected composite containers have no standardized attributes.
            var anchor = new object();
            if (node.HasAttributes && !CaptureAttributes(anchor, node, node.Parent?.Name.LocalName)) safe = false;
            bool hasAttributes = _attributes.ContainsKey(anchor);
            var children = new Dictionary<string, NestedNode>(StringComparer.Ordinal);
            var layout = new List<string?>();
            bool extensions = false;
            bool container = node.Name.LocalName is "Times" or "MemoryProtection" or "AutoType" or "CustomData" or "CustomIcons" or "Item" or "Icon" or "String" or "Binary" or "DeletedObjects" or "DeletedObject" or "Association";
            foreach (var child in node.Elements().ToArray())
            {
                ct.ThrowIfCancellationRequested();
                if (container && IsExtension(child.Name))
                {
                    layout.Add(null);
                    child.Remove();
                    if (!Add(anchor, child, stream, ct)) safe = false;
                    extensions = true;
                    continue;
                }
                string token = NestedToken(child);
                layout.Add(token);
                if (child.Name.Namespace != XNamespace.None) continue;
                // Only recurse into recognized composites or scalar children. Unexpected
                // standard containers remain subject to XmlLossGuard.
                if (child.HasElements && child.Name.LocalName is not ("Item" or "Icon" or "Association" or "DeletedObject")) continue;
                var nested = CaptureNode(child);
                if (nested is not null && !children.TryAdd(token, nested)) safe = false;
                if (ReferenceEquals(node, field)) onScalar?.Invoke(child);
            }
            if (children.Count != 0)
            {
                var seenTokens = new HashSet<string>(StringComparer.Ordinal);
                foreach (var slot in layout)
                    if (slot is not null && children.ContainsKey(slot) && !seenTokens.Add(slot)) safe = false;
            }
            // An explicit empty optional collection is meaningful, even without extensions.
            bool preserveEmpty = (node.Name.LocalName is "CustomData" or "CustomIcons") && !node.HasElements && string.IsNullOrWhiteSpace(node.Value);
            if (!hasAttributes && !extensions && children.Count == 0 && !preserveEmpty) return null;
            _nestedOwners.Add(anchor);
            return new NestedNode(anchor, layout, children, preserveEmpty);
        }
    }

    private static string NestedToken(XElement element) => element.Name.LocalName switch
    {
        "Item" => "Item:" + (element.Element("Key")?.Value ?? ""),
        "Icon" or "DeletedObject" => element.Name.LocalName + ":" + NormalizeUuid(element.Element("UUID")?.Value ?? ""),
        "String" or "Binary" => element.Name.LocalName + ":" + (element.Element("Key")?.Value ?? ""),
        "Association" => AssociationToken(element.Element("Window")?.Value ?? "", element.Element("KeystrokeSequence")?.Value ?? ""),
        _ => element.Name.LocalName
    };

    private static string AssociationToken(string window, string sequence) => $"Association:{window.Length}:{window}{sequence}";

    private static string NormalizeUuid(string value)
    {
        Span<byte> uuid = stackalloc byte[16];
        return Convert.TryFromBase64String(value, uuid, out int count) && count == 16 ? Convert.ToBase64String(uuid) : value;
    }

    internal void EnsureNestedFields(object owner, XElement fields, bool isV4)
    {
        foreach (string name in new[] { "CustomData", "CustomIcons" })
        {
            if (!isV4 && name == "CustomData" && (owner is Group or Entry)) continue;
            if (WasPresent(owner, name) && fields.Element(name) is null) fields.Add(new XElement(name));
        }
        if (!_nested.TryGetValue(owner, out var patches)) return;
        var existing = fields.Elements().Select(NestedToken).ToHashSet(StringComparer.Ordinal);
        foreach (var (name, patch) in patches)
        {
            if (existing.Contains(name)) continue;
            // Empty group/entry CustomData has no semantic content in a downgrade to 3.x.
            if (!isV4 && name == "CustomData" && (owner is Group or Entry) && !HasOpaque(patch)) continue;
            if (!patch.PreserveEmpty) throw new KdbxException(KdbxErrorCode.DataLossRisk);
            fields.Add(new XElement(name));
        }
    }

    internal void ApplyNested(object owner, XElement field, ProtectedStream stream, CancellationToken ct, Action<XElement>? onScalar = null)
    {
        if (!_nested.TryGetValue(owner, out var fields) || !fields.TryGetValue(NestedToken(field), out var patch))
        {
            foreach (var child in field.Elements()) onScalar?.Invoke(child);
            return;
        }
        Apply(field, patch);

        void Apply(XElement node, NestedNode nested)
        {
            ct.ThrowIfCancellationRequested();
            if (_attributes.TryGetValue(nested.Anchor, out var attributes))
                foreach (var attr in attributes.Attributes())
                {
                    if (node.Attribute(attr.Name) is not null) throw new KdbxException(KdbxErrorCode.DataLossRisk);
                    node.Add(new XAttribute(attr));
                }
            // Scalar text is already generated from the live model. Do not remove it.
            if (nested.Layout.Count == 0 && nested.Children.Count == 0) return;
            var pending = new Dictionary<string, Queue<XElement>>(StringComparer.Ordinal);
            var original = node.Elements().ToArray();
            foreach (var element in original)
            {
                var token = NestedToken(element);
                if (!pending.TryGetValue(token, out var queue)) pending.Add(token, queue = new());
                queue.Enqueue(element);
                element.Remove();
            }
            var consumed = new HashSet<XElement>(ReferenceEqualityComparer.Instance);
            var applied = new HashSet<string>(StringComparer.Ordinal);
            using var extensions = Write(nested.Anchor, stream, ct).GetEnumerator();
            foreach (var slot in nested.Layout)
            {
                ct.ThrowIfCancellationRequested();
                if (slot is null)
                {
                    if (!extensions.MoveNext()) throw new KdbxException(KdbxErrorCode.DataLossRisk);
                    node.Add(extensions.Current);
                }
                else if (pending.TryGetValue(slot, out var queue) && queue.TryDequeue(out var child))
                {
                    if (nested.Children.TryGetValue(slot, out var childPatch))
                    {
                        if (!applied.Add(slot) || queue.Count != 0) throw new KdbxException(KdbxErrorCode.DataLossRisk);
                        Apply(child, childPatch);
                    }
                    if (ReferenceEquals(node, field)) onScalar?.Invoke(child);
                    consumed.Add(child);
                    node.Add(child);
                }
            }
            if (extensions.MoveNext() || applied.Count != nested.Children.Count)
                throw new KdbxException(KdbxErrorCode.DataLossRisk);
            foreach (var element in original)
                if (!consumed.Contains(element))
                {
                    if (ReferenceEquals(node, field)) onScalar?.Invoke(element);
                    node.Add(element);
                }
        }
    }

    private sealed record NestedNode(object Anchor, List<string?> Layout, Dictionary<string, NestedNode> Children, bool PreserveEmpty);

    private bool HasOpaque(NestedNode patch) => _extensions.ContainsKey(patch.Anchor) || _attributes.ContainsKey(patch.Anchor) || patch.Children.Values.Any(HasOpaque);

    // Preflight stable identity anchors. Optional scalar/structural changes are additionally
    // checked by the emitter against the actual generated XML before atomic commit.
    internal bool HasMissingNestedAnchor(CancellationToken ct, IEnumerable<DeletedObject>? deleted = null)
    {
        foreach (var (owner, fields) in _nested)
        {
            ct.ThrowIfCancellationRequested();
            if (fields.TryGetValue("CustomData", out var data))
            {
                IEnumerable<CustomDataItem> items = owner switch
                {
                    Metadata m => m.CustomData,
                    Group g => g.CustomData,
                    Entry e => e.CustomData,
                    _ => []
                };
                var keys = items.Select(item => "Item:" + item.Key).ToHashSet(StringComparer.Ordinal);
                if (data.Children.Keys.Any(key => !keys.Contains(key))) return true;
                if (keys.Count == 0 && HasOpaque(data) && !data.PreserveEmpty) return true;
            }
            if (owner is Metadata meta && fields.TryGetValue("CustomIcons", out var icons))
            {
                var keys = meta.CustomIcons.Select(icon => "Icon:" + Convert.ToBase64String(icon.Uuid.ToByteArray())).ToHashSet(StringComparer.Ordinal);
                if (icons.Children.Keys.Any(key => !keys.Contains(key))) return true;
                if (keys.Count == 0 && HasOpaque(icons) && !icons.PreserveEmpty) return true;
            }
            if (ReferenceEquals(owner, Root) && deleted is not null && fields.TryGetValue("DeletedObjects", out var tombstones))
            {
                var keys = deleted.GroupBy(item => "DeletedObject:" + Convert.ToBase64String(item.Uuid.ToByteArray()), StringComparer.Ordinal)
                    .ToDictionary(group => group.Key, group => group.Count(), StringComparer.Ordinal);
                if (tombstones.Children.Keys.Any(key => keys.GetValueOrDefault(key) != 1)) return true;
            }
            if (owner is Entry entry)
            {
                var binaryKeys = entry.Binaries.GroupBy(b => b.Name, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);
                foreach (var key in fields.Keys)
                {
                    if (key.StartsWith("String:", StringComparison.Ordinal) && !entry.Strings.ContainsKey(key[7..])) return true;
                    if (key.StartsWith("Binary:", StringComparison.Ordinal) && binaryKeys.GetValueOrDefault(key[7..]) != 1) return true;
                }
                if (fields.TryGetValue("AutoType", out var autoType))
                {
                    var associationKeys = entry.AutoType.Associations.GroupBy(a => AssociationToken(a.Window, a.Sequence), StringComparer.Ordinal)
                        .ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);
                    foreach (var key in autoType.Children.Keys.Where(k => k.StartsWith("Association:", StringComparison.Ordinal)))
                        if (associationKeys.GetValueOrDefault(key) != 1) return true;
                }
            }
            if (fields.TryGetValue("Times", out var times) && HasOpaque(times))
            {
                var current = owner switch { Group g => g.Times, Entry e => e.Times, _ => null };
                if (current is null || current.ContainerAbsent || current.PresentFields is { } present && times.Children.Keys.Any(key => !present.Contains(key))) return true;
            }
        }
        return false;
    }

    // Do not treat misplaced or duplicate standard elements as extensions.
    private static readonly HashSet<string> StandardNames = new((
        "KeePassFile Meta Root Group Entry History DeletedObjects DeletedObject UUID DeletionTime " +
        "HeaderHash DatabaseName DatabaseDescription DefaultUserName RecycleBinEnabled RecycleBinUUID HistoryMaxItems HistoryMaxSize MemoryProtection " +
        "CustomIcons Binaries Generator SettingsChanged DatabaseNameChanged DatabaseDescriptionChanged DefaultUserNameChanged MaintenanceHistoryDays Color " +
        "MasterKeyChanged MasterKeyChangeRec MasterKeyChangeForce MasterKeyChangeForceOnce RecycleBinChanged EntryTemplatesGroup EntryTemplatesGroupChanged " +
        "LastSelectedGroup LastTopVisibleGroup CustomData ProtectPassword ProtectTitle ProtectUserName ProtectURL ProtectNotes Icon Data Name LastModificationTime " +
        "Item Key Value Notes IconID CustomIconUUID IsExpanded EnableAutoType EnableSearching Times DefaultAutoTypeSequence LastTopVisibleEntry PreviousParentGroup Tags " +
        "ForegroundColor BackgroundColor OverrideURL String Binary AutoType QualityCheck CreationTime LastAccessTime ExpiryTime Expires UsageCount LocationChanged " +
        "Enabled DataTransferObfuscation DefaultSequence Association Window KeystrokeSequence").Split(' '), StringComparer.Ordinal);

    internal static bool IsExtension(XName name) => name.Namespace != XNamespace.None || !StandardNames.Contains(name.LocalName);

    // Unknown direct extensions are retained in their original sibling layout. The ordinary loss
    // guard still handles ambiguous standard content. Ref semantics are unknown.
    internal bool Add(object owner, XElement element, ProtectedStream stream, CancellationToken ct)
    {
        var values = new List<byte[]>();
        bool safe = true;
        try
        {
            foreach (var node in element.DescendantsAndSelf())
            {
                ct.ThrowIfCancellationRequested();
                foreach (var reference in node.Attributes().Where(a => a.Name.LocalName == "Ref" && !a.IsNamespaceDeclaration))
                {
                    if (reference.Name.Namespace != XNamespace.None ||
                        !int.TryParse(reference.Value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int id)) safe = false;
                    else OpaqueBinaryReferences.Add(id);
                }
                foreach (var attr in node.Attributes().Where(a => a.Name.LocalName == "Protected" && !a.IsNamespaceDeclaration))
                {
                    if (attr.Name.Namespace != XNamespace.None ||
                        !(attr.Value.Equals("True", StringComparison.OrdinalIgnoreCase) || attr.Value.Equals("False", StringComparison.OrdinalIgnoreCase)))
                        throw new NotSupportedException("Ambiguous protected extension.");
                    if (!attr.Value.Equals("True", StringComparison.OrdinalIgnoreCase)) continue;
                    if (node.HasElements || node.Nodes().Any(n => n is not XText))
                        throw new NotSupportedException("Unsupported protected extension structure.");
                    byte[] encrypted = Convert.FromBase64String(node.Value);
                    try { values.Add(stream.Process(encrypted)); }
                    finally { CryptographicOperations.ZeroMemory(encrypted); }
                    node.Value = "";
                }
            }
            if (!_extensions.TryGetValue(owner, out var fragments)) _extensions.Add(owner, fragments = []);
            fragments.Add(new Fragment(element, values));
            return safe;
        }
        catch
        {
            foreach (var value in values) CryptographicOperations.ZeroMemory(value);
            throw;
        }
    }

    internal bool CaptureAttributes(object owner, XElement element, string? parent = null)
    {
        var attributes = new XElement("Attributes");
        bool safe = true;
        var original = element.Attributes().ToArray();
        foreach (var attr in original)
        {
            if (attr.Name.Namespace == XNamespace.None && element.Name == "Value" &&
                ((parent == "String" && attr.Name == "Protected") || (parent == "Binary" && attr.Name == "Ref"))) continue;
            // Preserve non-reserved attributes and explicit prefixed declarations on
            // structural containers. Reserved and inherited qualified semantics remain guarded.
            if (!attr.IsNamespaceDeclaration && attr.Name.Namespace == XNamespace.None &&
                attr.Name.LocalName is not ("Protected" or "Ref" or "ID" or "Compressed") ||
                attr.IsNamespaceDeclaration && attr.Name.Namespace == XNamespace.Xmlns ||
                !attr.IsNamespaceDeclaration && attr.Name.Namespace != XNamespace.None &&
                attr.Name.Namespace != XNamespace.Xml && attr.Name.LocalName is not ("Protected" or "Ref") &&
                original.Any(a => a.IsNamespaceDeclaration && a.Name.Namespace == XNamespace.Xmlns && a.Value == attr.Name.NamespaceName))
            {
                attributes.Add(new XAttribute(attr));
                attr.Remove();
            }
            else safe = false;
        }
        if (attributes.HasAttributes) _attributes.Add(owner, attributes);
        return safe;
    }

    internal void WriteAttributes(object owner, XmlWriter writer)
    {
        if (!_attributes.TryGetValue(owner, out var attributes)) return;
        using var reader = attributes.CreateReader();
        reader.MoveToContent();
        writer.WriteAttributes(reader, true);
    }

    internal void CaptureLayout(object owner, List<string?> layout)
    {
        if (_extensions.ContainsKey(owner) || _attributes.ContainsKey(owner) || _nested.ContainsKey(owner)) _layouts.Add(owner, layout);
    }

    internal IReadOnlyList<string?>? Layout(object owner) => _layouts.GetValueOrDefault(owner);

    internal void Transfer(object from, object to)
    {
        if (_extensions.Remove(from, out var fragments)) _extensions.Add(to, fragments);
        if (_attributes.Remove(from, out var attributes)) _attributes.Add(to, attributes);
        if (_layouts.Remove(from, out var layout)) _layouts.Add(to, layout);
        if (_nested.Remove(from, out var nested)) _nested.Add(to, nested);
        if (_historyOwners.Remove(from, out var history)) _historyOwners.Add(to, history);
        if (_presentContainers.TryGetValue(from, out var present)) { _presentContainers.Remove(from); _presentContainers.Add(to, present); }
        if (_absentContainers.TryGetValue(from, out var absent)) { _absentContainers.Remove(from); _absentContainers.Add(to, absent); }
    }

    internal bool HasDetachedOwner(Metadata metadata, HashSet<object> live)
    {
        var histories = _historyOwners.Where(pair => live.Contains(pair.Key)).Select(pair => pair.Value).ToHashSet(ReferenceEqualityComparer.Instance);
        return _extensions.Keys.Concat(_attributes.Keys).Concat(_nested.Where(pair => pair.Value.Values.Any(HasOpaque)).Select(pair => pair.Key)).Any(owner => !_nestedOwners.Contains(owner) && !ReferenceEquals(owner, Document) && !ReferenceEquals(owner, Root) &&
            !ReferenceEquals(owner, metadata) && !histories.Contains(owner) && !live.Contains(owner));
    }

    internal IEnumerable<XElement> Write(object owner, ProtectedStream stream, CancellationToken ct)
    {
        if (!_extensions.TryGetValue(owner, out var fragments)) yield break;
        foreach (var fragment in fragments)
        {
            ct.ThrowIfCancellationRequested();
            var copy = new XElement(fragment.Template);
            int index = 0;
            foreach (var node in copy.DescendantsAndSelf())
            {
                ct.ThrowIfCancellationRequested();
                if (!string.Equals((string?)node.Attribute("Protected"), "True", StringComparison.OrdinalIgnoreCase)) continue;
                byte[] encrypted = stream.Process(fragment.Values[index++]);
                try { node.Value = Convert.ToBase64String(encrypted); }
                finally { CryptographicOperations.ZeroMemory(encrypted); }
            }
            yield return copy;
        }
    }

    public void Dispose()
    {
        foreach (var fragments in _extensions.Values)
            foreach (var fragment in fragments)
                foreach (var bytes in fragment.Values) CryptographicOperations.ZeroMemory(bytes);
        _extensions.Clear();
        _attributes.Clear();
        _layouts.Clear();
        _nested.Clear();
        _nestedOwners.Clear();
        _historyOwners.Clear();
        _presentContainers.Clear();
        _absentContainers.Clear();
        foreach (var binary in OrphanBinaries) CryptographicOperations.ZeroMemory(binary.Data);
        OrphanBinaries.Clear();
        foreach (var binary in PinnedBinaries) CryptographicOperations.ZeroMemory(binary.Data);
        PinnedBinaries.Clear();
        PinnedBinaryIds.Clear();
        OpaqueBinaryReferences.Clear();
    }

    private sealed record Fragment(XElement Template, List<byte[]> Values);
}
