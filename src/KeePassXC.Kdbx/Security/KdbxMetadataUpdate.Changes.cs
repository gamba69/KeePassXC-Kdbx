using System.Text;
using System.Xml;

namespace KeePassXC.Kdbx;

public static partial class KdbxMetadataUpdate
{
    /// <summary>Prepares a verified encrypted sibling candidate for a batch of conditional
    /// metadata changes. Every expectation must match the fresh source, using ordinal comparison;
    /// a conflict publishes nothing. The original is never written. The caller must serialize
    /// use of the credential provider and the input collection. The returned encrypted-source
    /// SHA-256 is an optimistic fingerprint, not a commit lease or atomic compare-and-swap.</summary>
    /// <param name="sourcePath">Original database path.</param>
    /// <param name="candidatePath">Previously nonexistent sibling candidate path.</param>
    /// <param name="key">Caller-owned composite key.</param>
    /// <param name="namespacePrefix">Case-sensitive key prefix ending in a slash.</param>
    /// <param name="changes">Nonempty batch, at most one change per full key.</param>
    /// <param name="ct">Cancellation token, observed before publication.</param>
    /// <returns>SHA-256 of the original encrypted file; keep transient.</returns>
    public static byte[] PrepareChanges(string sourcePath, string candidatePath, CompositeKey key,
        string namespacePrefix, IReadOnlyList<KdbxMetadataChange> changes, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(changes);
        ArgumentException.ThrowIfNullOrWhiteSpace(namespacePrefix);
        if (namespacePrefix.Length < 2 || !namespacePrefix.EndsWith('/') || namespacePrefix.Length > 256)
            throw new ArgumentException("Invalid metadata namespace.", nameof(namespacePrefix));
        return PrepareCore(sourcePath, candidatePath, key, () =>
        {
            var requested = SnapshotChanges(namespacePrefix, changes, ct);
            return items => ApplyChanges(items, namespacePrefix, requested, ct);
        }, ct);
    }

    private static Dictionary<string, KdbxMetadataChange> SnapshotChanges(string prefix,
        IReadOnlyList<KdbxMetadataChange> changes, CancellationToken ct)
    {
        if (changes.Count == 0) throw new KdbxException(KdbxErrorCode.Format);
        if (changes.Count > MaxItems) throw new KdbxException(KdbxErrorCode.ResourceLimit);
        var requested = new Dictionary<string, KdbxMetadataChange>(StringComparer.Ordinal);
        long newBytes = 0, expectedBytes = 0;
        foreach (var change in changes)
        {
            ct.ThrowIfCancellationRequested();
            if (change is null || !change.Key.StartsWith(prefix, StringComparison.Ordinal) ||
                change.Key.Length == prefix.Length || !requested.TryAdd(change.Key, change))
                throw new KdbxException(KdbxErrorCode.Format);
            // Bound both sides of the request. Old values may exceed the per-item limit
            // so that a caller can remove or shrink existing oversized metadata.
            Charge(change.Key, change.NewValue ?? string.Empty, ref newBytes, requested.Count);
            try
            {
                XmlConvert.VerifyXmlChars(change.Key);
                if (change.NewValue is not null) XmlConvert.VerifyXmlChars(change.NewValue);
                expectedBytes += (long)StrictUtf8.GetByteCount(change.Key) +
                    (change.ExpectedValue is null ? 0 : StrictUtf8.GetByteCount(change.ExpectedValue));
            }
            catch (XmlException) { throw new KdbxException(KdbxErrorCode.Format); }
            catch (EncoderFallbackException) { throw new KdbxException(KdbxErrorCode.Format); }
            if (expectedBytes > MaxNamespaceBytes) throw new KdbxException(KdbxErrorCode.ResourceLimit);
        }
        return requested;
    }

    // Construct a complete prospective list, preserving foreign items and relative order.
    // Nothing is applied until every expectation and the final namespace budget pass.
    private static void ApplyChanges(List<CustomDataItem> items, string prefix,
        Dictionary<string, KdbxMetadataChange> requested, CancellationToken ct)
    {
        var existing = new HashSet<string>(StringComparer.Ordinal);
        var result = new List<CustomDataItem>(items.Count);
        long bytes = 0;
        int count = 0;
        foreach (var item in items)
        {
            ct.ThrowIfCancellationRequested();
            if (!existing.Add(item.Key)) throw new KdbxException(KdbxErrorCode.DataLossRisk);
            if (requested.TryGetValue(item.Key, out var change))
            {
                if (change.ExpectedValue is null ||
                    !string.Equals(item.Value, change.ExpectedValue, StringComparison.Ordinal))
                    throw new KdbxException(KdbxErrorCode.Conflict);
                if (change.NewValue is null) continue;
                Charge(item.Key, change.NewValue, ref bytes, ++count);
                // Preserve the existing optional timestamp for an unchanged value. For a
                // changed value do not retain a stale timestamp or synthesize a 4.1 field.
                result.Add(string.Equals(item.Value, change.NewValue, StringComparison.Ordinal)
                    ? item : new CustomDataItem { Key = item.Key, Value = change.NewValue });
            }
            else
            {
                if (item.Key.StartsWith(prefix, StringComparison.Ordinal))
                    Charge(item.Key, item.Value, ref bytes, ++count);
                result.Add(item);
            }
        }
        foreach (var (name, change) in requested.OrderBy(pair => pair.Key, StringComparer.Ordinal))
        {
            ct.ThrowIfCancellationRequested();
            if (existing.Contains(name)) continue;
            if (change.ExpectedValue is not null) throw new KdbxException(KdbxErrorCode.Conflict);
            string value = change.NewValue!; // Add is the only operation expecting absence.
            Charge(name, value, ref bytes, ++count);
            result.Add(new CustomDataItem { Key = name, Value = value });
        }
        ct.ThrowIfCancellationRequested();
        items.Clear();
        items.AddRange(result);
    }
}
