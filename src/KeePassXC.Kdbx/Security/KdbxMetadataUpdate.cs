using System.Security.Cryptography;
using System.Text;

namespace KeePassXC.Kdbx;

/// <summary>Prepares a verified encrypted candidate for a database metadata update.
/// This API never replaces the source database and does not provide cross-process commit coordination.</summary>
public static partial class KdbxMetadataUpdate
{
    private const int MaxItemBytes = 1024 * 1024;
    private const int MaxNamespaceBytes = 64 * 1024 * 1024;
    private const int MaxItems = 200_000;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>Reads a fresh source, appends immutable metadata items in the supplied namespace,
    /// writes and reopens an encrypted candidate, and publishes it to a new sibling path.
    /// Existing identical items are accepted; conflicting values, opaque content, incompatible
    /// saves, and an existing candidate path are refused. The caller must serialize access to
    /// the credential provider and the input dictionary.</summary>
    /// <param name="sourcePath">Original database path. Never written by this operation.</param>
    /// <param name="candidatePath">New file in the source directory. Never overwritten.</param>
    /// <param name="key">Caller-owned composite key, used for both source and candidate.</param>
    /// <param name="namespacePrefix">Case-sensitive, nonempty key prefix ending in a slash.</param>
    /// <param name="additions">Complete keys and values to append, within the namespace.</param>
    /// <param name="ct">Cancellation token, observed before candidate publication.</param>
    /// <returns>SHA-256 of the encrypted source file read by this operation. This is an optimistic
    /// fingerprint, not a filesystem compare-and-swap token. Do not persist it in archive metadata.</returns>
    public static byte[] Prepare(string sourcePath, string candidatePath, CompositeKey key,
        string namespacePrefix, IReadOnlyDictionary<string, string> additions, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(additions);
        ArgumentException.ThrowIfNullOrWhiteSpace(namespacePrefix);
        if (namespacePrefix.Length < 2 || !namespacePrefix.EndsWith('/') || namespacePrefix.Length > 256)
            throw new ArgumentException("Invalid metadata namespace.", nameof(namespacePrefix));
        return PrepareCore(sourcePath, candidatePath, key, () =>
        {
            var requested = new Dictionary<string, string>(StringComparer.Ordinal);
            long inputBytes = 0;
            foreach (var pair in additions)
            {
                ct.ThrowIfCancellationRequested();
                if (!pair.Key.StartsWith(namespacePrefix, StringComparison.Ordinal) || pair.Key.Length == namespacePrefix.Length ||
                    !requested.TryAdd(pair.Key, pair.Value))
                    throw new KdbxException(KdbxErrorCode.Format);
                Charge(pair.Key, pair.Value, ref inputBytes, requested.Count);
            }
            return items => Append(items, namespacePrefix, requested, ct);
        }, ct);
    }

    private static byte[] PrepareCore(string sourcePath, string candidatePath, CompositeKey key,
        Func<Action<List<CustomDataItem>>> prepareUpdate, CancellationToken ct)
    {
        sourcePath = Path.GetFullPath(sourcePath);
        candidatePath = Path.GetFullPath(candidatePath);
        string directory = Path.GetDirectoryName(sourcePath)!;
        if (FileFingerprint.SamePath(sourcePath, candidatePath) ||
            !FileFingerprint.SamePath(directory, Path.GetDirectoryName(candidatePath)) ||
            File.Exists(candidatePath) || Directory.Exists(candidatePath))
            throw new KdbxException(KdbxErrorCode.Conflict);
        ct.ThrowIfCancellationRequested();
        var update = prepareUpdate();
        // The read handle denies ordinary writes/deletes on Windows during preparation.
        // On other systems it is not a cross-process lock. Neither case grants a commit lease.
        using var source = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        int maxFileBytes = new KdbxResourceLimits().MaxFileBytes;
        byte[] sourceHash = FileFingerprint.Compute(source, maxFileBytes, ct);
        using var db = KdbxDatabase.OpenWithKey(sourcePath, key, ct);
        if (db.HasUnsupportedContent || db.HasPreservedContent)
            throw new KdbxException(KdbxErrorCode.DataLossRisk);
        var version = db.Version;
        db.Settings.SaveVersionMode = KdbxSaveVersionMode.Preserve;
        db.Settings.CompatibilityPolicy = KdbxCompatibilityPolicy.Strict;
        update(db.Metadata.CustomData);
        if (db.GetTargetVersion() != version || db.GetSaveCompatibilityIssues().Length != 0)
            throw new KdbxException(KdbxErrorCode.DataLossRisk);

        // Same random inner stream for the two in-memory comparison streams; no plaintext
        // files or persisted semantic digest. The actual candidate uses fresh crypto material.
        byte[] comparisonKey = RandomNumberGenerator.GetBytes(64);
        string staging = Path.Combine(directory, $".kdbx-meta-{Guid.NewGuid():N}.tmp");
        bool ownsStaging = false;
        try
        {
            // SaveAs is no-overwrite and publishes only a complete encrypted file.
            db.SaveAs(staging, ct);
            ownsStaging = true;
            using (var reopened = KdbxDatabase.OpenWithKey(staging, key, ct))
            {
                if (reopened.HasUnsupportedContent || reopened.HasPreservedContent ||
                    !SameProtection(db, reopened) || !SameMetadata(db.Metadata.CustomData, reopened.Metadata.CustomData) ||
                    !SameProjection(db, reopened, comparisonKey, ct))
                    throw new KdbxException(KdbxErrorCode.DataLossRisk);
            }
            FileFingerprint.RequireMatch(sourcePath, sourceHash, maxFileBytes, ct);
            ct.ThrowIfCancellationRequested();
            // Atomic publication to a previously nonexistent sibling; never replace source.
            File.Move(staging, candidatePath);
            ownsStaging = false;
            return sourceHash;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(comparisonKey);
            if (ownsStaging)
            {
                try { File.Delete(staging); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    private static void Charge(string name, string value, ref long bytes, int count)
    {
        // Measure the entire resulting namespace, not just the incremental update.
        int size;
        try
        {
            size = StrictUtf8.GetByteCount(value);
            bytes += (long)StrictUtf8.GetByteCount(name) + size;
        }
        catch (EncoderFallbackException) { throw new KdbxException(KdbxErrorCode.Format); }
        if (size > MaxItemBytes || name.Length > 4096 || bytes > MaxNamespaceBytes || count > MaxItems)
            throw new KdbxException(KdbxErrorCode.ResourceLimit);
    }

    private static void Append(List<CustomDataItem> items, string prefix,
        Dictionary<string, string> additions, CancellationToken ct)
    {
        var existing = new Dictionary<string, CustomDataItem>(StringComparer.Ordinal);
        long bytes = 0;
        int count = 0;
        foreach (var item in items)
        {
            ct.ThrowIfCancellationRequested();
            if (!existing.TryAdd(item.Key, item)) throw new KdbxException(KdbxErrorCode.DataLossRisk);
            if (item.Key.StartsWith(prefix, StringComparison.Ordinal))
                Charge(item.Key, item.Value, ref bytes, ++count);
        }
        foreach (var (name, value) in additions.OrderBy(pair => pair.Key, StringComparer.Ordinal))
        {
            ct.ThrowIfCancellationRequested();
            if (existing.TryGetValue(name, out var old))
            {
                if (!string.Equals(old.Value, value, StringComparison.Ordinal))
                    throw new KdbxException(KdbxErrorCode.Conflict);
                continue;
            }
            Charge(name, value, ref bytes, ++count);
            // Modification timestamps require KDBX 4.1. The immutable operation's timestamp
            // belongs in its value; do not upgrade an existing KDBX just to add bookkeeping.
            items.Add(new CustomDataItem { Key = name, Value = value });
        }
    }

    private static bool SameMetadata(List<CustomDataItem> expected, List<CustomDataItem> actual)
    {
        if (expected.Count != actual.Count) return false;
        for (int i = 0; i < expected.Count; i++)
            if (expected[i].Key != actual[i].Key || expected[i].Value != actual[i].Value ||
                expected[i].LastModificationTime != actual[i].LastModificationTime) return false;
        return true;
    }

    private static bool SameProtection(KdbxDatabase expected, KdbxDatabase actual)
    {
        var a = expected.Settings;
        var b = actual.Settings;
        return expected.Version == actual.Version && a.Format == b.Format && a.Cipher == b.Cipher &&
            a.IsCompressed == b.IsCompressed && a.InnerStreamAlgorithm == b.InnerStreamAlgorithm &&
            SameBytes(a.PublicCustomData, b.PublicCustomData) && SameBytes(a.LegacyHeaderComment, b.LegacyHeaderComment) &&
            ((a.Kdf, b.Kdf) switch
            {
                (AesKdf x, AesKdf y) => x.Rounds == y.Rounds,
                (Argon2Kdf x, Argon2Kdf y) => x.Type == y.Type && x.Version == y.Version &&
                    x.MemoryKib == y.MemoryKib && x.Iterations == y.Iterations && x.Parallelism == y.Parallelism,
                _ => false
            });
    }

    private static bool SameBytes(byte[]? a, byte[]? b) => a is null ? b is null : b is not null && a.AsSpan().SequenceEqual(b);

    private static bool SameProjection(KdbxDatabase expected, KdbxDatabase actual, byte[] key, CancellationToken ct)
    {
        // Compare the entire supported XML projection, including ordering, history, metadata,
        // protected strings and references. For V3 omit the necessarily different header hash.
        // V4 inner-header binary data is compared separately, not merely by reference index.
        var left = new KdbxXmlWriter(expected, new ProtectedStream(expected.Settings.InnerStreamAlgorithm, key), expected.Version.Major == 4, ct);
        var right = new KdbxXmlWriter(actual, new ProtectedStream(actual.Settings.InnerStreamAlgorithm, key), actual.Version.Major == 4, ct);
        if (left.BinaryPool.Count != right.BinaryPool.Count) return false;
        for (int i = 0; i < left.BinaryPool.Count; i++)
        {
            ct.ThrowIfCancellationRequested();
            var a = left.BinaryPool[i];
            var b = right.BinaryPool[i];
            if (a.IsProtected != b.IsProtected || !a.Data.AsSpan().SequenceEqual(b.Data)) return false;
        }
        byte[] aHash = Digest(left, expected.ResourceLimits, ct);
        try
        {
            byte[] bHash = Digest(right, actual.ResourceLimits, ct);
            try { return CryptographicOperations.FixedTimeEquals(aHash, bHash); }
            finally { CryptographicOperations.ZeroMemory(bHash); }
        }
        finally { CryptographicOperations.ZeroMemory(aHash); }
    }

    private static byte[] Digest(KdbxXmlWriter writer, KdbxResourceLimits limits, CancellationToken ct)
    {
        using var hash = SHA256.Create();
        using var sink = new CryptoStream(Stream.Null, hash, CryptoStreamMode.Write, leaveOpen: true);
        writer.WriteTo(sink, limits.Snapshot(), ct);
        sink.FlushFinalBlock();
        return hash.Hash!;
    }
}
