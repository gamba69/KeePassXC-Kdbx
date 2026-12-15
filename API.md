# Public API contracts

## Conditional metadata candidate preparation (0.5.1)

Use `KdbxMetadataUpdate.PrepareChanges(sourcePath, candidatePath, key, namespacePrefix, changes, ct)` for mutable metadata snapshots. Each immutable `KdbxMetadataChange` uses a complete key:

```csharp
var changes = new[]
{
    KdbxMetadataChange.Add("example/v1/new", "initial"),
    KdbxMetadataChange.Replace("example/v1/state", "old", "new"),
    KdbxMetadataChange.Remove("example/v1/obsolete", "previous")
};
byte[] sourceHash = KdbxMetadataUpdate.PrepareChanges(sourcePath, candidatePath,
    key, "example/v1/", changes, cancellationToken);
```

Add requires absence, even if an existing value equals the new value. Replace and Remove require presence and an exact ordinal match of the previous value. Empty strings are ordinary values. A duplicate key, foreign key, empty batch or invalid XML text is rejected. All expectations are checked against the fresh source; conflicts publish no candidate. An unchanged Replace retains its optional modification timestamp; a changed value has no synthesized timestamp. Foreign metadata and untouched items retain their order and timestamps. New keys are appended in ordinal order.

The final namespace is bounded to 200,000 items, 1 MiB per value and 64 MiB of UTF-8 keys plus values. The request is bounded separately on the new and expected sides (64 MiB each including keys); an old value larger than 1 MiB can be removed or shrunk within these limits. Existing XML/file limits still apply. The caller must not mutate the input collection or concurrently use the credential provider. `PrepareChanges` shares the verified encrypted candidate pipeline and no-overwrite guarantees described below. It does not replace the original or coordinate a subsequent commit. Retry after a possibly completed commit requires rereading the source and resolving the expected state; a repeated Add or Remove is not silently accepted.

The original `Prepare` API remains available with its append-only, identical-value idempotence contract.

## Verified metadata candidate preparation (0.5.0)

`KdbxMetadataUpdate.Prepare(sourcePath, candidatePath, key, namespacePrefix, additions, ct)` reads a fresh source and appends immutable full keys to its encrypted `Meta/CustomData`. It never writes the original. The caller supplies a previously nonexistent sibling candidate path and an independently owned composite key. Existing equal values are idempotent; conflicting values and keys outside the namespace are rejected. KDBX 4.1 timestamps are not synthesized for older versions. The full namespace is bounded to 200,000 items, 1 MiB per value and 64 MiB of UTF-8 keys plus values; existing library XML/file limits may be stricter.

The encrypted candidate is reopened with the same credential factors and checked against the expected supported XML projection, binary pool, metadata, wire version, cipher, compression, protected stream and KDF cost parameters. Random salts, IVs and master seeds may change. The comparison digest is transient and is not a public secret-verification token. This is a same-engine round-trip check, not independent proof of arbitrary original XML fidelity. Opaque or unsupported content is refused. The caller must not mutate the input dictionary or use the hardware provider concurrently.

Publication uses a no-overwrite move to the new candidate path; no source replacement occurs. The return value is the encrypted original's SHA-256 fingerprint. It is an optimistic conflict indicator, not an atomic compare-and-swap or cross-process lock. Keep it transient. The caller must establish and independently qualify exclusive coordination before any later source replacement, verify the candidate and source under that coordination, retain an encrypted backup and verify the committed result. If coordination is unavailable, do not replace the source. In particular, a hash check followed by File.Replace does not itself prevent a concurrent external save. The ordinary Save/SaveAs contracts are unchanged. Use only trusted directories; no protection against a malicious process with write access to the directory is claimed.

## Integration checklist

- Use a private synthetic or backed-up vault and `using` for both the database and caller-owned composite key. The instance owns a credential snapshot, not the caller's key or hardware provider.
- Serialize all model access and file operations. On cancellation, await the accepted operation before disposal; competing calls and active disposal report `Conflict`.
- For ordinary saves, retain the source wire version unless an explicit compatible target is required. Inspect `GetSaveCompatibilityIssues()` and `GetCompatibilityReport()` before writing; success is not a guarantee of arbitrary extension fidelity.
- Preserve complete typed fields (including unknown passkey attributes, attachment protection flags and history) when copying supported content. A detached `Clone()` is a typed projection, not an opaque-lossless database transfer.
- UUID references use XML UUID bytes. The live index tracks identifier edits, attach/detach and reload; duplicate or empty identifiers never resolve arbitrarily. Changing a UUID does not rewrite REF strings. Non-UUID field matching still searches the live entries.
- A failed read retains the previous model; a pre-commit save failure does not replace the destination. Preserve backups and handle classified errors, ordinary I/O and cancellation separately.

## Format and data integrity finalization (0.3.6.7)

Each attachment decoded from a shared binary-pool address owns an independent mutable array (empty arrays need no storage). Editing its bytes does not modify another entry, a historical snapshot, or pinned opaque binary data. Disk deduplication remains by value and protection flag. Decoded binary limits charge additional copies and pinned snapshots; write admission conservatively charges each attachment occurrence, including history, plus retained pools and icons. Highly deduplicated files can exceed this expanded-model budget even when their encrypted size is small. Increase limits only for trusted data. Caller-assigned arrays and lists remain mutable and can be deliberately aliased; the library does not promise isolation of arbitrary host-constructed graphs. `Entry.Update`, `Clone` and `RestoreHistory` already copy typed attachment buffers. Detached clones are typed-only: opaque extensions stay with the original owner, and ordinary saves refuse to discard detached opaque owners. No automatic rewrite of unknown plugin references is attempted.

Legacy XML date parsing uses invariant culture; no new public API or format is introduced.

For compressed KDBX 3.1 attachment data, the Base64-decoded GZip input is bounded by `MaxPayloadBytes`, while decompressed attachment bytes and independent copies remain subject to `MaxBinaryBytes` and `MaxBinaries`. The enclosing payload and XML limits also remain in force. GZip framing overhead does not consume the decoded attachment budget.

## Format and data integrity (0.3.6.6)

All KDBX 4.0/4.1 output requires whole-second timestamps. `Time.PrecisionRequiresV3` is reported whenever a represented timestamp has a fractional second and the selected target is KDBX 4, regardless of source version. The library does not silently round or change the selected version; the caller must explicitly normalize the timestamp or choose KDBX 3.1 when otherwise compatible. KDBX 3.1 retains fractional timestamps.

Attachments are keyed by case-sensitive names in each entry or history snapshot. `Binary.DuplicateName` blocks writing ambiguous duplicate names; a decoded model retains both values so the caller may explicitly repair it. The same name in different entries or snapshots is valid. Opaque-content loss guards still apply.

Internal field-reference lookup uses the actual XML UUID bytes for `@I` and UUID output (`I`), not the mixed-endian .NET Guid display string. Changing a mutable UUID does not rewrite stored references; an old or ambiguous UUID reference remains unresolved. Detached entries and history snapshots are not lookup candidates. This is not a full KeePassXC placeholder engine or a new public API.

## File operation lifetime (0.3.6.2)

Each instance accepts at most one file operation, including work reserved but not yet dispatched. Competing operations fail with `Conflict`; `Dispose` also fails with `Conflict` while an operation is active, rather than waiting for I/O. Cancel, await completion, then dispose. Disposal is idempotent after completion and releases registered progress callbacks. Callers must still serialize model reads, mutation, settings and resource-limit changes against all file operations; the exposed mutable model is not a thread-safe snapshot. Settings passed to creation are retained, not copied. Borrowed hardware providers are not disposed by the database.

`Open(CancellationToken)`, `Save(CancellationToken)`, `SaveAs(path, CancellationToken)` and `ExportWithDataLoss(path, acknowledgeDataLoss, CancellationToken)` provide synchronous cooperative cancellation. `ExportWithDataLossAsync` uses the same explicit acknowledgment, compatibility policy and atomic new-file rules as its synchronous equivalent. `OpenWithKey` and `OpenWithKeyAsync` copy the supplied key before opening, while `OpenWithPassword(path, password, keyFile, ct)` provides a cancellable password factory and `OpenWithPasswordAsync(path, password, keyFile, ct)` performs password/key-file setup on a worker. Existing `Open(path, password, keyFile)` and instance `OpenAsync(ct)` retain their original signatures. Factory failures dispose their private database instances. Key-file parsing and an active Argon2 computation are not interruptible; cancellation is observed before the next supported boundary. An accepted instance operation with a pre-cancelled token still emits Started and Cancelled to the detailed observer. Nested file operations from active callbacks, including normally flowed execution contexts, fail with Conflict. Suppressing context flow or synchronously waiting on other work from callbacks is not supported.

## Ownership and lifetime

`CompositeKey` implements `IDisposable`. Callers own and dispose their instance. `KdbxDatabase` constructors accepting a composite key copy its components at construction; later changes to the original do not affect the database. The database clears its private snapshot on disposal. File operations and model getters reject disposed objects. Settings, resource limits and mutable groups/entries are not thread-safe. External references to model objects are not erased by disposal. Password input must be well-formed UTF-16. Invalid surrogate sequences are rejected with `KdbxException` (`Credential`) rather than silently hashing replacement characters. A failed `AddPassword` leaves prior components intact. Passwords are not normalized.

```csharp
using var key = new CompositeKey("synthetic-only");
using var db = new KdbxDatabase("example.kdbx", key);
db.Open();
if (!db.HasUnsupportedContent)
    db.Save();
```

## Save and reload contracts

Save can replace only the exact tracked file if its encrypted bytes still match the recorded SHA-256 fingerprint. SaveAs refuses unrelated existing paths; select a fresh destination, rather than deleting a file automatically. Failed reloads preserve the last opened model and file fingerprint. A failed save before replacement leaves the existing destination unchanged. Invalid UTF-16 in protected fields and invalid XML 1.0 text in ordinary typed fields are refused, not silently repaired. Typed string values retain CR, LF and CRLF across serialization. External-process races and filesystem durability are not completely controlled by the library. `HasUnsupportedContent` blocks both Save and SaveAs; it is conservative, not a guarantee of full format fidelity. Full format support remains a release gate.

## Errors

`KdbxException.Code` exposes stable category values for classified file-operation failures. No raw parser messages or inner exceptions are returned by classified failures. Wrong credentials and failed header authentication cannot always be distinguished. Handle `IOException`, `UnauthorizedAccessException`, `OperationCanceledException`, invalid caller settings and `ObjectDisposedException` separately. Not all third-party errors are classified yet.

| Code | Meaning |
| --- | --- |
| Authentication | Credentials/header authentication failed |
| Integrity | Integrity verification failed |
| Format | Malformed or truncated KDBX, or invalid model text on save |
| Unsupported | Unsupported feature |
| ResourceLimit | A configured resource limit was exceeded |
| Conflict | Tracked file changed/disappeared, destination exists or file operation is active |
| Credential | Missing or invalid composite key component |
| DataLossRisk | Save refused because the model cannot safely represent detected input |

Do not log plaintext data, keys, arbitrary third-party exceptions or decrypted fields. Keep backups and use synthetic/test copies until release validation is complete.

## Progress and cancellation

Set `db.Progress = (stage, bytes) => { /* dispatch to UI */ };` before `OpenAsync`, `SaveAsync` or `SaveAsAsync`. Synchronous operations report stages too. Counts are monotonic within each byte-counted stage, not a percentage; intermediate notifications are throttled to 64 KiB and the last notification need not equal the final size. Non-byte stages report zero. Callbacks run on the I/O thread and must not modify the model, dispose the database or invoke library operations. A callback failure aborts before commit. Await completion for success. Cancellation is cooperative; AES-KDF checks every 1024 rounds, and Argon2 completes its current transformation before cancellation is surfaced.

`DetailedProgress` is an optional additional `Action<KdbxOperationProgress>` observer. Each accepted file operation has a unique ID, monotonic elapsed time, stage-local bytes and a nullable known stage total (the initial open fingerprint uses the source file length). `Started`, `WaitForResources` and exactly one of `Completed`, `Cancelled`, `Failed` are delivered only to this observer. A failure before database-instance admission (e.g. disposed database or competing operation) has no event. `ErrorCode` is populated for classified failures only. Terminal observer exceptions are ignored; all other observer exceptions abort the operation. Observer callbacks must not synchronously reenter library operations, await their own operation or dispose other active databases. The legacy callback remains supported, with the original stage set. Do not treat the last throttled byte notification as the final size.

## Shared admission

```csharp
KdbxConcurrency.Configure(maxOperations: 2, maxConcurrentKdfs: 1,
    maxKdfMemoryKib: 1024 * 1024, maxQueuedOperations: 32);
```

Configure only while the admission controller has no active leases or waiters. Defaults are shown above. Both file operations and direct built-in `AesKdf.Transform` / `Argon2Kdf.Transform` share KDF admission. Explicit token overloads are available for both. The requested memory budget is charged before Argon2 begins and released only after its computation and result handling. The two admission queues each have the configured limit; zero disallows waiting. Exceeding the memory or queue budget throws `KdbxException` with `ResourceLimit`. Configuration during active admission or recursive acquisition throws `Conflict`. Admission is not FIFO; waiting checks cancellation at least every 50 ms while scheduled. The limit is not a hard process-memory cap, does not bound retained models, and does not count tasks still waiting to be scheduled by the host. Custom `IKdf` implementations called by the database take a slot but have no declared memory charge; arbitrary implementations called directly by a host are outside the library policy. Do not invoke built-in KDFs recursively from a custom KDF under a lease.

## Wire-version selection

`KdbxFormatCapabilities.CanRead` means the major framing can be attempted; `CanWrite` means the exact version is eligible for output. `KdbxSettings.SaveVersionMode` defaults to `Preserve`, including exact 4.0/4.1 minor versions; changing the legacy `Format` generation explicitly selects its default minor. `Explicit` requires `TargetVersion`; `Latest` selects 4.1, and `MinimumCompatible` selects the oldest eligible version for the represented model and settings. `GetTargetVersion()` reports the selected wire version; `Version` describes the last successfully created/opened/saved version. `GetSaveCompatibilityIssues()` returns a detached array of stable, non-secret feature identifiers. It may reject an invalid policy or resource limit; it does not execute a KDF, access files, or certify full XML fidelity. Do not mutate model/settings concurrently with operations.

The KDF and cipher are never silently replaced by format selection. `PublicCustomData` (4.x only) and `LegacyHeaderComment` (3.x only) are defensive byte-array copies containing UNENCRYPTED header data. The former is an encoded, validated Variant Dictionary. An incompatible conversion is refused, unless the caller explicitly removes an incompatible optional value. `Argon2Kdf.Version` exposes the actual wire version; the new constructor accepts 0x10 or 0x13. Existing constructors retain 0x13. See [COMPLIANCE.md](COMPLIANCE.md).

## XML model additions

Metadata exposes additional optional KDBX scalar fields and memory-protection flags. Metadata, Group and Entry expose `List<CustomDataItem>` (case-sensitive keys; duplicate keys cannot be saved). `KdbxDatabase.DeletedObjects` exposes root deletion tombstones. `Times.UsageCount64` preserves the unsigned wire value; the original `UsageCount` property is a checked signed 32-bit compatibility accessor. Version selection refuses unavailable XML features rather than deleting them. New properties are copied into entry history and clones. Unknown XML remains read-only when loss cannot be excluded.

## Model operations and ordering

`Group.Children` exposes a read-only mixed list of direct `Entry` and `Group` objects. `Entries` and `Groups` remain typed projections. `ReorderChild(child, index)` changes the final position and updates `LocationChanged`. `MoveTo` is a same-database operation for attached objects; cross-database transfer needs an explicit host workflow (credentials, icons, references and tombstones cannot safely be copied implicitly). Same-parent moves are no-ops; use reordering for position changes. `EffectiveAutoTypeEnabled`, `EffectiveSearchingEnabled` and `EffectiveAutoTypeSequence` expose inherited model settings, not an execution engine. Raw find APIs continue to traverse all objects.

`RestoreFromRecycleBin()` returns an item to its recorded previous parent if valid, otherwise to the root. Pass a destination explicitly for older formats without previous-parent metadata. The root and recycle bin cannot be moved through this restore API. Moves record previous parent in 4.1 output modes; minimum-compatible mode does not introduce a 4.1 requirement merely because a move took place. Permanent deletion records tombstones and clears affected database UI/template references. The model does not merge tombstones with another database.

`Entry.RestoreHistory(index)` backs up the current entry, restores copied content and expiry settings, keeps live identity/location, and applies retention. Count and size limits are applied on `Update`/restore, not during load or ordinary save. The byte estimate is deterministic and deliberately not claimed identical to KeePass's internal memory estimator. `Update` accepts a caller callback and is not a transaction around arbitrary caller side effects. New standard string fields on attached entries follow metadata protection defaults; existing fields retain explicit flags.

`Metadata.MaintenanceHistoryDays32` is the optional unsigned wire value; the previous `MaintenanceHistoryDays` signed accessor throws on overflow. Parsed timestamp container/field absence is retained internally and setting a field makes it present. Generated timestamps use whole UTC seconds. Empty/duplicate live UUIDs and invalid numeric policies are rejected by write-model validation; history UUID reuse is allowed.

### Opaque content

`HasPreservedContent` reports whether opaque XML or unreferenced binary data is retained. It is separate from `HasUnsupportedContent`, which continues to prevent saving. By default preserved content pins the target to the source version; a narrowly scoped registered declaration can permit migration under Preserve. `GetSaveCompatibilityIssues()` may return `Content.PreservedRequiresSourceVersion` or `Content.PreservedOwnerMissing`; removing an opaque-bearing object is not silently treated as permission to discard its extension data. Opaque fragments are not exposed as editable XML and are not copied by detached model clones. See COMPLIANCE.md for the current boundary.


`GetReferenceIssues()` returns sorted, distinct, non-secret advisory `Reference.*` codes for typed references. A stale previous-parent or UI selection link is not automatically repaired or rejected. Mandatory write/parse validation still rejects invalid live identifiers and invalid binary references. `GetSaveCompatibilityIssues()` adds `Content.PreservedNestedAnchorMissing` for missing supported keyed anchors and `Header.UnsupportedContent` for detected unsupported header content. When an opaque decimal `Ref` is valid, the original pool is pinned: removing an attachment from a typed entry need not remove its old bytes from the encrypted pool. Do not use this operation as secure deletion.

### Compatibility policies

`KdbxSettings.CompatibilityPolicy` defaults to `Strict`. `Preserve` additionally admits exact-name namespaced direct XML fragments across supported wire versions when every fragment has one trusted `IKdbxExtensionHandler` declaration that approves the source/target pair. Protected, nested, referenced, or otherwise ambiguous fragments and unknown headers remain guarded. Register handlers explicitly on the opened database settings; no reflection, dynamic loading or secret values are involved. Declarations must be deterministic, trusted, and side-effect free. They do not parse or transform extensions.

`AllowDataLoss` only enables `ExportWithDataLoss(path, acknowledgeDataLoss)`. Inspect `GetCompatibilityReport(true)` first; the caller must explicitly acknowledge the omissions. The export writes a new encrypted file from the typed model, never overwrites an existing path, and leaves the source file association, version and opaque store unchanged. Ordinary `Save` / `SaveAs` remain loss-protected. This operation does not authorize writing unsupported input, bypassing cryptographic validation or dropping incompatible typed fields. Reports contain codes, severity, structural categories, source/target versions, typed owner UUIDs where available, preservation/conversion flags and recommended actions; no field values are included.

## Credentials and extension carriers

`CompositeKey.AddChallengeResponse(provider)` registers a borrowed device adapter. Use `KdbxDatabase.CreateWithKey(key, settings)` to create a database, or `new KdbxDatabase(path, key)` followed by `Open`/`OpenAsync`. Static components retain insertion order (normally password followed by key file). Registered providers contribute in registration order after static components in KDBX 4; in KDBX 3 the challenge digest contributes to the outer cipher key after the master seed. Provider-only credentials are allowed. Each open and save performs a fresh device operation with that file's challenge; responses are never cached or serialized. Providers must remain usable for all database snapshots, coordinate shared device access, enforce a bounded timeout and implement cancellation where possible. They receive the unmodified seed and must fill exactly 20 response bytes. For KeePassXC's YubiKey USB convention the host pads the seed to 64 bytes by appending bytes equal to the padding length when the seed is shorter than 64 bytes; the provider must implement the appropriate device protocol, including slot selection and touch handling. The library does not discover or drive YubiKey/OnlyKey devices. Provider failure is reported as a fixed Credential error, without device exception text. Cancellation is cooperative and resource admission remains held until the callback actually returns. Do not re-enter database or KDF operations from the callback.

`KeyFile.Generate(path, KeyFileFormat.XmlV2)` writes the XML v2 checksum format; `Hex` writes 64 ASCII hexadecimal characters. The default XML v1 and raw formats are unchanged. Existing files are never overwritten. XML versions outside 1.0/1.00 and 2.0/2.00 are rejected when a well-formed KeyFile document is recognized; arbitrary-file hashing remains supported.

`TotpCredential.Read(entry)` reads legacy KeePassXC seed/settings, `otp` (otpauth or KeeOtp), or KeePass 2 TimeOtp fields (Base32, Base64, hex, UTF-8). Multiple KeePass 2 secret representations are rejected. `Generate(instant)` computes RFC 6238 codes with SHA-1/256/512 or Steam encoding. Invalid inputs and unsupported algorithms/encoders fail explicitly. HOTP counter management is outside this API. `ToOtpAuthUri(issuer, account)` explicitly exports the secret; `WriteTo(entry)` intentionally replaces recognized TOTP fields with a protected URI and entry labels. It is a conversion operation, not a lossless rewrite of unknown URI parameters. Merely reading credentials does not change the original attributes.

`PasskeyCredential.Read(entry)` snapshots known and future `KPEX_PASSKEY_` fields plus the legacy username spelling. `HasRequiredMaterial` is only a presence test, not cryptographic validation. `CopyFields()` returns detached values and protection flags; `WriteTo(entry)` merges fields and forces protection on known sensitive values. It does not delete unmatched attributes or execute WebAuthn. If replacing a credential, construct a fresh entry or explicitly remove old fields to avoid mixing credentials. PEM and identifiers are kept as stored; no unsupported key algorithm is substituted. The host must implement authenticator behavior, import/export UI and independent validation.

`KeePassXcExtensions.Detect` recognizes extension carriers at entry, group and metadata scopes without returning contents or interpreting settings. It does not launch SSH agents, import shared files or contact browser processes. Original values remain in `Strings`, `Binaries` and `CustomData`; normal version and loss guards still apply. None of these helpers logs credentials. Model strings are managed and cannot be guaranteed zeroized. For history-aware edits call the existing `Entry.Update` explicitly.
