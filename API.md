# Public API contracts

## Ownership and lifetime

`CompositeKey` implements `IDisposable`. Callers own and dispose their instance. `KdbxDatabase` constructors accepting a composite key copy its components at construction; later changes to the original do not affect the database. The database clears its private snapshot on disposal. File operations and model getters reject disposed objects. Settings, resource limits and mutable groups/entries are not thread-safe. External references to model objects are not erased by disposal.

```csharp
using var key = new CompositeKey("synthetic-only");
using var db = new KdbxDatabase("example.kdbx", key);
db.Open();
if (!db.HasUnsupportedContent)
    db.Save();
```

## Save and reload contracts

Save can replace only the exact tracked file if its encrypted bytes still match the recorded SHA-256 fingerprint. SaveAs refuses unrelated existing paths; select a fresh destination, rather than deleting a file automatically. Failed reloads preserve the last opened model and file fingerprint. A failed save before replacement leaves the existing destination unchanged. External-process races and filesystem durability are not completely controlled by the library. `HasUnsupportedContent` blocks both Save and SaveAs; it is conservative, not a guarantee of full format fidelity. Full format support remains a release gate.

## Errors

`KdbxException.Code` exposes stable category values for classified file-operation failures. No raw parser messages or inner exceptions are returned by classified failures. Wrong credentials and failed header authentication cannot always be distinguished. Handle `IOException`, `UnauthorizedAccessException`, `OperationCanceledException`, invalid caller settings and `ObjectDisposedException` separately. Not all third-party errors are classified yet.

| Code | Meaning |
| --- | --- |
| Authentication | Credentials/header authentication failed |
| Integrity | Integrity verification failed |
| Format | Malformed or truncated KDBX |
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
