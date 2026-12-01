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
