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
