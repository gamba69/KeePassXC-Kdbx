# Security and limitations

## Host threat model

Treat vaults and key files as untrusted inputs. Resource checks constrain encoded and decoded processing, not the total host working set. In particular, repeated references to the same attachment can expand to multiple independent arrays; pinned copies and icons also consume the decoded budget. Legacy GZip input is separately bounded by `MaxPayloadBytes` and its output by the remaining `MaxBinaryBytes`. The index digest is a deduplication hint, not authentication; exact byte equality is required before sharing a disk address.

The host is responsible for private directories, access control, backups, trusted device providers, safe UI/log handling and coordinating other processes. Do not treat typed export, removal of an entry or disposal as secure erasure. Managed strings, externally retained model objects and third-party/OS copies cannot be reliably wiped. Active Argon2 computations finish before cancellation can be returned; no bounded cancellation latency is promised. The 0.3.6.10 full-build results in TESTING.md are regression evidence, not an independent security assessment.

This is a development library, not a completed security audit. Use only synthetic or disposable copies of databases until the release gates are satisfied. The current model does not implement every KDBX property. A conservative vocabulary guard prevents public file saves when it detects unsupported content; this is not proof of lossless round-trip coverage.

## Resource policy

Set `KdbxDatabase.ResourceLimits` or its properties before an operation. KDF constructors accept the same policy explicitly when needed. Defaults are deliberate implementation limits, not KDBX specification limits:

| Resource | Default |
| --- | --- |
| Argon2 memory | 1 GiB (minimum 8 KiB per lane) |
| Argon2 iterations | 1024 |
| Argon2 parallelism | 64 lanes |
| Argon2 memory × iterations | 104,857,600 KiB-passes (100 GiB-passes) |
| AES-KDF rounds | 100,000,000 |
| Encoded database file | 256 MiB |
| Decoded payload | 256 MiB |
| Encoded block | 16 MiB |
| Payload blocks, including terminator | 65,536 |
| XML depth | 128 (configurable up to 256) |
| XML characters | 64 Mi characters |
| XML reader nodes | 2,000,000 |
| Expanded attachment occurrences, retained binary pools and custom icons | 10,000 objects / 128 MiB aggregate decoded data |
| Outer header (fixed) | 16 MiB total / 4 MiB per field |
| Key-file input (fixed) | 16 MiB |
| Key-file XML complexity (fixed) | depth 128 / 2,000,000 nodes |

Argon2 versions 1.0 and 1.3; optional secret and associated data are rejected. The memory-times-iterations budget is an approximate work limit, not a runtime guarantee. The policy does not bound total process working set; decoded data, local XML fragments, model and cryptographic work areas can coexist. Saving checks KDF policy, model graph complexity, text and binary budgets before serialization. Streaming wrappers enforce encoded file, decoded payload, block count/size and serialized XML character/node/depth budgets. Local XML fragments and binary pools are still materialized; model preflight is conservative. These limits are not a hard bound on total allocations. Only seekable KDBX input is supported. Do not change the policy or model concurrently with an operation. Key files can be arbitrary binary data, as required by KeePass conventions. Malformed UTF-16 password input is rejected as Credential, without adding a key component. Typed unprotected XML text is validated for XML 1.0 characters and protected text for strict UTF-8 encodability before key derivation during saving. Protected values can contain valid Unicode characters that cannot be emitted as literal XML; unprotected values cannot. Invalid text is classified as Format with a fixed diagnostic and no offending value. Carriage returns in typed text are entitized to avoid XML newline normalization.

## Integrity and saving

KDBX 4 outer-header SHA is checked before key derivation; HMAC is verified before payload decryption, including the empty terminator. KDBX 3 checks its sequential blocks and terminal hash and verifies the SHA-256 HeaderHash stored inside the encrypted XML. Missing legacy HeaderHash disables saving; a mismatch aborts the read. Its legacy framing is not equivalent to KDBX 4 authenticated encryption. Both standard and legacy alternate AES-KDF identifiers are accepted; writes use the standard identifier. Source references: [KDBX specification](https://keepass.info/help/kb/kdbx.html) and [KeePassXC AES-KDF implementation](https://github.com/keepassxreboot/keepassxc/blob/develop/src/crypto/kdf/AesKdf.cpp).

Save operations use a unique same-directory temporary file, flush it to disk, then replace or move it into place. No delete-then-write fallback is used. Serialization or policy failure before replacement preserves an existing destination and the in-memory path association. This is not a crash-consistency guarantee for every filesystem; network filesystem behavior, OS replacement errors and directory metadata durability require host policy and backups. Temporary cleanup is best effort; an orphan temporary file can contain incomplete encrypted data. Do not use shared or attacker-controlled directories. Cancellation is checked before replacement; a committed save is not rolled back on late cancellation.

## Failed stream operations

Legacy inner-stream identifiers are checked before key derivation and borrowed challenge-response providers are invoked. Outer-header parsing clears retained legacy inner-stream key and start-byte buffers on failure. Replacing a generated legacy stream key clears the replaced allocation; the temporary legacy header serialization buffer is also cleared. These fields are part of the unencrypted KDBX 3 header, not the master password or the derived encryption key.

An internal block reader cannot be resumed after an invalid block, incomplete or trailing framing, or failed end check. A block writer that fails during writing, emission, completion or flushing retains its original exception and cannot subsequently emit a successful terminator. A failed target is not flushed again by the block writer during disposal. A decoded payload limit violation clears the bytes just read into the destination and permanently rejects further reads of that wrapper. This is a fail-closed internal stream contract, not an assertion that previously delivered, validated blocks can be revoked. The file operation must still discard its temporary file or unpublished model on failure. I/O faults during other wrapper disposal and OS-level atomic replacement failure require further fault-injection review.

## Conflict detection and loss prevention

The SHA-256 fingerprint covers encrypted file bytes, not timestamps. A tracked destination must match the last successfully opened or saved file, before serialization and immediately before replacement. An unrelated existing destination is refused; a new destination uses no-overwrite move. A process-wide short commit gate serializes destination checks and renames performed by this library. This is optimistic concurrency, not an OS-wide compare-and-swap: other processes, symlinks/hardlinks, network filesystems, and a race between the final check and rename remain host concerns. No force-overwrite switch is provided. A failed reload restores the previous in-memory model and fingerprint. The exposed mutable model is not thread-safe; callers must serialize their own model access. Dispose does not wait for an active file operation: it reports Conflict, as do competing operations and active callback reentry. Cancel and await completion before disposing.

Unknown XML children and supported structural attributes at selected container boundaries are retained; other unsupported XML, duplicate singleton fields, unsupported header extensions/KDF dictionary keys and selected unsupported value encodings still mark the database as non-saveable. Unreferenced binaries are retained and charged to output limits. Protected opaque leaf bytes are held in owned buffers and cleared on disposal or failed parse; ambiguous protected structures cause a read failure. Strict mode pins opaque content to the source version; missing owners block ordinary saving. Trusted explicit migration declarations are restricted to direct, unprotected, reference-free namespaced fragments. Valid unqualified decimal opaque Ref attributes pin the complete original binary pool; missing or ambiguous references remain guarded. Pinning preserves addresses, not the semantics of arbitrary plugins. Previously referenced attachment bytes can remain in the encrypted pool after a typed removal, so this is not a secure-erasure mechanism. The guard is conservative and incomplete; many valid external vaults are expected to be read-only until full format support. The exact-version preflight refuses incompatible conversions of represented features, including protected binary output to 3.x, public custom data to 3.x, legacy comments to 4.x, named icon metadata below 4.1 and subsecond timestamps from 3.x to 4.x. Detected unsupported content is still non-saveable. The model and loss guard are incomplete; a successful preflight is not a full interoperability guarantee. Key-file generation never overwrites an existing destination; a same-directory temporary key file is flushed and moved without overwrite. Its cleanup is best effort; use a private directory, with restrictive ACLs on Windows. Unix key-file creation requests owner-only permissions.

## Dependency policy

Runtime cryptography uses BouncyCastle.Cryptography and .NET built-in cryptography. Runtime and build/test-only package versions are pinned in Directory.Packages.props and their resolved graphs in the lock files. Restore explicitly enables NuGet Audit for all dependencies at low severity or higher, using nuget.org as its audit source. NU1900–NU1905 are errors. A successful restore does not constitute a source-code or supply-chain audit; advisory database freshness and package provenance still require release review. See [Microsoft NuGet Audit documentation](https://learn.microsoft.com/en-us/nuget/concepts/auditing-packages).

## Sensitive data

Selected composite/derived/encryption keys, plaintext byte arrays, intermediate hashes and owned stream buffers are explicitly cleared. `SensitiveMemoryStream` wipes replaced allocations after successful resize, truncated data and its current buffer on disposal. Its span I/O avoids the inherited pooled-array fallback; overlapping writes that require growth use a temporary cleared copy. Other runtime and third-party buffers are outside this guarantee. Secret-dumping diagnostics have been removed. Managed strings, XML/model objects, other buffers from stream growth, runtime/OS copies and BouncyCastle engine internals are not guaranteed erasable. Do not log exceptions or decrypted content indiscriminately. No full zeroization or memory-forensics guarantee is claimed. A database owns an independent snapshot of its composite key. Explicit disposal clears the owned key components, detaches the model and releases its model/index references. Caller-owned keys and externally retained model references are not erased. Dispose caller-owned CompositeKey instances explicitly. No finalizer or full managed-heap zeroization guarantee is provided.

## Remaining release gates

- Argon2 cancellation inside BouncyCastle, process-wide memory profiling, remaining XML/model allocation optimization, comprehensive memory and dependency source review, systematic parser fuzzing and complete error taxonomy.
- Extend format/model fidelity and loss guards beyond the tested subset; verify the current revision independently.
- Independent KeePass 2 creation, real WebAuthn/passkey authentication, plugin behavior and hardware challenge-response verification. The recorded external CLI matrix covers tested wire formats, key files, TOTP and credential carriers, not these remaining behaviors. KDF identifiers alone do not establish hardware compatibility. See [COMPLIANCE.md](COMPLIANCE.md).
- Windows Native AOT, full regression suite, file-replacement fault injection and long-running memory/performance tests for the current revision. Do not infer a successful current build from older reports.

## Operation cancellation

Shared admission defaults to two active file operations, one active KDF, a 1 GiB aggregate requested Argon2-memory budget and 32 waiters in each of the separate file-operation and KDF queues. `KdbxConcurrency.Configure` changes these settings only when no leases or waiters are present. Database KDFs and direct built-in AES/Argon2 transformations use the same controller. Waiting and AES-KDF are cancellable; Argon2 keeps its slot until BouncyCastle returns and discards a cancelled result. Admission does not limit retained model memory, host scheduling queues or unrelated code, and is not a hard process-memory bound. A custom IKdf called by the database takes a slot but has no known memory reservation. Direct calls to arbitrary host KDFs cannot be governed. Admission is local to the loaded library instance, not a global system semaphore. Block, payload and XML reads/writes check cancellation cooperatively; individual synchronous OS and third-party calls may block. Detailed progress emits an outcome after success or failure; terminal observer exceptions cannot undo a commit. Progress observers must not reenter the library or mutate the model.


## QA evidence and build integrity

Variant dictionary strings use strict UTF-8 decoding; invalid UTF-8 is classified as malformed data. Key-file XML uses the same guarded reader for depth/node budgets. Portable and Windows AOT package graphs are locked separately after an explicit initial restore, and all subsequent restores check the lock; changing the dependency graph requires an explicit lock update. Review and commit generated lock files. The build inventories resolved package hashes, license metadata and repository URLs and verifies the actual local package with an isolated consumer. Inventory is not a legal/license approval. `build.bat` compares the SHA-256 of two portable DLL builds in the same environment; this is not a cross-machine reproducible-build guarantee. The SDK is pinned exactly in `global.json` with roll-forward disabled. CI and release workflows install that selected SDK. Review SDK updates together with their affected dependency lock files and rerun the full validation gate; record the actual SDK used. Scheduled audits check the active portable and Native AOT lock graphs against current NuGet advisories, official .NET security release metadata and the pinned documentation dependency. Passing an audit does not prove absence of vulnerabilities, nor certify older published binaries.

The QA suite adds bounded deterministic malformed-input corpora, independent cryptographic vectors and fault-injection tests. Coverage targets and performance metrics are measured by the build; they are not pre-certified. Remaining limitations include comprehensive third-party source review, coverage-guided fuzzing, OS crash/disk-full and cleanup failure tests, cross-process races, Argon2 internal cancellation and full model fidelity. The library remains pre-release.

The wire version policy is centralized in `KdbxFormatCapabilities`; only 3.1, 4.0 and 4.1 may be written. Future/legacy minor versions can be attempted under their known major framing but are read-only. Header custom data and legacy comments are intentionally unencrypted and must not contain secrets. Unknown KDF extensions still prevent writing. Argon2 v1.0 is supported for compatibility; v1.3 remains the default. See [COMPLIANCE.md](COMPLIANCE.md).

Selected nested composite fields use opaque overlays with stable keyed anchors and the same protected-byte lifetime rules. Unsupported binary header extensions are still guarded; arbitrary header data is not blindly copied into a vault with new seeds and keys. Advisory reference diagnostics contain codes only; structured compatibility reports may contain typed owner UUIDs, never field values.

Explicit typed-only export under AllowDataLoss writes a new encrypted destination without changing the source association or opaque store. It cannot export unsupported or ambiguous input, unknown cryptographic headers or incompatible typed model fields. Never treat this as a general-purpose repair tool or a secure-erasure guarantee.

## Credential adapters

Challenge providers are explicitly trusted host code, borrowed by independent composite-key snapshots. Static key components are copied; hardware responses and intermediate challenge hashes are wiped and not cached. The provider owns device-specific framing, timeouts, touch policy and cancellation. Calls occur under the KDF admission lease; cancellation cannot forcibly stop a blocked device call. A provider exception is translated to a fixed credential error unless cooperative cancellation was requested. Real hardware compatibility is not yet certified. TOTP and passkey model strings are secret-bearing managed strings like passwords; do not log, implicitly serialize or expose them. Base32-decoded secrets and temporary OTP MAC buffers are cleared; the original strings cannot be guaranteed wiped. Extension detection does not execute plugin settings or open external paths.
