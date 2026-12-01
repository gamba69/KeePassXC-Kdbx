# Changelog

## [0.2.3.1] - 2026-12-01

- Add shared, configurable admission for database I/O and built-in direct KDF calls, with bounded separate waiting queues and aggregate requested Argon2 memory.
- Add cancellable direct AES/Argon2 overloads, consistent lease ownership and rejection of recursive admission.
- Add detailed operation IDs, elapsed time, known input size, terminal outcomes and classified errors without changing legacy progress callback stages.
- Preserve committed save outcomes if a terminal observer throws; add cancellation checkpoints during fingerprints and XML inventory.
- Preserve wrapped resource-limit categories and classify additional BouncyCastle data-length/cipher failures. Clear protected-stream output on cipher failure.
- Add admission, cancellation and progress regressions; accept a nonzero fourth version component for this interim revision.

## [0.2.3] - 2026-12-01

- Stream authenticated/hashed blocks, encryption, compression and XML I/O without full serialized payload copies. Bound ChaCha20 and Twofish scratch buffers.
- Enforce output file, payload, block, node and XML character budgets while writing; preflight model text and attachment budgets.
- Serialize database KDF execution process-wide, allow cancellation while waiting and during AES-KDF, and discard a completed Argon2 result if cancelled.
- Expose stage-local byte progress and guard synchronous callback re-entry on the same database.
- Add streaming, limits, cancellation, authentication and KDF admission regression tests.

## [0.2.2] - 2026-12-01

- Snapshot caller-owned composite keys; add explicit disposable key lifecycle and reject reuse of disposed databases and credentials.
- Add typed, sanitized file-operation error codes, optimistic SHA-256 conflict detection, rollback of failed reloads, and no-overwrite save-as/key-file creation.
- Refuse saving detected unsupported XML, header/KDF extensions, orphan binaries and lossy downgrade cases until full KDBX model support.
- Explicitly audit direct/transitive NuGet dependencies during restore, failing on advisory or audit-source warnings.
- Add security hardening regression cases for ownership, conflicts, loss prevention and diagnostics.

## [0.2.1] - 2026-12-01

- Remove an accidentally duplicated protected-value scan from date parsing; retain the single XML-root scan before model construction.
- Replace the optional Argon2 variant parameter with explicit four-, five- and six-argument constructor overloads, preserving the default Argon2id behavior and explicit resource policies without suppressing public API analyzer diagnostics. Update the API baseline and add a constructor regression test.

## [0.2.0] - 2026-12-01

- Introduce a per-database resource policy with configurable KDF, file, payload, block, XML and binary limits; preserve the previous default KDF work budget.
- Verify KDBX 4 header SHA before KDF, validate required header fields and block framing, authenticate the terminator, and reject trailing file data.
- Bound decompression and XML parsing before building the model; reject invalid binary references, duplicate fields, unsupported protected elements and protected-stream order mismatches.
- Generate a fresh KDF seed/salt for every save; write the standard AES-KDF UUID and keep support for the legacy alternate UUID on read.
- Replace direct destination truncation with same-directory temporary-file serialization, disk flush and replacement. Update the destination association only after success. Async operations check cancellation at phase boundaries.
- Centralize KDBX block authentication; clear selected key, plaintext and stream buffers and remove secret-dumping diagnostics. Prevent group/history cycles from reaching recursive serialization.
- Retain binary protection flags when deduplicating identical attachment contents and collect binaries in nested history.
- Add security regressions, independently calculated AES-KDF and HMAC vectors, deterministic header mutation corpus and atomic-save tests. Full external compatibility and security validation remain release gates.

## [0.1.1] - 2026-12-01

- Accept legitimate Argon2 vaults with more than 100 iterations, including the inherited 135-pass Argon2d fixture. Cap iterations at 1024 and retain the previous worst-case memory-times-iterations budget.
- Add parameter acceptance and rejection regressions without running expensive KDFs in the boundary tests. Preserve the original encrypted fixture and its read tests unchanged.

## [0.1.0] - 2026-12-01

- Establish an independent source baseline with its own package, assembly and namespace identity, .NET 10 target and unified Windows build.
- Preserve upstream model, implementation, tests, fixtures, and MIT attribution.
- Correct Argon2id algorithm UUID and outer-header terminator serialization.
- Bound Argon2 and AES-KDF parameters, outer-header lengths and variant dictionary lengths; reject duplicate variant entries and unsupported Argon2 parameters.
- Introduce an explicit pre-derived composite-key component API with defensive copying. Clear selected temporary key buffers and use constant-time HMAC comparisons.
- Add independent header format assertions, an Argon2id known-answer test, negative cases, and a Native AOT smoke harness generating synthetic databases for external verification.
- Preserve existing XML key-file v2 parsing and its regression tests from the imported revision.
- Add local package verification and SHA-256 output. No publication or upstream integration.
