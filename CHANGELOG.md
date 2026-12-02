# Changelog

## [0.3.2] - 2026-12-02

- Preserve mixed group/entry order in read, write, clone and reorder operations. Track move timestamps and prevent destructive cross-database moves.
- Add inherited search/auto-type policy accessors, recycle-bin restoration, and history restoration with count and estimated-byte retention.
- Preserve absent timestamp fields, extend maintenance days to UInt32, honor standard-field protection defaults, normalize inline binary values and validate scalar domains/live identifiers before saving.
- Update the schema inventory and add targeted model regression tests; the opaque extension and independent interoperability gates remain open.

## [0.3.1] - 2026-12-02

- Expand typed XML metadata, custom data, group and entry properties, memory-protection flags, deletion tombstones and 64-bit usage counters; extend version preflight and loss guards.
- Traverse the XML document, groups, entries and history with a guarded forward reader and emit them with XmlWriter without a full XDocument. Bounded local fragments remain for scalar/metadata mapping.
- Default to full strict builds; retain only the quick option. Show live test outcomes, counts and timings while preserving authoritative TRX verification and slowest-case reports.
- Add regression tests for version restrictions, metadata round trips, protected history order and permanent deletion.

## [0.3.0] - 2026-12-01

- Centralize exact KDBX 3.1, 4.0 and 4.1 write policy, version selection and feature preflight; preserve the source minor version by default.
- Add checked conversions for the represented model; refuse unknown content and known lossy conversions.
- Generate and verify legacy encrypted HeaderHash, preserve header comments and public custom dictionaries, and support Argon2 wire versions 1.0 and 1.3.
- Add version matrix tests, conversion and tamper regressions, independent Argon2 v1.0 vectors, exact-version package consumer and Native AOT scenarios.
- Add COMPLIANCE.md as a live inventory of supported and pending binary/XML features; retain the existing security and coverage gates.

## [0.2.10] - 2026-12-01

- Add reserve coverage regressions for resource policies, model validation, XML loss detection, stream budgets, external KDF ownership, and failed or cancelled saves.
- Keep coverage thresholds and production behavior unchanged.

## [0.2.9] - 2026-12-01

- Extend negative and boundary tests for cipher streams, fingerprints, XML loss guards, resource budgets, admission and error classification.
- Export the exact uncovered source lines from merged unit and integration coverage, even when strict coverage enforcement fails. Coverage targets are unchanged.

## [0.2.8] - 2026-12-01

- Simplify the build interface to two independent, combinable options: release and cover. Running without arguments retains the standard build.
- Always run Native AOT and package validation; retain deliberate lock regeneration as a maintenance-only PowerShell option.

## [0.2.7] - 2026-12-01

- Expose named Windows build modes: quick (default), release (extended QA), cover (extended QA and strict coverage), locks, validate and noaot; support help and optional nopause without leading switches.
- Keep one console line per actual TRX result, print each suite case count, and retain individual results in a combined text report.

## [0.2.6] - 2026-12-01

- Use an explicit NuGet consumer configuration rather than repeated command-line source arguments to avoid malformed local paths for the HTTPS feed during Windows restore.
- Restrict KeePassXC.Kdbx to the local build feed and all other packages to nuget.org using package source mapping; keep advisory checks and exact package SHA-256 validation enabled.
- Clarify that the isolated consumer lock is temporary and is validated within the current build, unlike the committed portable and AOT locks.

## [0.2.5] - 2026-12-01

- Select one logical Cobertura report per test suite, deduplicating byte-identical VSTest attachment copies by SHA-256. Reject missing or distinct ambiguous reports and keep strict coverage targets unchanged.
- Add coverage selector regression checks for single reports, duplicate attachments, ambiguous reports, and missing or empty suites.

## [0.2.4] - 2026-12-01

- Add per-case VSTest TRX reporting with explicit pass, fail and skip outcomes, duration, and consistent result counters; reject incomplete reports.
- Collect and merge library line coverage from unit/integration suites, report module targets and suite branch coverage, and support strict coverage enforcement.
- Add independent AES/ChaCha20/Twofish/Salsa20, Argon2d/id, key composition, SHA/HMAC vectors; deterministic outer/inner header, variant dictionary, block, XML and key-file corpora.
- Add faulting stream tests, commit conflicts, Windows replacement failures, repeated large-file round trips and measured CSV reports. Bound key-file XML complexity and classify invalid UTF-8 in variant dictionaries.
- Initialize and validate separate portable/AOT dependency locks, inventory package license/provenance metadata, repeat a deterministic DLL build in full mode and verify the actual packed NuGet through an isolated consumer restore.
- Extend Native AOT smoke to the supported cipher/format/compression matrix, Argon2 variants, key files, async I/O and negative authentication/integrity cases.
- Keep performance and coverage measurements as build outputs rather than unverified claims. Full external KDBX compatibility and independent security review remain release gates.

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
