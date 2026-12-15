# Changelog

## [0.5.3] - 2026-12-15

- Refresh the active dependency lock graphs using the pinned SDK; retain locked restore and full validation.
- Microsoft.NET.Test.Sdk: 18.12.0 -> 18.13.0.

## [0.5.2] - 2026-12-15

- Decouple dependency candidate generation from the published-package installation example in the README.
- Use a version-independent installation command and reject unexpected README edits in dependency patches.
- Add offline regressions for stale, versionless and absent installation examples; retain the pinned .NET 10 SDK, locked restores and full validation.

## [0.5.1] - 2026-12-15

- Add conditional Add, Replace and Remove metadata changes with exact expected-value checks and atomic candidate publication.
- Preserve the append-only API and reuse the encrypted candidate verification pipeline without changing the original database.
- Validate duplicate and foreign keys, XML text, request budgets and final namespace limits; support removing obsolete values.
- Add regression fixtures for mixed changes, conflict, empty values, limits, cancellation and source preservation.

## [0.5.0] - 2026-12-13

- Add an append-only metadata update preparation API for existing databases.
- Reopen the encrypted candidate and compare supported XML projection, binary pool, metadata and protection settings before no-overwrite publication.
- Reject incompatible or opaque source content, namespace conflicts, oversized metadata and existing destinations.
- Keep the original file untouched; cross-process coordination and replacement remain a separate host responsibility.
- Add regression fixtures for KDBX 3.1/4.0/4.1, composite credentials, history, attachments, conflicts and cancellation.

## [0.4.5] - 2026-12-09

- .NET SDK: 10.0.404 -> 10.0.405 (December security servicing update).
- Retain .NET 10 LTS, C# 14, strict SDK pinning and locked restore.

## [0.4.4] - 2026-12-07

- Refresh the active dependency lock graphs using the pinned SDK; retain locked restore and full validation.
- .NET SDK: 10.0.403 -> 10.0.404.
- BouncyCastle.Cryptography: 2.6.2 -> 2.7.0.
- Microsoft.NET.Test.Sdk: 18.8.1 -> 18.12.0.

## [0.4.3] - 2026-12-03

- Move all release, CI and Pages actions to verified Node.js 24-compatible versions.
- Add daily locked dependency and SDK/Python security audits, Dependabot monitoring, and a weekly or manually triggered full-validation dependency patch candidate; no automatic merge or publication.
- Keep SDK and active dependency locks pinned; move the website dependency to a tracked requirements file.

## [0.4.2] - 2026-12-03

- Pin the .NET SDK to 10.0.403 in global.json, disabling roll-forward, to match the committed 10.0.14 ILLink and Native AOT dependency graphs. CI and both release workflows install the SDK selected by the checked-out source's global.json. Keep locked restores and dependency auditing enabled.
- Update build prerequisites and the package installation example. GitHub Pages must be enabled separately in repository settings; the documentation generator is unchanged.

## [0.4.1] - 2026-12-03

- Remove the maintainer release procedure from the repository, documentation website, NuGet package and portable distribution. Keep release automation and verification unchanged.

## [0.4.0] - 2026-12-03

- First public 0.4 release line: independent .NET 10 KDBX library, exact 3.1/4.0/4.1 output policy, conservative loss guards, credential adapters, bounded streaming and Native AOT compatibility tester.
- Add branch/PR CI and separately authorized immutable GitHub Release and NuGet.org Trusted Publishing workflows, modeled on KeePassXC Cloud Transport. Attach the verified package, both distribution ZIPs and their SHA-256 sidecars. Never publish on a tag push or rebuild during NuGet publication.
- Publish the English documentation as a static GitHub Pages site generated from the canonical source documents.
- Keep the runtime, public API, dependencies and full QA thresholds unchanged from 0.3.6.11. External interoperability and independent security review remain limited to the documented evidence.

## [0.3.6.11] - 2026-12-03

- Reconcile public documentation, resource and operation lifetime contracts, index behavior and known interoperability limitations with the implemented library. Record the measured 0.3.6.10 full-build evidence, without claiming a new execution or external certification.
- Include the complete library documentation and tester guide in the NuGet and library distribution packages. Validate packaged documentation against source bytes, package identity and XML documentation, and verify both distribution archives against their staging trees before emitting SHA-256 sidecars.
- Keep public API, runtime code, dependency graph, cryptographic parameters and coverage gates unchanged.

## [0.3.6.10] - 2026-12-03

- Add 44 focused regression scenarios for malformed or unsupported KDF parameters, cancellation and derived-key ownership, malformed key files, model complexity, opaque owner diagnostics, references, auto-type cloning and wire primitives.
- Record the measured 0.3.6.9 coverage and scaling baseline from the successful full build. No production algorithms, API signatures, dependencies, cryptographic work factors or coverage thresholds are changed.

## [0.3.6.9] - 2026-12-03

- Index binary pool candidates by SHA-256, length and protection flag, with exact byte comparison and stable first-match ordering; preserve pinned holes and orphan multiplicity.
- Maintain a live UUID lookup alongside object identity, handling UUID edits, duplicate identifiers, subtree changes and database reloads without stale or ambiguous resolution.
- Add deterministic regression and scaling probes with synthetic data, reporting timings and allocation deltas without machine-dependent pass thresholds. Existing coverage targets and cryptographic work factors remain unchanged.

## [0.3.6.8] - 2026-12-03

- Bound legacy compressed attachment input by the payload limit independently of the expanded binary budget, so valid small GZip members can round-trip at the exact decoded-size limit.
- Update the binary-budget regression to count every attachment occurrence and custom icon, testing exact byte/count limits with equal and distinct protection flags. Add an independent compressed-input limit regression.

## [0.3.6.7] - 2026-12-03

- Isolate decoded attachment buffers across current entries, history and pinned opaque references; charge expanded copies before allocation and clear newly owned decoded bytes on failed reads.
- Count each attachment occurrence in write-model admission so on-disk deduplication cannot bypass the decoded-model budget on reopening.
- Interpret legacy timestamps with invariant culture and add integrity regressions for attachment isolation, history restoration, opaque owner moves and clones, and cross-version credential-carrier round trips.

## [0.3.6.6] - 2026-12-03

- Refuse fractional-second timestamp loss on every KDBX 4 save, not just legacy-to-modern conversion.
- Correct UUID field reference byte order, support UUID output and track entries by object identity so renames, duplicate identifiers and removals cannot resolve stale UUID references.
- Reject duplicate attachment names per entry or history snapshot during format preflight, without dropping either attachment on read.
- Add format/data-integrity regressions across writable KDBX versions; retain the existing public API and dependencies.

## [0.3.6.5] - 2026-12-03

- Specify the nullable exception result of the active-save disposal regression worker explicitly to satisfy nullable analysis without changing the disposal contract.

## [0.3.6.4] - 2026-12-03

- Align the existing active-save regression test with the nonblocking disposal contract introduced in 0.3.6.2. Verify that disposal on another worker returns Conflict before the commit barrier is released, the save succeeds, and explicit disposal after completion is idempotent.

## [0.3.6.3] - 2026-12-03

- Fix public API analyzer errors introduced in 0.3.6.2: give the new password factories distinct names and register all nine added signatures in the unshipped API baseline. Preserve the existing shipped API and keep compatibility analyzers enabled.
- Update operation-lifetime tests and API documentation to use the new factory names.

## [0.3.6.2] - 2026-12-03

- Reserve database instances before dispatching asynchronous file operations; reject competing operations and disposal during active work without waiting for I/O.
- Reject nested file operations in progress callback execution contexts, preserve terminal cancellation notifications and release reservations on every exit.
- Add cancellable synchronous I/O, asynchronous typed export and composite-key/password open factories; dispose failed factory instances and release progress callback references on disposal.
- Add public API and operation-lifetime regression tests. Mutable model objects remain caller-synchronized.

## [0.3.6.1] - 2026-12-03

- Reject unsupported legacy inner ciphers before KDF admission and challenge-response device access. Clear replaced legacy header key buffers, failed header reads and temporary legacy header serialization buffers.
- Make internal block streams terminal after integrity, framing or write failures; preserve the original write failure category and prevent a failed writer from emitting a success terminator on retry.
- Clear over-budget decoded bytes and refuse continuation after a decoded payload limit failure.
- Add security regression cases for both block framings, I/O fault injection, resource limits and early header validation; retain existing algorithms, public API and coverage thresholds.

## [0.3.6] - 2026-12-03

- Harden sensitive in-memory streams: clear abandoned allocations and truncated data, and avoid uncleared pooled copies for span I/O.
- Refuse malformed UTF-16 passwords, protected strings and variant-dictionary text instead of substituting replacement characters; validate typed XML text before key derivation and preserve carriage returns on write.
- Add regression tests for allocation lifetime, overlapping span writes, invalid text, atomic save refusal and mixed-newline round trips across all writable wire versions.
- Reconcile compliance and security documentation with recorded independent CLI interoperability evidence; distinguish current implementation checks from pending release validation.

## [0.3.5.6] - 2026-12-03

- Replace the Compatibility Tester GUI framework with native Windows controls and source-generated Win32 interop; keep the existing automated and manual test logic.
- Preserve four tabs, live results, cancellation, file selection, window persistence and reports; close only after active work finishes cancellation.
- Use a new separately audited Native AOT lock graph and reject any loose DLL in the tester publish output.

## [0.3.5.5] - 2026-12-02

- Check external CLR requirements without launching executables, preserve publisher runtime configuration, and run one synthetic read preflight per CLI before the matrix. Missing runtimes skip dependent cases; startup failures and timeouts stop further invocations of that tool.
- Report preflight status separately, allow unaffected checks to continue, and guard manual GUI launches. Add runtime-decision and tool-gate self-tests.

## [0.3.5.4] - 2026-12-02

- Split Compatibility Tester into Environment, Automated, Manual and Report tabs with individual scenario controls, live result filtering, failed-case retry and remembered window geometry.
- Download official stable portable KeePassXC, KeePass 2 and matching KPScript on demand, verify published SHA-256, cache immutable archives and extract fresh session copies with separate configurations. Support exact release selection and offline reuse.
- Record release versions, URLs, digests and OS in reports and export an environment lock; restore a recorded lock only after reconciling it with official manifests. Add offline archive and checksum parser self-tests.
- Keep Native AOT distribution and the library API/dependency graph unchanged. Hardware remains opt-in; browser integration requires a disposable OS profile.

## [0.3.5.3] - 2026-12-02

- Correct the packaged external fixture password and run the same fixture checks during the Native AOT self-test.
- Exercise KDBX 4.1-specific group tags and QualityCheck in external round trips; require 4.1 retention and distinguish Argon2d from Argon2id in reports.
- Query KeePassXC CLI version when executable version metadata is absent.

## [0.3.5.2] - 2026-12-02

- Publish the Compatibility Tester as Windows x64 Native AOT in both build modes; keep only native executable dependencies, fixtures and documentation in the distribution.
- Use source-generated JSON report metadata; disable unsupported built-in COM interop for Avalonia 11 and verify the packaged runtime has no dynamic code support.
- Use an independent AOT tester lock graph, inspect PE headers to reject managed binaries and exclude debug symbols from the portable archive. Consolidate package notices without discarding them.

## [0.3.5.1] - 2026-12-02

- Fix Compatibility Tester notice packaging on Windows PowerShell 5.1 by enumerating the deserialized inventory directly and validating scalar package identifiers.
- Add packaging stage labels and failure location/stack diagnostics.

## [0.3.5] - 2026-12-02

- Add a separate Avalonia Windows x64 Compatibility Tester with external-tool automation, five guided manual scenarios, synthetic fixtures and non-secret JSON/TXT reports.
- Publish standalone tester and library ZIP archives alongside NuGet, with separate restore/audit graph, packaged executable smoke test and SHA-256 checksums.
- Report missing tools and untested hardware explicitly; independent compatibility certification remains pending actual external runs.

## [0.3.4.1] - 2026-12-02

- Correct the RFC 6238 SHA-512 test fixture to encode the full 64-byte reference secret. Keep the expected known-answer codes and production cryptography unchanged.

## [0.3.4] - 2026-12-02

- Add host-provided HMAC-SHA1 challenge-response with separate KDBX 3 master-seed and KDBX 4 KDF-seed composition. Preserve static component ordering, fresh challenges, cancellation and resource admission; never persist responses.
- Generate XML v2 and hexadecimal key files; reject explicitly unsupported XML key-file versions. Add a composite-key database factory.
- Add TOTP reading, explicit protected otpauth writing and RFC 6238 generation for SHA-1/256/512 and Steam. Recognize KeePassXC legacy, KeeOtp and KeePass 2 secret representations.
- Add detached passkey field snapshots and non-executing KeeShare, SSH agent and browser carrier detection. Preserve unknown passkey attributes; real authenticator and plugin interoperability remain separate gates.
- Add synthetic credential regressions, independent composition vectors and Native AOT credential smoke coverage.

## [0.3.3.6] - 2026-12-02

- Batch legacy XML base64 decoding over bounded spans, bypass symbol staging for contiguous blocks and decode directly into sufficiently large consumer buffers. Preserve XML traversal, padding validation, cancellation and byte budgets; wipe failed decode destinations.
- Add fragmentation, direct/staged buffer, padding, cancellation and guarded-reader regressions. Keep cryptographic parameters, resource limits, coverage and stress workloads unchanged.
- Allow targeted isolated benchmark matrices for matched KDBX 3.1/4.x comparisons, including paired save/open totals.

## [0.3.3.5] - 2026-12-02

- Stream legacy binary pool base64 and gzip directly through guarded XML, using bounded pooled chunks for decoded attachments. Preserve sparse and opaque binary references.
- Reuse authenticated block buffers, avoid unnecessary retained pool copies, index repeated binary array references, and write V4 inner-header attachments in bounded chunks.
- Measure process-wide allocation deltas and GC activity; add an opt-in isolated-process comparison matrix with independent component timings and median/min/max summaries.
- Add streaming boundary, corruption, budget, reference and round-trip regressions; retain existing workloads and coverage gates.

## [0.3.3.4] - 2026-12-02

- Batch both independent AES-KDF blocks into one ECB transform per round; retain cancellation and buffer wiping.
- Enable Bouncy Castle lane parallelism for substantial Argon2 requests on multicore hosts, using the default scheduler and existing admission limits.
- Remove rented intermediate copies from span cipher I/O and encode compressed legacy attachments directly from their owned buffers. Preserve compression settings and wire semantics.
- Add independent KDF vectors and fragmented cipher I/O regressions; retain full stress and coverage gates.

## [0.3.3.3] - 2026-12-02

- Isolate high-cost external fixture reads from ordinary test collections and share authenticated read-only models without caching keys or changing the library. Keep independent wrong-password and tampered-header reads.
- Use explicit inexpensive synthetic KDF settings for functional serialization, metadata, key-file, cipher and file-operation tests; retain full default Argon2id and substantial AES-KDF round trips and all independent vectors.
- Keep test cases, full fuzz/stress workloads, coverage thresholds, admission tests and Native AOT/package gates intact.

## [0.3.3.2] - 2026-12-02

- Preserve direct nested String/Binary/History/DeletedObjects/AutoType Association extensions and supported attributes; refuse ambiguous or missing anchors. Process protected nested strings in wire order.
- Add explicit Strict, Preserve and AllowDataLoss compatibility policies, trusted name-based extension migration declarations and structured diagnostics with typed owner UUIDs where available.
- Add explicit typed-only export to a new encrypted file, preserving the source state and refusing unsupported input, unsafe headers and existing destinations.
- Report the 30 slowest individual TRX cases in the console and the persistent timing report. Keep existing test and coverage requirements.

## [0.3.3.1] - 2026-12-02

- Preserve supported nested XML extensions in Times, MemoryProtection, AutoType, CustomData and CustomIcons with keyed item/icon anchors and re-encryption in actual emission order. Refuse missing opaque anchors.
- Pin original binary addresses for validated decimal opaque Ref attributes, including sparse legacy IDs, and retain their complete source pool.
- Preserve explicit empty optional collections and selected absent default containers; add non-destructive typed reference diagnostics and distinct header/anchor compatibility codes.
- Add repeated encrypted round-trip, nested extension, binary address and diagnostic regressions. Unknown header semantics and ambiguous nested structures remain write barriers.

## [0.3.3] - 2026-12-02

- Preserve opaque direct XML extensions and supported structural attributes with sibling layout, including protected leaf bytes re-encrypted in actual output order.
- Retain unreferenced binary objects, multiplicity and protection flags without retaining attachments removed from the typed model. Charge preserved binary data to output limits.
- Pin opaque content to its exact source version and refuse detached opaque owners, ambiguous protected constructs, unknown reference semantics and unsupported nested structures.
- Add regression tests for opaque and protected round trips across all three writable versions, ordering, binary budgets, lifetime and fail-closed behavior. Keep the independent interoperability gate open.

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
