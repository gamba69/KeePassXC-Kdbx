# Test strategy

## Recorded full-build evidence (0.3.6.10, 2026-12-03)

Source: maintainer-supplied `artifacts/test-results` archive; .NET SDK 10.0.403, Windows build 26100. Unit 727/727, integration 12/12, isolated local NuGet consumer 12/12: 751 successful executions, zero failed or not executed. The packaged Native AOT Compatibility Tester self-test reported PASS with library 0.3.6.10. External KeePassXC, KeePass 2, KPScript and ykman were not installed in that run. These observations apply to the tested version only.

| Coverage group | Covered lines | Observed | Required |
| --- | ---: | ---: | ---: |
| Library | 4370/4434 | 98.56% | 85% |
| Cryptography | 318/323 | 98.45% | 95% |
| Security | 1068/1078 | 99.07% | 95% |
| KDBX parsers | 897/921 | 97.39% | 90% |
| Keys | 259/265 | 97.74% | 90% |
| File operations | 660/671 | 98.36% | 90% |
| Public API core | 952/967 | 98.45% | 85% |

Unit branch rate 93.95%; integration branch rate 41.54% (suite-local, not additive). Union line coverage increased from 4305/4434 to 4370/4434; 64 executable lines remain unhit. All required gates passed. The 99% cryptography and 94% unit-branch aspirational targets were not met; they are not build requirements. Remaining gaps include active Argon2 cancellation, exceptional I/O and defensive branches. Do not add meaningless tests or exclusions merely to reach 100%.

## Release validation checklist

1. Run `build.bat` on the exact candidate on the supported Windows x64 toolchain. Retain complete TRX, Cobertura, dependency and benchmark reports. Quick mode is not a strict coverage gate.
2. Confirm zero failed tests, all required line-coverage thresholds, reproducible portable DLL on the same host, Native AOT smoke, and isolated local package-consumer tests. Review lock files and advisory inventory; no source-level dependency audit is implied.
3. Verify the NuGet package, both ZIPs and SHA-256 sidecars. Inspect the actual artifacts; test the portable tester GUI separately. Do not publish a candidate that failed validation.
4. Run the current-version independent CLI matrix and relevant manual scenarios; record application/device versions and PASS/FAIL/NOT TESTED. Historical external reports and internal round trips cannot replace current external verification.
5. Review SECURITY.md and COMPLIANCE.md limitations for the intended integration. Keep backups, use synthetic fixtures and do not claim full format fidelity, hardware certification or independent security certification.

`build.bat` runs inherited xUnit tests, security and compatibility regression tests, public API integration tests and a separate Native AOT executable. Inherited tests cover models, key files (including XML v2), cryptographic ciphers, versions, read/write, attachments and other properties. Original encrypted fixtures remain byte-identical and retain their documented public test password. The inherited manually skipped diagnostic that printed raw keys and deliberately failed has been removed.

## Security regressions

- Independent known-answer vectors: Argon2id, AES-KDF, KDBX block HMAC and header HMAC. AES and HMAC expected values were calculated with Python cryptography and hashlib/hmac, not the production .NET code.
- Standard serialized KDF identifiers and terminator, fresh seed/salt/IV, defensive seed copying and explicit resource policy boundaries.
- SHA check before KDF, authenticated framing, invalid block lengths, truncation, trailing data and bounded decompression. The deterministic header mutation corpus is a smoke test, not a comprehensive fuzzer.
- DTD rejection, XML depth/node limits, invalid V3 binary IDs/references and bounded attachment decompression, protected-field ordering, model cycle rejection and binary protection flags.
- Explicit buffer clearing, failed/cancelled saves preserving the destination, temporary cleanup, successful async replacement and failed reopen retaining the previous model.

All new test data is synthetic. Tests that check upper KDF bounds validate parameters without performing huge computations. Full Native AOT and .NET test execution for this revision must be performed on the development machine.

## External KeePassXC verification

After a successful full build, open the two `synthetic-*-argon2id.kdbx` files under `publish/aot-smoke/fixtures/` in KeePassXC using **123**. Confirm the database name, the `Synthetic` entry, user name, synthetic password and the 3-byte attachment. Save a copy from KeePassXC and retain it as an independent future regression fixture, never as production data. Record KeePassXC version and results. Do not replace the original fixture.

## Pending matrix

- Real KeePassXC-generated KDBX 3.1, 4.0 and 4.1 with AES, ChaCha20, AES-KDF, Argon2d and Argon2id.
- Full field/history/attachment/icon/CustomData preservation; TOTP, passkey and external challenge-response operation.
- Extended fuzzing, malformed inner headers, all failure paths, fault-injected disk writes, repeated load/save and memory behavior.
- Native AOT on the supported Windows toolchain and package-consumer smoke tests for the current revision. Internal round trips do not establish external interoperability.

## Security hardening regression suite

SecurityHardeningTests checks disposable key snapshots, use-after-dispose, content fingerprints (including unchanged length/time), stale saves, existing destinations, failed reload rollback, authentication/integrity/resource classifications, unsupported XML and retained orphan binaries, lossy downgrade and key-file no-overwrite. All synthetic file fixtures use public test credentials. Run the full build including the NuGet advisory gate and Native AOT. Expanded concurrent-operation fault injection and cross-process races remain pending; the fingerprint mechanism is not a cross-process CAS.

## Streaming regressions

`StreamingTests` exercises multi-block KDBX 3/4 round trips with AES, ChaCha20 and Twofish, compressed/uncompressed variants, tiny block boundaries, corrupted terminators, rejection before exposure of bad-HMAC data, output budgets, cancellation from progress while preserving the original file, and cancellation while queued for a KDF. Existing independent fixtures and security regressions are unchanged. Run the full build including Native AOT. Peak allocation measurements, broader failure injection and fuzzing remain separate release gates.

## Admission and operation lifecycle regressions

The isolated admission test collection changes global settings only outside other test collections and restores defaults. Cases cover direct KDF admission, memory rejection, concurrent memory reservations, queue overflow, cancellation, active-policy changes, recursive entry, unique operation IDs, stage totals, terminal success/failure/cancellation and observer failure after commit. Run the complete build; these targeted tests are not substitutes for the broader fuzzing, coverage, package-lock and load-test gates.


## Quality-assurance build

`build.bat quick` runs the shorter deterministic corpora; `build.bat` raises each of nine mutation/input corpus loops from 128 to 2048 cases (18,432 loop cases in full mode, in addition to truncation and ordinary test cases). These are seeded bounded regression corpora, not coverage-guided fuzzing. Each xUnit theory row has its own TRX result. The detailed console logger prints individual results as they finish; each completed suite verifies the authoritative TRX, prints a case count and appends them to `artifacts/test-results/test-cases.txt`, which is cleared with the other test results at the start of a new build. Full mode enforces coverage thresholds; quick mode reports coverage without enforcing thresholds. Both modes retain the original TRX evidence and produce a top-30 duration report. Internal corpus iterations are aggregated into their named test case. Repeated many-entry round trips use 100 records and two reopen/save cycles in quick mode, or 5,000 records and five cycles in full mode. Read/parse/write failures and unexpected exceptions fail the suite; expected parser rejections are distinguished from unhandled failures. Random key files follow the existing raw-file hash convention; v2 XML key files with incorrect hashes must be rejected.

`IndependentCryptoTests` uses precomputed synthetic known-answer values: AES-CBC/ECB from Python cryptography (OpenSSL-backed), ChaCha20, Salsa20 and Twofish from libgcrypt 1.11.0, Argon2d/id v1.3 from argon2-cffi/libargon2, and SHA/HMAC from Python hashlib/hmac. The ChaCha20 counter-one block is independently specified by RFC 8439 section 2.3.2. Inputs are explicit in the test methods. Expected outputs are fixed, never calculated using the library under test. The composite, derived and encryption buffer tests inspect owned arrays after disposal; they are not whole-process zeroization proofs.

`QualityAssuranceTests` injects deterministic read/write stream failures, checks late commit conflicts and injected pre-commit write failures on tracked files, exercises competing operations and disposal during save, and on Windows denies replacement using a file-sharing lock. On other platforms the replacement case tests the portable no-overwrite rule instead. Cleanup failure injection, physical disk-full/power-loss behavior and cross-process race testing are not fully simulated by these cases.

Coverlet emits separate unit/integration Cobertura files. VSTest may also retain identical attachment copies; the build selects one logical report per suite by SHA-256, rejects missing or conflicting reports, and exercises the selector with synthetic regression fixtures. The file count alone is not a validity criterion; `coverage-summary.json` unions line hits by file/line, and reports branch rates separately per suite. Targets: library 85%, cryptography/security 95%, KDBX parsers/keys/file I/O 90%, public API core 85%. These are targets, not achieved percentages; use `build.bat` for a failing threshold gate. Missing/empty coverage is an error in all modes. The public API core group is a source-module approximation, not member-level public API coverage.

The Native AOT executable exercises the current implementation's KDBX 3/4 cipher and compression combinations, Argon2d/id, key-file credentials and async open/save, wrong password and a damaged authenticated terminator. Every completed check has its own `[PASS]` line. External interoperability of those combinations is not established by internal round trips. Package-consumer tests restore into a clean isolated cache, confirm the local package SHA-256 and rerun the public API suite without a project reference. The explicit `NuGet.Consumer.config` maps `KeePassXC.Kdbx` exclusively to the repository-local `dist` feed and dependencies to nuget.org; the advisory source remains nuget.org. The consumer lock is generated in `artifacts/consumer-validation` and verified in locked mode during the same build, not committed. Portable and AOT locks remain persistent and should be reviewed and committed.

No execution results are embedded in this revision. Retain actual TRX, Cobertura, CSV and dependency JSON reports from the development machine. Review generated lock files and dependency licenses before publication. A successful audit/restore does not certify the cryptographic dependency's source code.

### Uncovered line diagnostics

Every coverage run writes `artifacts/test-results/coverage-uncovered.csv`, including a strict coverage failure. It contains the source-relative path and line number of every executable line not hit by either the unit or integration suite. Use it to target missing behavior without lowering coverage thresholds or adding exclusions.

### Coverage reserve regressions

`CoverageReserveTests` adds boundary and failure-contract checks for each validated resource policy field, model binary/depth/node limits, XML vocabulary and cancellation, stream adapters, block indices and terminator reservations, external KDF output ownership and cleanup, save-time KDF limits, missing destination directories, and cancellation at commit. All cases run in the standard suite and use synthetic data. Actual coverage headroom must be established by running `build.bat`; no thresholds or exclusions are changed.

## Exact format-version regressions

`FormatComplianceTests` covers the capability matrix, nine source/target pairs (three same-version saves and six conversions on a supported synthetic subset), incompatible feature refusal, legacy header hashes and comment tampering (including the existing external KDBX 3.1 fixture), public Variant Dictionary scalar types, unknown versions, timestamp precision, and independent Argon2 1.0 vectors. The latter were generated with libargon2 (Python argon2-cffi, raw 32-byte input and salt 00..1F, t=2, m=32 KiB, p=1, version=16). Package-consumer integration and Native AOT include exact KDBX 4.0. External application certification remains pending. Run `build.bat`; actual execution and coverage are recorded by the existing pipeline, not inferred from the number of tests.

## XML model regression (0.3.1)

`XmlModelComplianceTests` exercises typed XML values across the supported versions, full-width usage counts, custom data and format preflight, tombstones, guarded streaming order and protected fields. Full mode is the default; `build.bat quick` is the only shortcut. The top-30 file `artifacts/test-results/slowest-tests.txt` uses TRX durations, not estimated times.

## Data-model finalization regressions

`DataModelFinalizationTests` exercises mixed ordering through encrypted 3.1/4.0/4.1 round trips, reorder and clone projections, inherited policies, recycle and restore, invalid destinations, permanent deletion references, history limits and restoration, UInt32 maintenance days, absent timestamps, inline binary normalization, default field protection and invalid scalar/identity rejection. Existing negative cases now use genuinely unsupported XML instead of treating mixed child order as data loss. Run `build.bat` for the strict full validation; no coverage thresholds or build options have been changed. Actual measurements and external interoperability results must be recorded after running the tests.

`LosslessContentTests` exercises encrypted opaque XML round trips in 3.1/4.0/4.1, actual protected-value order, container attributes, exact-version and owner guards, unknown references, binary multiplicity and protection, write budgets and disposal. These synthetic fixtures do not replace independent KeePass/KeePassXC interoperability tests.

The extended `LosslessContentTests` cover repeated encrypted saves in 3.1/4.0/4.1, nested protected leaf stream order, keyed extensions, missing anchors, optional container presence, pinned dense/sparse binary references, zeroization and advisory typed-reference diagnostics. Unknown header and association semantics remain guarded.

Lossless-content regressions include protected nested string sibling order, keyed Binary/DeletedObjects/Association overlays, history container attributes, restricted registered migration, explicit typed-only export and unsafe-export refusal. The timing summary ranks up to 30 individual test cases from authoritative TRX results; coverage thresholds are unchanged.


## Test workload isolation

The ordinary functional tests use explicitly selected synthetic KDF work factors when the subject is serialization, metadata, key-file composition, cipher selection, timestamps or file operations. The helper is test-only and uses real Argon2id (1 MiB, two lanes, two passes); selected synthetic AES fixtures use 256 rounds. Production defaults, resource limits and admission are not modified. The default Argon2id round trip still uses 64 MiB, two lanes and two passes; the dedicated AES round trip retains 100,000 rounds. Their reopened header settings are asserted. Independent known-answer vectors, invalid credentials, mutation corpora, stress cases, concurrency and cancellation tests, and integration/package/Native AOT suites retain their original workloads.

The external encrypted fixture collection does not run concurrently with other collections. The existing 3.1 fixture has 69,767,440 AES rounds; the 4.0 fixture uses 135 Argon2 passes, 64 MiB and ten lanes. Read-only assertions share one authenticated model per fixture for the lifetime of the collection, disposing both at completion. No fixture bytes, authentication failures or tampered-header checks are replaced; negative reads still independently derive keys and authenticate. Repeated independent opens are still exercised throughout the synthetic and integration suites. Do not mutate these shared external models in future tests.

The TRX per-case duration includes any admission wait and shared-fixture initialization charged to the case; it is not CPU time. Compare total suite wall time (TRX start/finish) first and the top-30 report second, on the same machine and build mode. This revision does not assert a measured speedup. Full strict coverage remains a release gate.

The optional `scripts/benchmark.ps1` runs a matched-compression attachment matrix in fresh test hosts after a successful build; see PERFORMANCE.md for parameters and measurement limitations. Full and quick build validation gates are unchanged.

`StreamingMemoryTests` also exercises batch base64 decoding with small and large consumer buffers, XML whitespace and fragmented text, invalid tails, exact byte budgets, cancellation and XML node limits. Failed direct decoding clears the attempted destination slice. The isolated benchmark can select formats, ciphers and compression settings without changing full-build workloads.

## Credentials and extensions

`CredentialExtensionTests` includes RFC 6238 known answers, Steam, legacy/modern OTP fields, alternate KeePass 2 secret encodings, invalid inputs, XML v2/hex generation, independently computed synthetic challenge composition for both KDBX generations, provider failures and cancellation, fresh challenges, and encrypted passkey/extension carrier round trips for 3.1/4.0/4.1. The Native AOT executable also exercises the public challenge-response and credential storage surface with a synthetic provider. No hardware is accessed. External hardware, authenticator and plugin interoperability remain separate release gates. Full and quick build modes, workloads and coverage thresholds are unchanged.

## External interoperability companion

`build.bat` and `build.bat quick` also publish the separate Windows x64 Native AOT Compatibility Tester archive. The publish gate requires one native x64 EXE and rejects all loose DLLs and .NET runtime configuration files, and the self-test requires dynamic code to be unavailable. A noninteractive executable smoke test verifies fixture generation, readback, report output and matrix construction without external tools. The optional external matrix and five operator-guided scenarios are run separately; see [the tester guide](tools/KeePassXC.Kdbx.CompatibilityTester/README.md). An unavailable tool or device is NOT TESTED. The external matrix is not a replacement for the existing strict coverage, Native AOT and package-consumer gates. The tester uses its own `packages.tester.win32.aot.lock.json` files and dependency report; review newly generated locks before release. The GUI requires a separate manual launch to confirm rendering and file pickers; the build smoke test is noninteractive.

## Final QA regression checks

`FinalAuditTests` exercises buffer replacement, truncation and disposal (including aliased span input), strict password and Variant Dictionary encoding, rejection of malformed protected/unprotected strings with no source-file replacement or temporary file left behind, invalid XML control characters and encrypted 3.1/4.0/4.1 round trips containing mixed line endings and Unicode. All inputs are synthetic. Run the ordinary full `build.bat` to obtain current unit and integration results, strict coverage, Native AOT smoke, dependency inventory and package-consumer validation. No coverage thresholds, build flags or dependency graphs are changed by these checks. A previous Compatibility Tester report is evidence for its exact tested version only; rerun the external matrix for a release candidate.

### Failed stream regression checks

`SecurityAuditTests` exercises irreversible block read/write failure for legacy hashed and authenticated framing, trailing and prematurely checked terminators, injected target write and flush faults, decoded-budget overflow and early rejection of an unsupported legacy stream algorithm before device access. It also checks clearing of replaced legacy header key material. These cases run as part of the existing unit suite; no additional build mode or external device is required.
