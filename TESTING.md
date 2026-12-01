# Test strategy

`build.bat` runs inherited xUnit tests, security and compatibility regression tests, public API integration tests and a separate Native AOT executable. Inherited tests cover models, key files (including XML v2), cryptographic ciphers, versions, read/write, attachments and other properties. Original encrypted fixtures remain byte-identical and retain their documented public test password. The inherited manually skipped diagnostic that printed raw keys and deliberately failed has been removed.

## Security regressions

- Independent known-answer vectors: Argon2id, AES-KDF, KDBX block HMAC and header HMAC. AES and HMAC expected values were calculated with Python cryptography and hashlib/hmac, not the production .NET code.
- Standard serialized KDF identifiers and terminator, fresh seed/salt/IV, defensive seed copying and explicit resource policy boundaries.
- SHA check before KDF, authenticated framing, invalid block lengths, truncation, trailing data and bounded decompression. The deterministic header mutation corpus is a smoke test, not a comprehensive fuzzer.
- DTD rejection, XML depth/node limits, invalid V3 binary IDs/references and bounded attachment decompression, protected-field ordering, model cycle rejection and binary protection flags.
- Explicit buffer clearing, failed/cancelled saves preserving the destination, temporary cleanup, successful async replacement and failed reopen retaining the previous model.

All new test data is synthetic. Tests that check upper KDF bounds validate parameters without performing huge computations. Full Native AOT and .NET test execution for this revision must be performed on the development machine.

## External KeePassXC verification

After a successful full build, open both files under `publish/aot-smoke/fixtures/` in KeePassXC using **123**. Confirm the database name, the `Synthetic` entry, user name, synthetic password and the 3-byte attachment. Save a copy from KeePassXC and retain it as an independent future regression fixture, never as production data. Record KeePassXC version and results. Do not replace the original fixture.

## Pending matrix

- Real KeePassXC-generated KDBX 3.1, 4.0 and 4.1 with AES, ChaCha20, AES-KDF, Argon2d and Argon2id.
- Full field/history/attachment/icon/CustomData preservation; TOTP, passkey and external challenge-response operation.
- Extended fuzzing, malformed inner headers, all failure paths, fault-injected disk writes, repeated load/save and memory behavior.
- Native AOT on the supported Windows toolchain and package-consumer smoke tests for the current revision. Internal round trips do not establish external interoperability.

## Security hardening regression suite

SecurityHardeningTests checks disposable key snapshots, use-after-dispose, content fingerprints (including unchanged length/time), stale saves, existing destinations, failed reload rollback, authentication/integrity/resource classifications, unsupported XML and orphan binaries, lossy downgrade and key-file no-overwrite. All synthetic file fixtures use public test credentials. Run the full build including the NuGet advisory gate and Native AOT. Expanded concurrent-operation fault injection and cross-process races remain pending; the fingerprint mechanism is not a cross-process CAS.

## Streaming regressions

`StreamingTests` exercises multi-block KDBX 3/4 round trips with AES, ChaCha20 and Twofish, compressed/uncompressed variants, tiny block boundaries, corrupted terminators, rejection before exposure of bad-HMAC data, output budgets, cancellation from progress while preserving the original file, and cancellation while queued for a KDF. Existing independent fixtures and security regressions are unchanged. Run the full build including Native AOT. Peak allocation measurements, broader failure injection and fuzzing remain separate release gates.

## Admission and operation lifecycle regressions

The isolated admission test collection changes global settings only outside other test collections and restores defaults. Cases cover direct KDF admission, memory rejection, concurrent memory reservations, queue overflow, cancellation, active-policy changes, recursive entry, unique operation IDs, stage totals, terminal success/failure/cancellation and observer failure after commit. Run the complete build; these targeted tests are not substitutes for the broader fuzzing, coverage, package-lock and load-test gates.
