# Test strategy

`build.bat` runs inherited xUnit tests, public API integration tests, new regression tests and a separate Native AOT executable. The initial new tests inspect serialized header identifiers and end marker without using the library's own parser, compare an Argon2id known-answer vector, reject invalid KDF and length parameters, verify component copying and ordering, and reject tampering. Inherited tests cover models, key files (including XML v2), cryptographic ciphers, versions, read/write, attachments and other properties. Original fixtures retain their documented public test password.

## External KeePassXC verification

After a successful full build, open both files under `publish/aot-smoke/fixtures/` in KeePassXC using **123**. Confirm the database name, the `Synthetic` entry, user name, synthetic password and the 3-byte attachment. The password is for test data only. Save a copy from KeePassXC and retain it as an independent future regression fixture, never as production data. Record KeePassXC version and results. Do not replace the original fixture. Internal tests are not sufficient for full interoperability.

## Pending matrix

- Real KeePassXC-generated KDBX 3.1, 4.0 and 4.1 with AES, ChaCha20, AES-KDF, Argon2d and Argon2id.
- Full field/history/attachment/icon/CustomData preservation; TOTP, passkey and external challenge-response operation.
- Fuzzing, malformed header/inner header, authenticated block corruption, oversized XML/decompression, load and memory behavior.
- Native AOT on the supported Windows toolchain and package-consumer smoke tests.

The initial source preparation environment did not have .NET or PowerShell, so actual build and test results must be obtained on the development machine. No successful build is implied by this document.
