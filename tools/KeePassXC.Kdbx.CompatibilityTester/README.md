# KeePassXC Kdbx Compatibility Tester

Portable Windows x64 companion to KeePassXC.Kdbx. Extract the entire archive and launch `KeePassXC.Kdbx.CompatibilityTester.exe`. No .NET installation is needed. Keep the files together. The application is not a password manager and must never be used with production credentials or the only copy of a real database.

## Quick start

1. Select installed external executables if auto-detection misses them. KeePassXC CLI is distributed with KeePassXC. KeePass 2 automation requires the separately downloaded official KPScript.exe in the KeePass installation directory. ykman is optional. The tester does not install or configure any external applications.
2. Click **Run all automated tests**. A new synthetic test run is prepared automatically if needed. The report distinguishes PASS, FAIL and NOT TESTED; unavailable tools are not counted as passes. The library creates test files in a new folder under the local application data directory. No real database is opened by automated tests.
3. Follow the five instructions in the application. The public fixture password is `Compatibility-Test-Only-123!`. Use the supplied key file when requested. For the hardware scenario, use an already configured HMAC-SHA1 slot, never reprogram a device. OnlyKey has no transport in this tester and remains NOT TESTED. For passkeys, register a fresh disposable credential on a test service, never on a production account.
4. Click **Export report**. Send only `compatibility-report.json` and/or `compatibility-report.txt`. Do not send the test folder, especially the passkey databases. Keep the reports as the evidence of the test run. Delete test folders manually after use and remove the disposable WebAuthn account/credential from the test service.

## Automated scope

42 library-created cipher/KDF/compression/version combinations, each attempted with KeePassXC and with stock KeePass 2 where scheduled. External commands edit the file, then the library checks the known fields, UUID, attachment, history and group, resaves a new file and the external tool rereads its Notes. The selected wire version, cipher, KDF and compression are checked before external editing; external applications can upgrade it during their own save. The library resave preserves the actual version; the actual external output format is included in the report. Key-file formats (password plus key file and key file alone), nine AES-KDF conversion pairs, credential carriers, live TOTP comparison, incorrect password with a positive control, independent KeePassXC CLI creation, and two existing external fixtures are additional checks. KeePass 2 independent creation is NOT TESTED by KPScript; the manual GUI scenario is a smoke test, not independent creation certification. Not all external tools support every combination. A failed external invocation is FAIL, not automatically declared unsupported.

Credential-carrier checks verify data retention only; the synthetic passkey placeholder is not a functioning credential. Real WebAuthn authentication and hardware are manual. Manual PASS is an operator assertion, not a cryptographic certification. Five scenarios are intentionally small; results from distinct devices or external application versions need distinct runs.

## External tools

- KeePassXC CLI: https://github.com/keepassxreboot/keepassxc/blob/develop/docs/man/keepassxc-cli.1.adoc
- KeePass KPScript: https://keepass.info/help/v2_dev/scr_index.html and https://keepass.info/help/v2_dev/scr_sc_index.html
- YubiKey Manager CLI: https://docs.yubico.com/software/yubikey/tools/ykman/OTP_Commands.html

Only public synthetic passwords are passed to KPScript on the command line. The optional ykman provider reads an OTP challenge-response from an already configured device; it never writes to the slot. No commands or external stdout/stderr are placed in reports. File version metadata is used to identify external executables; the operator should retain the actual versions if metadata is unavailable. The tester invokes executables chosen by the operator and trusts them. Its reports are not signed.

## Build

The root `build.bat` publishes a separate self-contained win-x64 ZIP in `dist` and runs a noninteractive packaged-executable self-test. The external applications and devices are not required for this smoke test. GUI and runtime dependencies are isolated in a separate lock graph. The first build initializes that graph; review and commit the two `packages.tester.lock.json` files, then subsequent builds restore in locked mode. No GUI dependencies are added to the library package.
