# KeePassXC Kdbx

Repository: [gamba69/KeePassXC-Kdbx](https://github.com/gamba69/KeePassXC-Kdbx).

Independent .NET 10 library for reading, creating and writing KeePass KDBX databases.

**Unofficial project. Not affiliated with, endorsed by, or maintained by KeePassXC.**

## Development status

This is the independent 0.4 release line, not a 1.0 stability or security certification. The library derives from the MIT-licensed project documented in [UPSTREAM.md](UPSTREAM.md). The library and inherited functional tests are vendored; builds do not retrieve source from that project. Do not use this development version to modify the only copy of a real database. Independent CLI interoperability has been demonstrated for a selected matrix; see [COMPLIANCE.md](COMPLIANCE.md) for its scope and evidence. The full build of 0.3.6.10 passed 727 unit, 12 integration and 12 local NuGet-consumer test executions, with 98.56% union line coverage and a successful packaged Native AOT tester self-test. These are historical results, not validation of a subsequent package. See [TESTING.md](TESTING.md) for the validation evidence, [API.md](API.md) for ownership and cancellation contracts, [ARCHITECTURE.md](ARCHITECTURE.md) for the implementation, [SECURITY.md](SECURITY.md) for the threat model and [PERFORMANCE.md](PERFORMANCE.md) for measured workloads. Full external interoperability and an independent security review are not established.

**Documentation:** [GitHub Pages](https://gamba69.github.io/KeePassXC-Kdbx/) · [GitHub Releases](https://github.com/gamba69/KeePassXC-Kdbx/releases) · [NuGet.org](https://www.nuget.org/packages/KeePassXC.Kdbx).

Install the published package in a .NET 10 project (after the release has been published to NuGet.org):

```sh
dotnet add package KeePassXC.Kdbx --version 0.4.2
```

## Safe file operations

`CompositeKey` is caller-owned and disposable. Database constructors take a private snapshot; disposing the original key or another database does not invalidate that snapshot. Use `using` for both objects. `Open`/`Save` operations on the same database cannot overlap; do not mutate the model or settings while I/O is active.

`Save` verifies the source content fingerprint. `SaveAs` refuses unrelated existing destinations. `HasUnsupportedContent` indicates that this development writer has detected unpreserved content; such databases can be inspected but cannot be saved. External vaults with unsupported or ambiguously preserved metadata can remain read-only. `KdbxException.Code` identifies classified failures; ordinary I/O, cancellation and programming errors retain their standard types. See [API.md](API.md) and [SECURITY.md](SECURITY.md).

## Build

Prerequisites: .NET SDK selected by `global.json` (exactly 10.0.403 for this revision), Windows x64 and Visual Studio C++ build tools (Desktop development with C++) for Native AOT. Install the pinned SDK side by side with any newer SDK; roll-forward is disabled so SDK-provided dependencies remain consistent with the reviewed lock files. Run:

```bat
build.bat
```

One command performs source validation, restore with direct/transitive NuGet advisory audit, Release compilation, inherited unit tests and regression tests, public API integration tests, Native AOT publish and execution, NuGet pack and package identity/license verification. It stops on the first failure. No publishing or Git operations occur. Each test case (including each theory row) is printed from its TRX outcome as `[PASS]`, `[FAIL]` or `[SKIP]`, with its name and duration, immediately after its suite finishes. The test runner exit status and summary are validated; an absent/inconsistent report fails the build.

`build.bat` defaults to extended deterministic mutation and stress tests, reproducibility comparison and strict line-coverage gates. Use `build.bat quick` for shorter corpora and non-failing coverage thresholds; all ordinary tests, dependency audit, Native AOT and package-consumer validation still run. The mode and individual test results are shown during execution. Reports are written under `artifacts/test-results/` (TRX, Cobertura, coverage summary, dependency inventory and performance CSV). `test-cases.txt` contains the per-case console results from all three xUnit suites completed so far, including failures. The first restore creates portable and Windows AOT `packages*.lock.json` files; review and commit the source-tree lock files before a release. Subsequent restores are locked. For deliberate dependency updates only, maintainers may run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/build.ps1 -UpdateLocks`. This is not a normal build mode. The isolated package consumer lock is a generated artifact, not a source file. No publication is performed.

Outputs: `dist/KeePassXC.Kdbx.<version>.nupkg`, its symbol package, `dist/KeePassXC-Kdbx-<version>.zip` (portable DLL, XML documentation, NuGet package and documentation), and `dist/KeePassXC-Kdbx-CompatibilityTester-<version>-win-x64.zip` (native tester and notices). The NuGet package and both distribution ZIPs have SHA-256 sidecars. Reports are under `artifacts/test-results/`; the AOT example and synthetic fixtures are under `publish/aot-smoke/`. The build compares packaged documentation with source files and verifies distribution ZIP file contents against their staging trees before producing sidecars. A checksum detects corruption; obtain it from a trusted source, because it is not a digital signature. The build version is defined only in `Directory.Build.props`. `build.bat -NoPause` runs the same full gate without waiting for keyboard input. CI produces unpublished artifacts only.

## Example

```csharp
using KeePassXC.Kdbx;

using var db = KdbxDatabase.Create("synthetic example password");
db.RootGroup.AddEntry(new Entry
{
    Title = "Example",
    UserName = "demo",
    Password = "synthetic-only"
});
db.SaveAs("example.kdbx");
```

For external credentials, `CompositeKey.AddComponent(byte[])` accepts an already-derived 32-byte component and copies it. For a dynamic hardware challenge, register an `IKdbxChallengeResponseProvider` using `CompositeKey.AddChallengeResponse`, then use `KdbxDatabase.CreateWithKey` or the composite-key open constructor. The library implements the KDBX 3 and 4 composition protocol; the host supplies the device transport. `KeyFile.Generate` supports XML v1, XML v2, raw and hex.

## Resource policy and saving

Configure a policy on the instance before opening an existing database:

```csharp
using var database = new KdbxDatabase("copy.kdbx", "synthetic password");
database.ResourceLimits.MaxArgon2MemoryKib = 256 * 1024;
database.ResourceLimits.MaxFileBytes = 64 * 1024 * 1024;
database.Open();
```

The default KDF limits retain the initial compatibility budget. Increase limits only for a trusted database; raising them can expose the host to excessive resource use. See [SECURITY.md](SECURITY.md) for exact defaults and remaining limitations. Public KDF constructors also accept an explicit policy. Instances are not thread-safe; do not change the model or policy during an operation.

`Save` and `SaveAs` write an encrypted temporary file in the destination directory and replace the existing file only after successful serialization and flushing. The filesystem must support atomic replacement. A new path becomes associated with the instance only after success. This is not a substitute for a backup or multi-process synchronization. KDBX 3.1, 4.0 and 4.1 are eligible for output; complete format fidelity is still under development.

## Supported inherited model

The source implements KDBX 3.x and 4.x parsing/writing, AES and ChaCha20, AES-KDF and Argon2, password and key-file composition, groups, fields, protected values, attachment and history structures, custom icons and Auto-Type. `TotpCredential` supports TOTP generation and configuration conversion. `PasskeyCredential` exposes and copies KeePassXC passkey storage attributes, including flags and additional fields. `KeePassXcExtensions` detects known browser, KeeShare and SSH agent carriers without executing them. Real authenticator, hardware and plugin interoperability still requires external tests. The scope and limitations are documented in [SECURITY.md](SECURITY.md) and [TESTING.md](TESTING.md).

## License

MIT; original copyright and modification notice are included in [LICENSE](LICENSE). See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## Naming

The repository uses `KeePassXC-Kdbx`; the NuGet package, assembly, namespace and C# project use `KeePassXC.Kdbx`. The AOT example is `examples/KeePassXC.Kdbx.Example`, following the KeePassXC Cloud Transport naming convention.

## Streaming operations

The library streams block framing, encryption and compression, with a guarded XML parser. The mutable model and bounded local XML fragments remain in memory. See [API.md](API.md) for stage-local progress and cancellation and [SECURITY.md](SECURITY.md) for resource limits and remaining restrictions.

## Exact format versions

By default, saves retain the opened database's exact wire version. New databases default to 4.1 (the legacy `Format = Kdbx3` option still selects 3.1). To select an exact output version:

```csharp
db.Settings.SaveVersionMode = KdbxSaveVersionMode.Explicit;
db.Settings.TargetVersion = new KdbxVersion(4, 0);
string[] issues = db.GetSaveCompatibilityIssues();
if (issues.Length == 0)
    db.Save();
```

`Latest` and `MinimumCompatible` select a target without replacing the configured KDF or cipher. `GetTargetVersion()` exposes the selection before I/O. A compatibility preflight is not a guarantee of file-system success or full format fidelity. Detected unsupported content still blocks saving. `Strict` is the default compatibility policy; restricted explicit extension declarations and typed-only export are described in [API.md](API.md). See [COMPLIANCE.md](COMPLIANCE.md) for supported features and outstanding interoperability work.

## Compatibility Tester

The separate portable Windows x64 Native AOT [Compatibility Tester](tools/KeePassXC.Kdbx.CompatibilityTester/README.md) ships as its own ZIP beside the library and NuGet package. It prepares a separate, SHA-256-verified portable KeePassXC and KeePass 2/KPScript environment using official release sources, and tests synthetic data only. Use cached archives offline or select a specific release; exact package hashes and versions are recorded in reports. Five guided manual scenarios cover GUI interoperability, key file, YubiKey, TOTP and passkey authentication. The tester uses native Win32 common controls, with no third-party GUI framework and no loose DLLs; it needs no installed .NET runtime; external KeePass 2/KPScript may require .NET Framework. Runtime prerequisites and CLI startup are checked before running the matrix; unavailable tools are skipped. Keep the synthetic fixtures and documentation next to the single application executable. The recorded external run confirms the tested subset; hardware and WebAuthn authentication remain unverified.
