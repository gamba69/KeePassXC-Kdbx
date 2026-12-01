# KeePassXC Kdbx

Repository: [gamba69/KeePassXC-Kdbx](https://github.com/gamba69/KeePassXC-Kdbx).

Independent .NET 10 library for reading, creating and writing KeePass KDBX databases.

**Unofficial project. Not affiliated with, endorsed by, or maintained by KeePassXC.**

## Development status

This is an early independent development baseline. The library derives from the MIT-licensed project documented in [UPSTREAM.md](UPSTREAM.md). All library and original test source is vendored; builds do not retrieve source from that project. Do not use this development version to modify the only copy of a real database. Full interoperability, security review and Native AOT validation are release gates, not established claims.

## Build

Prerequisites: .NET 10 SDK, Windows x64 and Visual Studio C++ build tools (Desktop development with C++) for Native AOT. Run:

```bat
build.bat
```

One command performs source validation, restore, Release compilation, inherited unit tests and regression tests, public API integration tests, Native AOT publish and execution, NuGet pack and package identity/license verification. It stops on the first failure. No publishing or Git operations occur. `build.bat -NoPause` is suitable for automation. `-ValidateOnly` checks source structure; `-SkipAot` is a local developer override and does not constitute release validation.

Outputs: `dist/KeePassXC.Kdbx.<version>.nupkg`, symbols, SHA-256 sidecar, test results under `artifacts/test-results/`, and AOT executable plus synthetic fixtures under `publish/aot-smoke/`. The version is defined only in `Directory.Build.props`.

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

For external credentials, `CompositeKey.AddComponent(byte[])` accepts an already-derived 32-byte component and copies it. It does not implement hardware challenge-response, calculate a YubiKey component, or choose the component order. The host must implement the exact KeePassXC composition protocol.

## Supported inherited model

The source implements KDBX 3.x and 4.x parsing/writing, AES and ChaCha20, AES-KDF and Argon2, password and key-file composition, groups, fields, protected values, attachment and history structures, custom icons and Auto-Type. TOTP and passkeys are stored as entry attributes; actual functional interoperability still requires tests in KeePassXC. The scope and limitations are documented in [SECURITY.md](SECURITY.md) and [TESTING.md](TESTING.md).

## License

MIT; original copyright and modification notice are included in [LICENSE](LICENSE). See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## Naming

The repository uses `KeePassXC-Kdbx`; the NuGet package, assembly, namespace and C# project use `KeePassXC.Kdbx`. The AOT example is `examples/KeePassXC.Kdbx.Example`, following the KeePassXC Cloud Transport naming convention.
