# Third-party notices

## Vendored implementation and tests

`pidamg/keepass-dotnet`, MIT, Copyright (c) 2026 pidamg. The full permission notice is reproduced in LICENSE. See UPSTREAM.md for the precise revision and file manifest.

## NuGet dependencies

- `BouncyCastle.Cryptography` 2.6.2: cryptographic runtime dependency. Upstream license and notices: https://github.com/bcgit/bc-csharp/blob/master/LICENSE.md . Package: https://www.nuget.org/packages/BouncyCastle.Cryptography/2.6.2 . The dependency is restored from NuGet, not copied into this source tree or bundled as a separate DLL in our package.
- `Microsoft.CodeAnalysis.PublicApiAnalyzers`, `Microsoft.NET.Test.Sdk`, `xunit` and `xunit.runner.visualstudio`: development/test tooling, not runtime dependencies of KeePassXC.Kdbx. Exact versions are in Directory.Packages.props. Retain applicable package notices when distributing tool binaries.

This initial notice lists direct dependencies; a complete transitive license inventory and vulnerability review are required before a production release.

## Separate Compatibility Tester distribution

The optional GUI uses Avalonia.Desktop and Avalonia.Themes.Fluent (11.3.21, MIT; https://github.com/AvaloniaUI/Avalonia/blob/master/licence.md) and their transitive dependencies. These are not dependencies of the NuGet library. The standalone archive contains the Native AOT executable with compiled .NET runtime code (https://github.com/dotnet/runtime/blob/main/LICENSE.TXT), required native graphics libraries, package-specific license/notice files in `package-notices.zip`, and the dependency inventory generated during build. KeePassXC, KeePass/KPScript and ykman are separately installed external tools and are not redistributed. Review the generated inventory and applicable runtime/package notices before public distribution.
