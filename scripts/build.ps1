param([switch]$NoPause, [switch]$ValidateOnly, [switch]$SkipAot)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$lib = 'src/KeePassXC.Kdbx/KeePassXC.Kdbx.csproj'
$unit = 'tests/KeePassXC.Kdbx.Tests/KeePassXC.Kdbx.Tests.csproj'
$integration = 'tests/KeePassXC.Kdbx.IntegrationTests/KeePassXC.Kdbx.IntegrationTests.csproj'
$aot = 'examples/KeePassXC.Kdbx.Example/KeePassXC.Kdbx.Example.csproj'
Push-Location $root
try {
    function Run([string]$Name,[string]$Executable,[string[]]$Arguments) {
        Write-Host "[STEP] $Name" -ForegroundColor Cyan
        & $Executable @Arguments
        if ($LASTEXITCODE -ne 0) { throw "$Name returned $LASTEXITCODE" }
        Write-Host "[PASS] $Name" -ForegroundColor Green
    }
    foreach ($p in @($lib,$unit,$integration,$aot,'KeePassXC.Kdbx.slnx','LICENSE','README.md','UPSTREAM.md','UPSTREAM-FILES.txt','THIRD-PARTY-NOTICES.md','CHANGELOG.md')) {
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { throw "Missing $p" }
    }
    [xml]$props = Get-Content -LiteralPath 'Directory.Build.props' -Raw
    $version = [string]$props.Project.PropertyGroup.Version
    if ($version -notmatch '^\d+\.\d+\.\d+(\.[1-9]\d*)?$') { throw 'Invalid version' }
    if ((Get-Content 'CHANGELOG.md' -Raw) -notmatch ('(?m)^## \['+[regex]::Escape($version)+'\]')) { throw 'Missing changelog entry' }
    [xml]$project = Get-Content -LiteralPath $lib -Raw
    if ($project.Project.PropertyGroup.PackageId -ne 'KeePassXC.Kdbx' -or $project.Project.PropertyGroup.AssemblyName -ne 'KeePassXC.Kdbx' -or $project.Project.PropertyGroup.RootNamespace -ne 'KeePassXC.Kdbx') { throw 'Package identity mismatch' }
    if ($project.Project.PropertyGroup.Title -cne 'KeePassXC Kdbx' -or $project.Project.PropertyGroup.Authors -cne 'gamba69' -or $project.Project.PropertyGroup.RepositoryUrl -cne 'https://github.com/gamba69/KeePassXC-Kdbx' -or $project.Project.PropertyGroup.PackageProjectUrl -cne 'https://github.com/gamba69/KeePassXC-Kdbx') { throw 'Repository or product identity mismatch' }
    foreach ($f in Get-ChildItem -Path 'src','tests','examples' -Recurse -File | Where-Object { $_.Extension -in '.cs','.csproj' -and $_.FullName -notmatch '[\\/](obj|bin)[\\/]' }) {
        if ((Get-Content -LiteralPath $f.FullName -Raw) -match 'Pidamg\.KeePass|DgNet\.Keepass') { throw "Legacy package identity: $($f.Name)" }
    }
    Write-Host '[PASS] Source audit'
    if ($ValidateOnly) { exit 0 }
    # A failed build cannot leave an earlier successful package in dist.
    foreach ($dir in @('dist','publish/aot-smoke','artifacts/test-results')) {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    Run 'Restore and audit all package dependencies' 'dotnet' @('restore','KeePassXC.Kdbx.slnx','--force-evaluate','-p:NuGetAudit=true','-p:NuGetAuditMode=all','-p:NuGetAuditLevel=low','--nologo')
    Run 'Build' 'dotnet' @('build','KeePassXC.Kdbx.slnx','-c','Release','--no-restore','--nologo')
    $results = Join-Path $root 'artifacts/test-results'
    Run 'Unit and regression tests' 'dotnet' @('test',$unit,'-c','Release','--no-build','--no-restore','--logger','trx;LogFileName=unit.trx','--results-directory',$results)
    Run 'Public API integration tests' 'dotnet' @('test',$integration,'-c','Release','--no-build','--no-restore','--logger','trx;LogFileName=integration.trx','--results-directory',$results)
    if (-not $SkipAot) {
        Run 'Native AOT publish' 'dotnet' @('publish',$aot,'-c','Release','-r','win-x64','--self-contained','true','-p:PublishAot=true','-p:IlcTreatWarningsAsErrors=true','-p:TrimmerSingleWarn=false','-o','publish/aot-smoke','--nologo')
        $exe = Join-Path $root 'publish/aot-smoke/KeePassXC.Kdbx.Example.exe'
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Native AOT executable missing' }
        Run 'Execute Native AOT smoke' $exe @((Join-Path $root 'publish/aot-smoke/fixtures'))
    } else { Write-Warning 'Native AOT skipped; this is not a release validation.' }
    Run 'NuGet pack' 'dotnet' @('pack',$lib,'-c','Release','--no-build','--no-restore','-o','dist','--nologo')
    $package = Join-Path $root "dist/KeePassXC.Kdbx.$version.nupkg"
    if (-not (Test-Path -LiteralPath $package -PathType Leaf)) { throw 'Missing package' }
    & (Join-Path $PSScriptRoot 'verify-package.ps1') -Package $package -Version $version
    $hash = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText("$package.sha256", "$hash  $([IO.Path]::GetFileName($package))`n", [Text.UTF8Encoding]::new($false))
    Write-Host "[PASS] Package: $package"
    Write-Host "[PASS] SHA256: $hash"
    Write-Host "[INFO] Test reports: $results"
    Write-Host '[SUMMARY] Build complete; package not published.'
} catch { Write-Host "[FAIL] $($_.Exception.Message)" -ForegroundColor Red; exit 1 }
finally { Pop-Location }
