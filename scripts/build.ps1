param([switch]$Full, [switch]$EnforceCoverage, [switch]$UpdateLocks)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$env:DOTNET_CLI_UI_LANGUAGE = 'en-US'
$lib = 'src/KeePassXC.Kdbx/KeePassXC.Kdbx.csproj'
$unit = 'tests/KeePassXC.Kdbx.Tests/KeePassXC.Kdbx.Tests.csproj'
$integration = 'tests/KeePassXC.Kdbx.IntegrationTests/KeePassXC.Kdbx.IntegrationTests.csproj'
$aot = 'examples/KeePassXC.Kdbx.Example/KeePassXC.Kdbx.Example.csproj'
. (Join-Path $PSScriptRoot 'test-report.ps1')
Push-Location $root
$buildWatch = [Diagnostics.Stopwatch]::StartNew()
$mode = if ($Full -and $EnforceCoverage) { 'FULL BUILD & VALIDATION' } else { 'QUICK BUILD' }
try {
    function Run([string]$Name,[string]$Executable,[string[]]$Arguments) {
        Write-Host "[STEP] $Name" -ForegroundColor Cyan
        $watch = [Diagnostics.Stopwatch]::StartNew()
        & $Executable @Arguments
        if ($LASTEXITCODE -ne 0) { throw "$Name returned $LASTEXITCODE" }
        Write-Host "[PASS] $Name ($($watch.Elapsed))" -ForegroundColor Green
    }
    function Restore-Locked([string]$Name,[string[]]$Arguments,[string[]]$Locks,[switch]$Transient) {
        $existing = @($Locks | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
        if ($UpdateLocks -or $existing.Count -eq 0) {
            if ($Transient) {
                Write-Host "[INFO] Generating temporary lock file for $Name; validating this build's package."
            } else {
                Write-Host "[INFO] Initializing/updating lock files for $Name; review and commit them."
            }
            Run "Generate $Name lock files" 'dotnet' ($Arguments + @('--force-evaluate','-p:RestoreLockedMode=false'))
        }
        foreach ($lock in $Locks) { if (-not (Test-Path -LiteralPath $lock -PathType Leaf)) { throw "Missing lock file $lock; regenerate deliberately with scripts/build.ps1 -UpdateLocks." } }
        Run "Locked restore and audit: $Name" 'dotnet' ($Arguments + @('--locked-mode'))
    }
    function Run-Tests([string]$Name,[string]$Project,[string]$Folder) {
        Write-Host "[STEP] $Name" -ForegroundColor Cyan
        $location = Join-Path $results $Folder
        New-Item -ItemType Directory -Path $location -Force | Out-Null
        $arguments = @('test',$Project,'-c','Release','--no-build','--no-restore','--logger','trx;LogFileName=results.trx','--logger','console;verbosity=detailed','--results-directory',$location,'--settings','tests/coverage.runsettings','--collect','XPlat Code Coverage','--tl:off')
        Invoke-LiveTestSuite $arguments (Join-Path $location 'results.trx') $Name (Join-Path $results 'test-cases.txt')
    }
    foreach ($p in @($lib,$unit,$integration,$aot,'KeePassXC.Kdbx.slnx','LICENSE','README.md','UPSTREAM.md','UPSTREAM-FILES.txt','THIRD-PARTY-NOTICES.md','CHANGELOG.md','NuGet.Consumer.config')) {
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { throw "Missing $p" }
    }
    [xml]$props = Get-Content -LiteralPath 'Directory.Build.props' -Raw
    $version = [string]$props.Project.PropertyGroup.Version
    if ($version -notmatch '^\d+\.\d+\.\d+(\.[1-9]\d*)?$') { throw 'Invalid version' }
    Write-Host '============================================================' -ForegroundColor Cyan
    Write-Host "KEEPASSXC KDBX - BUILD $version" -ForegroundColor Cyan
    Write-Host $mode -ForegroundColor $(if ($Full -and $EnforceCoverage) { 'Green' } else { 'Yellow' })
    Write-Host "EXTENDED TESTS: $($Full.IsPresent) / STRICT COVERAGE: $($EnforceCoverage.IsPresent)"
    Write-Host 'DEPENDENCY AUDIT / NATIVE AOT / NUGET VALIDATION: ENABLED'
    Write-Host 'USAGE: build.bat = FULL; build.bat quick = QUICK'
    Write-Host '============================================================' -ForegroundColor Cyan
    if ((Get-Content 'CHANGELOG.md' -Raw) -notmatch ('(?m)^## \['+[regex]::Escape($version)+'\]')) { throw 'Missing changelog entry' }
    [xml]$project = Get-Content -LiteralPath $lib -Raw
    if ($project.Project.PropertyGroup.PackageId -ne 'KeePassXC.Kdbx' -or $project.Project.PropertyGroup.AssemblyName -ne 'KeePassXC.Kdbx' -or $project.Project.PropertyGroup.RootNamespace -ne 'KeePassXC.Kdbx') { throw 'Package identity mismatch' }
    if ($project.Project.PropertyGroup.Title -cne 'KeePassXC Kdbx' -or $project.Project.PropertyGroup.Authors -cne 'gamba69' -or $project.Project.PropertyGroup.RepositoryUrl -cne 'https://github.com/gamba69/KeePassXC-Kdbx' -or $project.Project.PropertyGroup.PackageProjectUrl -cne 'https://github.com/gamba69/KeePassXC-Kdbx') { throw 'Repository or product identity mismatch' }
    foreach ($f in Get-ChildItem -Path 'src','tests','examples' -Recurse -File | Where-Object { $_.Extension -in '.cs','.csproj' -and $_.FullName -notmatch '[\\/](obj|bin)[\\/]' }) {
        if ((Get-Content -LiteralPath $f.FullName -Raw) -match 'Pidamg\.KeePass|DgNet\.Keepass') { throw "Legacy package identity: $($f.Name)" }
    }
    Write-Host '[PASS] Source audit'
    # A failed build cannot leave an earlier successful package in dist.
    foreach ($dir in @('dist','publish/aot-smoke','artifacts/test-results','artifacts/bin','artifacts/obj')) {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $results = Join-Path $root 'artifacts/test-results'
    $sdk = & dotnet --version
    if ($LASTEXITCODE -ne 0) { throw 'Cannot resolve SDK version' }
    Write-Host "[INFO] .NET SDK: $sdk"
    Set-Content -LiteralPath (Join-Path $results 'sdk-version.txt') -Value $sdk -Encoding UTF8
    $locks = @(@($lib,$unit,$integration,$aot) | ForEach-Object { Join-Path (Split-Path -Parent $_) 'packages.lock.json' })
    Restore-Locked 'solution' @('restore','KeePassXC.Kdbx.slnx','--nologo') $locks
    Run 'Build' 'dotnet' @('build','KeePassXC.Kdbx.slnx','-c','Release','--no-restore','--nologo')
    & (Join-Path $PSScriptRoot 'dependency-report.ps1') -Results $results -Graph 'portable' -Locks $locks
    if ($Full) {
        $dll = @(Get-ChildItem -LiteralPath 'artifacts/bin/KeePassXC.Kdbx' -Recurse -File -Filter 'KeePassXC.Kdbx.dll' | Where-Object { $_.FullName -notmatch '[\\/](ref|refint|publish)[\\/]' })
        if ($dll.Count -ne 1) { throw 'Cannot identify portable DLL for deterministic rebuild; clean artifacts/bin first.' }
        $first = (Get-FileHash -LiteralPath $dll[0].FullName -Algorithm SHA256).Hash
        Run 'Rebuild portable library for reproducibility' 'dotnet' @('build',$lib,'-c','Release','--no-restore','--no-incremental','--nologo')
        if ((Get-FileHash -LiteralPath $dll[0].FullName -Algorithm SHA256).Hash -ne $first) { throw 'Portable DLL differs after deterministic rebuild' }
        Write-Host '[PASS] Portable DLL identical across two builds in the same environment'
    }
    $env:KDBX_QA_FULL = if ($Full) { '1' } else { '0' }
    $env:KDBX_QA_RESULTS = $results
    Run-Tests 'Unit and regression tests' $unit 'unit'
    Run-Tests 'Public API integration tests' $integration 'integration'
    $coverageWatch = [Diagnostics.Stopwatch]::StartNew()
    & (Join-Path $PSScriptRoot 'test-coverage-input.ps1')
    & (Join-Path $PSScriptRoot 'coverage-report.ps1') -Results $results -Enforce:$EnforceCoverage
    Write-Host "[TIME] Coverage validation: $($coverageWatch.Elapsed)"
    $aotLocks = @(@($lib,$aot) | ForEach-Object { Join-Path (Split-Path -Parent $_) 'packages.aot.lock.json' })
    Restore-Locked 'Native AOT win-x64' @('restore',$aot,'-r','win-x64','-p:SelfContained=true','-p:PublishAot=true','--nologo') $aotLocks
    & (Join-Path $PSScriptRoot 'dependency-report.ps1') -Results $results -Graph 'aot' -Locks $aotLocks
    Run 'Native AOT publish' 'dotnet' @('publish',$aot,'-c','Release','-r','win-x64','--self-contained','true','--no-restore','-p:PublishAot=true' ,'-p:IlcTreatWarningsAsErrors=true','-p:TrimmerSingleWarn=false','-o','publish/aot-smoke','--nologo')
    $exe = Join-Path $root 'publish/aot-smoke/KeePassXC.Kdbx.Example.exe'
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Native AOT executable missing' }
    Run 'Execute Native AOT smoke' $exe @((Join-Path $root 'publish/aot-smoke/fixtures'))
    Run 'Restore portable graph for pack' 'dotnet' @('restore','KeePassXC.Kdbx.slnx','--locked-mode','--nologo')
    Run 'NuGet pack' 'dotnet' @('pack',$lib,'-c','Release','--no-build','--no-restore','-o','dist','--nologo')
    $package = Join-Path $root "dist/KeePassXC.Kdbx.$version.nupkg"
    if (-not (Test-Path -LiteralPath $package -PathType Leaf)) { throw 'Missing package' }
    & (Join-Path $PSScriptRoot 'verify-package.ps1') -Package $package -Version $version
    $hash = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash.ToLowerInvariant()
    # Exercise the actual package rather than the project reference. Use an isolated cache
    # so an old build or a remotely published package cannot silently satisfy the test.
    $consumerRoot = Join-Path $root 'artifacts/consumer-validation'
    if (Test-Path -LiteralPath $consumerRoot) { Remove-Item -LiteralPath $consumerRoot -Recurse -Force }
    New-Item -ItemType Directory -Path $consumerRoot | Out-Null
    $consumerPackages = Join-Path $consumerRoot 'packages'
    $consumerArtifacts = Join-Path $consumerRoot 'build'
    $consumerLock = Join-Path $consumerRoot 'packages.lock.json'
    $consumerProps = @("-p:TestPackageVersion=$version", "-p:ArtifactsPath=$consumerArtifacts", "-p:NuGetLockFilePath=$consumerLock", "-p:RestorePackagesPath=$consumerPackages")
    # Use an explicit configuration instead of repeated CLI source arguments.
    # NuGet must resolve our package only from dist and dependencies from nuget.org.
    $consumerConfig = Join-Path $root 'NuGet.Consumer.config'
    $consumerRestore = @('restore',$integration,'--configfile',$consumerConfig,'--nologo') + $consumerProps
    Restore-Locked 'package consumer' $consumerRestore @($consumerLock) -Transient
    $cached = Join-Path $consumerPackages "keepassxc.kdbx/$version/keepassxc.kdbx.$version.nupkg"
    if (-not (Test-Path -LiteralPath $cached -PathType Leaf) -or (Get-FileHash -LiteralPath $cached -Algorithm SHA256).Hash.ToLowerInvariant() -ne $hash) { throw 'Consumer did not restore the exact local package' }
    Run 'Build package consumer' 'dotnet' (@('build',$integration,'-c','Release','--no-restore','--nologo') + $consumerProps)
    $consumerResults = Join-Path $results 'consumer'
    New-Item -ItemType Directory -Path $consumerResults -Force | Out-Null
    $consumerTestArgs = @('test',$integration,'-c','Release','--no-build','--no-restore','--logger','trx;LogFileName=results.trx','--logger','console;verbosity=detailed','--results-directory',$consumerResults,'--tl:off') + $consumerProps
    Invoke-LiveTestSuite $consumerTestArgs (Join-Path $consumerResults 'results.trx') 'NuGet package consumer tests' (Join-Path $results 'test-cases.txt')
    Write-SlowestTests $results
    [IO.File]::WriteAllText("$package.sha256", "$hash  $([IO.Path]::GetFileName($package))`n", [Text.UTF8Encoding]::new($false))
    Write-Host "[PASS] Package: $package"
    Write-Host "[PASS] SHA256: $hash"
    Write-Host "[INFO] Test reports: $results"
    Write-Host "[SUMMARY] $mode complete ($($buildWatch.Elapsed)); package not published."
} catch {
    Write-Host "[FAIL] $mode ($($buildWatch.Elapsed)): $($_.Exception.Message)" -ForegroundColor Red
    # Preserve diagnostic timings even when a later validation gate fails.
    try {
        $failedResults = Join-Path $root 'artifacts/test-results'
        if (Test-Path -LiteralPath (Join-Path $failedResults 'unit/results.trx')) { Write-SlowestTests $failedResults }
    } catch { Write-Host '[INFO] Slowest-test report unavailable for this failed run.' }
    # Never leave an apparently publishable package after failed verification.
    if (Test-Path -LiteralPath 'dist') { Remove-Item -LiteralPath 'dist' -Recurse -Force -ErrorAction SilentlyContinue }
    exit 1
}
finally { Pop-Location }
