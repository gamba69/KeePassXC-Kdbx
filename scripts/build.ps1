param([switch]$Full, [switch]$EnforceCoverage, [switch]$UpdateLocks)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$env:DOTNET_CLI_UI_LANGUAGE = 'en-US'
$lib = 'src/KeePassXC.Kdbx/KeePassXC.Kdbx.csproj'
$unit = 'tests/KeePassXC.Kdbx.Tests/KeePassXC.Kdbx.Tests.csproj'
$integration = 'tests/KeePassXC.Kdbx.IntegrationTests/KeePassXC.Kdbx.IntegrationTests.csproj'
$aot = 'examples/KeePassXC.Kdbx.Example/KeePassXC.Kdbx.Example.csproj'
$tester = 'tools/KeePassXC.Kdbx.CompatibilityTester/KeePassXC.Kdbx.CompatibilityTester.csproj'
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
    foreach ($p in @($lib,$unit,$integration,$aot,$tester,'KeePassXC.Kdbx.slnx','LICENSE','README.md','UPSTREAM.md','UPSTREAM-FILES.txt','THIRD-PARTY-NOTICES.md','CHANGELOG.md','NuGet.Consumer.config')) {
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { throw "Missing $p" }
    }
    [xml]$props = Get-Content -LiteralPath 'Directory.Build.props' -Raw
    $version = [string]$props.Project.PropertyGroup.Version
    if ($version -notmatch '^\d+\.\d+\.\d+(\.[1-9]\d*)?$') { throw 'Invalid version' }
    Write-Host '============================================================' -ForegroundColor Cyan
    Write-Host "KEEPASSXC KDBX - BUILD $version" -ForegroundColor Cyan
    Write-Host $mode -ForegroundColor $(if ($Full -and $EnforceCoverage) { 'Green' } else { 'Yellow' })
    Write-Host "EXTENDED TESTS: $($Full.IsPresent) / STRICT COVERAGE: $($EnforceCoverage.IsPresent)"
    Write-Host 'DEPENDENCY AUDIT / NATIVE AOT / NUGET VALIDATION / COMPATIBILITY TESTER: ENABLED'
    Write-Host 'USAGE: build.bat = FULL; build.bat quick = QUICK'
    Write-Host '============================================================' -ForegroundColor Cyan
    if ((Get-Content 'CHANGELOG.md' -Raw) -notmatch ('(?m)^## \['+[regex]::Escape($version)+'\]')) { throw 'Missing changelog entry' }
    [xml]$project = Get-Content -LiteralPath $lib -Raw
    if ($project.Project.PropertyGroup.PackageId -ne 'KeePassXC.Kdbx' -or $project.Project.PropertyGroup.AssemblyName -ne 'KeePassXC.Kdbx' -or $project.Project.PropertyGroup.RootNamespace -ne 'KeePassXC.Kdbx') { throw 'Package identity mismatch' }
    if ($project.Project.PropertyGroup.Title -cne 'KeePassXC Kdbx' -or $project.Project.PropertyGroup.Authors -cne 'gamba69' -or $project.Project.PropertyGroup.RepositoryUrl -cne 'https://github.com/gamba69/KeePassXC-Kdbx' -or $project.Project.PropertyGroup.PackageProjectUrl -cne 'https://github.com/gamba69/KeePassXC-Kdbx') { throw 'Repository or product identity mismatch' }
    foreach ($f in Get-ChildItem -Path 'src','tests','examples','tools' -Recurse -File | Where-Object { $_.Extension -in '.cs','.csproj' -and $_.FullName -notmatch '[\\/](obj|bin)[\\/]' }) {
        if ((Get-Content -LiteralPath $f.FullName -Raw) -match 'Pidamg\.KeePass|DgNet\.Keepass') { throw "Legacy package identity: $($f.Name)" }
    }
    Write-Host '[PASS] Source audit'
    # A failed build cannot leave an earlier successful package in dist.
    foreach ($dir in @('dist','publish/aot-smoke','publish/compatibility-tester','artifacts/test-results','artifacts/bin','artifacts/obj','artifacts/compatibility-tester','artifacts/compatibility-smoke','artifacts/compatibility-tester-symbols','artifacts/library-distribution')) {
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
    # Separate Native AOT graph; the new lock name deliberately initializes a framework-free GUI graph.
    $testerProps = @('-p:CompatibilityTesterBuild=true','-p:PublishAot=true', "-p:ArtifactsPath=$(Join-Path $root 'artifacts/compatibility-tester')")
    $testerLocks = @(@($lib,$tester) | ForEach-Object { Join-Path (Split-Path -Parent $_) 'packages.tester.win32.aot.lock.json' })
    Restore-Locked 'Compatibility Tester Native AOT win-x64' (@('restore',$tester,'-r','win-x64','-p:SelfContained=true','--nologo') + $testerProps) $testerLocks
    & (Join-Path $PSScriptRoot 'dependency-report.ps1') -Results $results -Graph 'compatibility-tester' -Locks $testerLocks
    $testerInventory = Get-Content -LiteralPath (Join-Path $results 'dependencies-compatibility-tester.json') -Raw | ConvertFrom-Json
    foreach ($dependency in $testerInventory) {
        if ($dependency.Id -match '^(Avalonia|SkiaSharp|HarfBuzzSharp|MicroCom|Microsoft\.WindowsAppSDK)(\.|$)') {
            throw "Unexpected GUI framework dependency: $($dependency.Id)"
        }
    }
    $testerOutput = Join-Path $root 'publish/compatibility-tester'
    Run 'Publish Compatibility Tester (Native AOT)' 'dotnet' (@('publish',$tester,'-c','Release','-r','win-x64','--self-contained','true','--no-restore','-p:IlcTreatWarningsAsErrors=true','-p:TrimmerSingleWarn=false','-o',$testerOutput,'--nologo') + $testerProps)
    $testerExe = Join-Path $testerOutput 'KeePassXC.Kdbx.CompatibilityTester.exe'
    if (-not (Test-Path -LiteralPath $testerExe -PathType Leaf)) { throw 'Compatibility Tester executable missing' }
    # Verify the actual publish output, not merely MSBuild properties.
    & (Join-Path $PSScriptRoot 'verify-tester-aot.ps1') -Directory $testerOutput -Executable $testerExe
    # Retain debugger symbols locally, not in the user-facing archive.
    foreach ($symbol in Get-ChildItem -LiteralPath $testerOutput -File -Filter '*.pdb') {
        Move-Item -LiteralPath $symbol.FullName -Destination (Join-Path $root 'artifacts/compatibility-tester-symbols')
    }
    $smokeFolder = Join-Path $root 'artifacts/compatibility-smoke'
    # GUI-subsystem executables do not reliably block an interactive PowerShell invocation.
    Write-Host '[STEP] Compatibility Tester non-interactive self-test' -ForegroundColor Cyan
    $smoke = Start-Process -FilePath $testerExe -ArgumentList @('--self-test', ('"' + $smokeFolder + '"')) -PassThru
    if (-not $smoke.WaitForExit(120000)) { $smoke.Kill(); throw 'Compatibility Tester self-test timed out' }
    if ($smoke.ExitCode -ne 0) {
        $errorFile = Join-Path $smokeFolder 'self-test-error.txt'
        if (Test-Path -LiteralPath $errorFile) { Write-Host (Get-Content -LiteralPath $errorFile -Raw) }
        throw "Compatibility Tester self-test failed: $($smoke.ExitCode)"
    }
    $smokeReports = @(Get-ChildItem -LiteralPath $smokeFolder -Recurse -Filter 'compatibility-report.json')
    if ($smokeReports.Count -ne 1) { throw 'Compatibility Tester self-test report missing or ambiguous' }
    $smokeReport = Get-Content -LiteralPath $smokeReports[0].FullName -Raw | ConvertFrom-Json
    if ($smokeReport.Results.Count -ne 1 -or $smokeReport.Results[0].Status -ne 'PASS' -or ($smokeReport.Versions.Library -ne $version -and $smokeReport.Versions.Library -notlike "$version+*")) { throw 'Compatibility Tester self-test report invalid' }
    Copy-Item -LiteralPath $smokeReports[0].FullName -Destination (Join-Path $results 'compatibility-tester-smoke.json')
    Write-Host '[PASS] Compatibility Tester non-interactive self-test (no external tools required)' -ForegroundColor Green
    Write-Host '[STEP] Collect Compatibility Tester documentation and package notices' -ForegroundColor Cyan
    foreach ($doc in @('LICENSE','TESTING.md','THIRD-PARTY-NOTICES.md')) { Copy-Item -LiteralPath $doc -Destination $testerOutput }
    Copy-Item -LiteralPath (Join-Path (Split-Path -Parent $tester) 'README.md') -Destination $testerOutput
    Copy-Item -LiteralPath (Join-Path $results 'dependencies-compatibility-tester.json') -Destination $testerOutput
    & (Join-Path $PSScriptRoot 'copy-tester-notices.ps1') -Inventory (Join-Path $results 'dependencies-compatibility-tester.json') -Destination $testerOutput
    # Keep every package notice but avoid dozens of loose license files in the portable folder.
    $noticeDirectory = Join-Path $testerOutput 'package-notices'
    $noticeArchive = Join-Path $testerOutput 'package-notices.zip'
    Compress-Archive -LiteralPath $noticeDirectory -DestinationPath $noticeArchive -CompressionLevel Optimal
    if (-not (Test-Path -LiteralPath $noticeArchive -PathType Leaf)) { throw 'Package notices archive missing' }
    Remove-Item -LiteralPath $noticeDirectory -Recurse -Force
    Write-Host '[STEP] Package Compatibility Tester archive' -ForegroundColor Cyan
    $testerZip = Join-Path $root "dist/KeePassXC-Kdbx-CompatibilityTester-$version-win-x64.zip"
    Compress-Archive -Path (Join-Path $testerOutput '*') -DestinationPath $testerZip -CompressionLevel Optimal
    Write-Host '[STEP] Package library distribution archive' -ForegroundColor Cyan
    $libraryStage = Join-Path $root 'artifacts/library-distribution'
    # Use the already verified NuGet archive as the exact source of the portable DLL and XML docs.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $packageZip = [IO.Compression.ZipFile]::OpenRead($package)
    try {
        foreach ($name in @('KeePassXC.Kdbx.dll','KeePassXC.Kdbx.xml')) {
            $entry = $packageZip.GetEntry("lib/net10.0/$name")
            if ($null -eq $entry) { throw "Missing library distribution entry $name" }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $libraryStage $name))
        }
    } finally { $packageZip.Dispose() }
    Copy-Item -LiteralPath $package -Destination $libraryStage
    foreach ($doc in @('README.md','API.md','ARCHITECTURE.md','COMPLIANCE.md','PERFORMANCE.md','SECURITY.md','TESTING.md','LICENSE','THIRD-PARTY-NOTICES.md','UPSTREAM.md','CHANGELOG.md')) { Copy-Item -LiteralPath $doc -Destination $libraryStage }
    $guidePath = 'tools/KeePassXC.Kdbx.CompatibilityTester/README.md'
    $guideDestination = Join-Path $libraryStage $guidePath
    New-Item -ItemType Directory -Path (Split-Path -Parent $guideDestination) -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $root $guidePath) -Destination $guideDestination
    $libraryZip = Join-Path $root "dist/KeePassXC-Kdbx-$version.zip"
    Compress-Archive -Path (Join-Path $libraryStage '*') -DestinationPath $libraryZip -CompressionLevel Optimal
    & (Join-Path $PSScriptRoot 'verify-distribution.ps1') -Archive $testerZip -Stage $testerOutput
    & (Join-Path $PSScriptRoot 'verify-distribution.ps1') -Archive $libraryZip -Stage $libraryStage
    foreach ($archive in @($testerZip,$libraryZip)) {
        $archiveHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
        [IO.File]::WriteAllText("$archive.sha256", "$archiveHash  $([IO.Path]::GetFileName($archive))`n", [Text.UTF8Encoding]::new($false))
        Write-Host "[PASS] Distribution archive: $archive"
    }
    Write-SlowestTests $results
    [IO.File]::WriteAllText("$package.sha256", "$hash  $([IO.Path]::GetFileName($package))`n", [Text.UTF8Encoding]::new($false))
    Write-Host "[PASS] Package: $package"
    Write-Host "[PASS] SHA256: $hash"
    Write-Host "[INFO] Test reports: $results"
    Write-Host "[SUMMARY] $mode complete ($($buildWatch.Elapsed)); package not published."
} catch {
    Write-Host "[FAIL] $mode ($($buildWatch.Elapsed)): $($_.Exception.Message)" -ForegroundColor Red
    if ($_.InvocationInfo -and $_.InvocationInfo.PositionMessage) {
        Write-Host $_.InvocationInfo.PositionMessage -ForegroundColor Red
    }
    if ($_.ScriptStackTrace) { Write-Host $_.ScriptStackTrace -ForegroundColor Red }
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
