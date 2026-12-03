# Audit the same committed graphs used by the full Windows build. Never refresh locks here.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    $lib = 'src/KeePassXC.Kdbx/KeePassXC.Kdbx.csproj'
    $aot = 'examples/KeePassXC.Kdbx.Example/KeePassXC.Kdbx.Example.csproj'
    $tester = 'tools/KeePassXC.Kdbx.CompatibilityTester/KeePassXC.Kdbx.CompatibilityTester.csproj'
    $sdk = (Get-Content -LiteralPath global.json -Raw | ConvertFrom-Json).sdk.version
    $actual = & dotnet --version
    if ($LASTEXITCODE -ne 0 -or $actual -cne $sdk) { throw "Install the exact SDK $sdk before auditing." }
    function Audit-Graph([string]$Name,[string[]]$RestoreArguments,[string[]]$Locks) {
        $before = @{}
        foreach ($lock in $Locks) {
            if (-not (Test-Path -LiteralPath $lock -PathType Leaf)) { throw "Missing committed lock: $lock" }
            $before[$lock] = (Get-FileHash -LiteralPath $lock -Algorithm SHA256).Hash
        }
        Write-Host "[STEP] Fresh vulnerability audit: $Name"
        & dotnet restore @RestoreArguments --locked-mode --force --no-http-cache --nologo
        if ($LASTEXITCODE -ne 0) { throw "Audit failed: $Name" }
        foreach ($lock in $Locks) {
            if ((Get-FileHash -LiteralPath $lock -Algorithm SHA256).Hash -cne $before[$lock]) { throw "Audit changed lock: $lock" }
        }
        Write-Host "[PASS] $Name"
    }
    $portable = @($lib,$aot,'tests/KeePassXC.Kdbx.Tests/KeePassXC.Kdbx.Tests.csproj','tests/KeePassXC.Kdbx.IntegrationTests/KeePassXC.Kdbx.IntegrationTests.csproj')
    $failures = @()
    try { Audit-Graph 'portable' @('KeePassXC.Kdbx.slnx') @($portable | ForEach-Object { Join-Path (Split-Path -Parent $_) 'packages.lock.json' }) } catch { $failures += $_; Write-Warning $_ }
    try { Audit-Graph 'Native AOT' @($aot,'-r','win-x64','-p:SelfContained=true','-p:PublishAot=true') @(@($lib,$aot) | ForEach-Object { Join-Path (Split-Path -Parent $_) 'packages.aot.lock.json' }) } catch { $failures += $_; Write-Warning $_ }
    try { Audit-Graph 'Compatibility Tester' @($tester,'-r','win-x64','-p:SelfContained=true','-p:CompatibilityTesterBuild=true','-p:PublishAot=true',"-p:ArtifactsPath=$(Join-Path $root 'artifacts/compatibility-tester')") @(@($lib,$tester) | ForEach-Object { Join-Path (Split-Path -Parent $_) 'packages.tester.win32.aot.lock.json' }) } catch { $failures += $_; Write-Warning $_ }
    if ($failures.Count -ne 0) { throw "$($failures.Count) dependency graph audit(s) failed." }
} finally { Pop-Location }
