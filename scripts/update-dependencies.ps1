# Local equivalent of the candidate workflow. No commit, push or publication.
[CmdletBinding()]
param([switch]$RefreshOnly)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    if (-not $RefreshOnly) {
        $changes = & git status --porcelain --untracked-files=all
        if ($LASTEXITCODE -ne 0 -or $changes) { throw 'Prepare a candidate in a clean checkout; save your local changes first.' }
        & python scripts/dependency-plan.py --prepare
        if ($LASTEXITCODE -ne 0) { throw 'Candidate preparation failed.' }
    }
    $sdk = (Get-Content -LiteralPath global.json -Raw | ConvertFrom-Json).sdk.version
    $actual = & dotnet --version
    if ($LASTEXITCODE -ne 0 -or $actual -cne $sdk) { throw "Install SDK $sdk from https://dotnet.microsoft.com/download/dotnet/10.0, then rerun this script with -RefreshOnly." }
    & (Join-Path $PSScriptRoot 'build.ps1') -Full -EnforceCoverage -UpdateLocks
    if ($LASTEXITCODE -ne 0) { throw 'Candidate build failed.' }
} finally { Pop-Location }
