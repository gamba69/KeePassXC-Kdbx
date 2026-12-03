# Fail closed on ambiguous status, networking errors or an existing version.
param([Parameter(Mandatory)][string]$Version)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'release-common.ps1')
$null = @(Get-ReleaseAssetNames $Version)
$response = Invoke-WebRequest -Uri 'https://api.nuget.org/v3-flatcontainer/keepassxc.kdbx/index.json' -Method Get -TimeoutSec 45 -SkipHttpErrorCheck
if ($response.StatusCode -eq 404) {
    Write-Host '[PASS] Package ID not found in the public feed; creation still requires NuGet permission.'
} elseif ($response.StatusCode -eq 200) {
    $versions = @((ConvertFrom-Json $response.Content).versions)
    if ($versions.Count -eq 0) { throw 'Unexpected empty NuGet version list' }
    if ($versions -contains $Version) { throw "Version $Version already exists; refusing publication" }
    Write-Host '[PASS] Requested version not present in the public feed.'
} else { throw "NuGet version check returned HTTP $($response.StatusCode)" }
