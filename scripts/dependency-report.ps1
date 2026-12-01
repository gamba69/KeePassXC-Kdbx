param([Parameter(Mandatory)][string]$Results, [Parameter(Mandatory)][string]$Graph, [Parameter(Mandatory)][string[]]$Locks)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# The lock files are the authoritative graph. Package metadata is an inventory,
# not an automatic legal approval or a substitute for NuGet advisory checks.
$packages = & dotnet nuget locals global-packages --list
if ($LASTEXITCODE -ne 0) { throw 'Cannot locate NuGet global packages directory' }
$line = @($packages | Where-Object { $_ -match '^global-packages:\s*' })
if ($line.Count -ne 1) { throw 'Unexpected NuGet global packages response' }
$folder = ($line[0] -replace '^global-packages:\s*','').Trim()
$inventory = @{}
foreach ($lock in $Locks) {
    $doc = Get-Content -LiteralPath $lock -Raw | ConvertFrom-Json
    foreach ($framework in $doc.dependencies.PSObject.Properties) {
        foreach ($package in $framework.Value.PSObject.Properties) {
            if ($package.Value.type -eq 'Project') { continue }
            $id = $package.Name
            $version = [string]$package.Value.resolved
            $hash = [string]$package.Value.contentHash
            if (-not $version -or -not $hash) { throw "Missing version/content hash: $id" }
            $key = "$id/$version"
            if ($inventory.ContainsKey($key)) {
                if ($inventory[$key].ContentHash -ne $hash) { throw "Conflicting package hashes: $key" }
                continue
            }
            $path = Join-Path $folder ($id.ToLowerInvariant() + '/' + $version.ToLowerInvariant())
            $nuspec = Join-Path $path ($id.ToLowerInvariant() + '.nuspec')
            if (-not (Test-Path -LiteralPath $nuspec -PathType Leaf)) { throw "Missing package metadata: $key" }
            [xml]$meta = Get-Content -LiteralPath $nuspec -Raw
            $metadata = $meta.SelectSingleNode("/*[local-name()='package']/*[local-name()='metadata']")
            $license = $metadata.SelectSingleNode("*[local-name()='license']")
            $licenseUrl = $metadata.SelectSingleNode("*[local-name()='licenseUrl']")
            $repository = $metadata.SelectSingleNode("*[local-name()='repository']")
            $type = if ($null -ne $license) { $license.GetAttribute('type') } elseif ($null -ne $licenseUrl) { 'url' } else { 'unknown' }
            $value = if ($null -ne $license) { $license.InnerText } elseif ($null -ne $licenseUrl) { $licenseUrl.InnerText } else { '' }
            $repo = if ($null -ne $repository) { $repository.GetAttribute('url') } else { '' }
            $inventory[$key] = [pscustomobject]@{ Id = $id; Version = $version; ContentHash = $hash; LicenseType = $type; License = $value; Repository = $repo }
        }
    }
}
if ($inventory.Count -eq 0) { throw "Empty dependency graph: $Graph" }
$rows = @($inventory.Values | Sort-Object Id,Version)
foreach ($row in $rows) {
    if ($row.LicenseType -eq 'unknown') { Write-Host "[WARN] License metadata missing: $($row.Id) $($row.Version)" -ForegroundColor Yellow }
}
ConvertTo-Json -InputObject $rows -Depth 4 | Set-Content -LiteralPath (Join-Path $Results "dependencies-$Graph.json") -Encoding UTF8
Write-Host "[PASS] Dependency inventory ($Graph): $($rows.Count) resolved packages; license review remains manual."
