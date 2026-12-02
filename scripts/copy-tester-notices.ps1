param([Parameter(Mandatory)][string]$Inventory, [Parameter(Mandatory)][string]$Destination)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$line = @(& dotnet nuget locals global-packages --list | Where-Object { $_ -match '^global-packages:\s*' })
if ($LASTEXITCODE -ne 0 -or $line.Count -ne 1) { throw 'Cannot locate NuGet package cache for notices' }
$cache = ($line[0] -replace '^global-packages:\s*','').Trim()
# Windows PowerShell 5.1 emits a JSON array as a single pipeline object,
# unlike PowerShell 7. Assign the result directly and let foreach enumerate it.
$rows = Get-Content -LiteralPath $Inventory -Raw | ConvertFrom-Json
if ($null -eq $rows) { throw 'Empty package notice inventory' }
$notices = Join-Path $Destination 'package-notices'
New-Item -ItemType Directory -Path $notices -Force | Out-Null
$copied = 0
foreach ($row in $rows) {
    if ($row.Id -isnot [string] -or $row.Version -isnot [string] -or
        [string]::IsNullOrWhiteSpace($row.Id) -or [string]::IsNullOrWhiteSpace($row.Version)) {
        throw 'Invalid package notice inventory: expected one package ID and version per row'
    }
    $folder = Join-Path $cache ($row.Id.ToLowerInvariant() + '/' + $row.Version.ToLowerInvariant())
    $output = Join-Path $notices ($row.Id + '-' + $row.Version)
    New-Item -ItemType Directory -Path $output -Force | Out-Null
    $files = @(Get-ChildItem -LiteralPath $folder -File -Recurse | Where-Object { $_.Name -match '(?i)^(license|licence|copying|notice|third.?party.?notice|third.?party.?license|copyright)' })
    foreach ($file in $files) {
        $relative = $file.FullName.Substring($folder.Length).TrimStart([char]'\',[char]'/')
        $target = Join-Path $output $relative
        New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force | Out-Null
        Copy-Item -LiteralPath $file.FullName -Destination $target
    }
    Set-Content -LiteralPath (Join-Path $output 'package-license-metadata.txt') -Encoding UTF8 -Value @($row.Id, $row.Version, $row.LicenseType, $row.License, $row.Repository)
    $copied++
}
if ($copied -eq 0) { throw 'Empty package notice inventory' }
Write-Host "[PASS] Compatibility Tester package notices: $copied packages" -ForegroundColor Green
