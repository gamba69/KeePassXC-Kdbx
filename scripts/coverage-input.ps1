# VSTest can retain both the collector output and its TRX attachment copy.
# Identify one logical report per suite; never merge ambiguous distinct reports.
function Get-SuiteCoverageReport([string]$Results, [string]$Suite) {
    $folder = Join-Path $Results $Suite
    if (-not (Test-Path -LiteralPath $folder -PathType Container)) {
        throw "Missing coverage directory for $Suite"
    }
    $reports = @(Get-ChildItem -LiteralPath $folder -Recurse -Filter 'coverage.cobertura.xml' -File | Sort-Object FullName)
    if ($reports.Count -eq 0) { throw "Missing coverage report for $Suite" }
    $unique = @($reports | Group-Object -Property { (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash })
    if ($unique.Count -ne 1) {
        $paths = ($reports | ForEach-Object { $_.FullName }) -join '; '
        throw "Ambiguous coverage reports for ${Suite}: $($unique.Count) distinct reports. Files: $paths"
    }
    if ($reports.Count -gt 1) {
        Write-Host "[INFO] Coverage ${Suite}: $($reports.Count) identical files, using one logical report."
    }
    return $reports[0]
}
