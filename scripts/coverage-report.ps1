param([Parameter(Mandatory)][string]$Results, [switch]$Enforce)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$source = Join-Path (Split-Path -Parent $PSScriptRoot) 'src/KeePassXC.Kdbx'
$files = @(Get-ChildItem -LiteralPath $source -Recurse -Filter '*.cs' -File | Where-Object { $_.FullName -notmatch '[\\/](obj|bin)[\\/]' })
. (Join-Path $PSScriptRoot 'coverage-input.ps1')
$lines = @{}
$branch = @()
foreach ($suite in @('unit','integration')) {
    $report = Get-SuiteCoverageReport $Results $suite
    [xml]$doc = Get-Content -LiteralPath $report.FullName -Raw
    $branch += [pscustomobject]@{ Report = $suite; BranchRate = $doc.coverage.GetAttribute('branch-rate') }
    $classes = @($doc.SelectNodes('/coverage/packages/package/classes/class'))
    if ($classes.Count -eq 0) { throw "Empty coverage report: $($report.Name)" }
    foreach ($class in $classes) {
        $name = $class.GetAttribute('filename').Replace('\','/')
        $matches = @($files | Where-Object {
            $relative = $_.FullName.Substring($source.Length + 1).Replace('\','/')
            $name -eq $relative -or $name.EndsWith('/' + $relative, [StringComparison]::OrdinalIgnoreCase) -or $name -eq $_.Name
        })
        if ($matches.Count -ne 1) { throw "Cannot map coverage source: $name" }
        $path = $matches[0].FullName.Substring($source.Length + 1).Replace('\','/')
        foreach ($line in $class.SelectNodes('lines/line')) {
            $key = $path + ':' + $line.GetAttribute('number')
            $hit = [long]$line.GetAttribute('hits') -gt 0
            if (-not $lines.ContainsKey($key)) { $lines[$key] = $hit } else { $lines[$key] = $lines[$key] -or $hit }
        }
    }
}
if ($lines.Count -eq 0) { throw 'No library executable lines in coverage reports.' }
# Union line hits across suites; branch percentages remain suite-local because
# Cobertura does not identify individual branches reliably across reports.
$groups = @(
    @{ Name = 'Library'; Pattern = '.'; Target = 85 },
    @{ Name = 'Cryptography'; Pattern = '^Crypto/'; Target = 95 },
    @{ Name = 'Security'; Pattern = '^Security/'; Target = 95 },
    @{ Name = 'KDBX parsers'; Pattern = '^Kdbx/(KdbxReader|KdbxHeader|KdbxXmlReader|VariantMap)\.cs:'; Target = 90 },
    @{ Name = 'Keys'; Pattern = '^Keys/'; Target = 90 },
    @{ Name = 'File operations'; Pattern = '^(KdbxDatabase\.cs:|Security/FileFingerprint\.cs:|Security/Streaming\.cs:)'; Target = 90 },
    @{ Name = 'Public API core'; Pattern = '^(KdbxDatabase|KdbxSettings)\.cs:|^Models/'; Target = 85 }
)
$summary = @(); $below = 0
foreach ($group in $groups) {
    $keys = @($lines.Keys | Where-Object { $_ -match $group.Pattern })
    if ($keys.Count -eq 0) { throw "No executable lines for $($group.Name)" }
    $covered = @($keys | Where-Object { $lines[$_] }).Count
    $percent = 100.0 * $covered / $keys.Count
    $ok = $percent -ge $group.Target
    if (-not $ok) { $below++ }
    $status = if ($ok) { 'PASS' } elseif ($Enforce) { 'FAIL' } else { 'WARN' }
    Write-Host ('[{0}] Coverage {1}: {2:F2}% ({3}/{4}), target {5}%' -f $status,$group.Name,$percent,$covered,$keys.Count,$group.Target)
    $summary += [pscustomobject]@{ Module = $group.Name; Covered = $covered; Total = $keys.Count; Percent = $percent; Target = $group.Target; MeetsTarget = $ok }
}
[pscustomobject]@{ Lines = $summary; SuiteBranches = $branch } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $Results 'coverage-summary.json') -Encoding UTF8
# Preserve actionable line-level diagnostics before enforcing the coverage gate.
$misses = @($lines.Keys | Where-Object { -not $lines[$_] } | Sort-Object | ForEach-Object {
    $parts = $_ -split ':', 2
    [pscustomobject]@{ File = $parts[0]; Line = [int]$parts[1] }
})
$missPath = Join-Path $Results 'coverage-uncovered.csv'
if ($misses.Count -gt 0) {
    $misses | Export-Csv -LiteralPath $missPath -NoTypeInformation -Encoding UTF8
} else {
    'File,Line' | Set-Content -LiteralPath $missPath -Encoding UTF8
}
Write-Host "[INFO] Uncovered executable lines: $($misses.Count); $missPath"
if ($Enforce -and $below -gt 0) { throw "$below coverage targets not met." }
