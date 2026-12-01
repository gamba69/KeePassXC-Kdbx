# Regression checks for the coverage report selector, independent of Coverlet.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'coverage-input.ps1')
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('kdbx-coverage-' + [Guid]::NewGuid().ToString('N'))
function Assert-SelectionFails([string]$Suite, [string]$Expected) {
    try { $null = Get-SuiteCoverageReport $fixture $Suite }
    catch {
        if ($_.Exception.Message -like $Expected) { return }
        throw
    }
    throw "Coverage selection unexpectedly succeeded for $Suite"
}
try {
    foreach ($suite in @('unit','integration')) {
        $collector = Join-Path $fixture "$suite/collector"
        $attachment = Join-Path $fixture "$suite/In/run/machine"
        New-Item -ItemType Directory -Path $collector,$attachment -Force | Out-Null
        $report = Join-Path $collector 'coverage.cobertura.xml'
        # Distinct suites intentionally have different content.
        [IO.File]::WriteAllText($report, "<coverage suite='$suite'/>")
        $selected = Get-SuiteCoverageReport $fixture $suite
        if ($selected.FullName -ne (Get-Item -LiteralPath $report).FullName) { throw "Wrong single report for $suite" }
        Write-Host "[PASS] Coverage selector: single $suite report" -ForegroundColor Green
        Copy-Item -LiteralPath $report -Destination (Join-Path $attachment 'coverage.cobertura.xml')
    }
    foreach ($suite in @('unit','integration')) {
        $selected = Get-SuiteCoverageReport $fixture $suite
        $expected = Join-Path $fixture "$suite/collector/coverage.cobertura.xml"
        if ((Get-FileHash -LiteralPath $selected.FullName).Hash -ne (Get-FileHash -LiteralPath $expected).Hash) { throw "Wrong duplicate report for $suite" }
        Write-Host "[PASS] Coverage selector: duplicate $suite attachments counted once" -ForegroundColor Green
    }
    [IO.File]::WriteAllText((Join-Path $fixture 'unit/In/run/machine/coverage.cobertura.xml'), '<coverage different="true"/>')
    Assert-SelectionFails 'unit' 'Ambiguous coverage reports for unit:*'
    Write-Host '[PASS] Coverage selector: distinct reports rejected' -ForegroundColor Green
    Remove-Item -LiteralPath (Join-Path $fixture 'integration') -Recurse -Force
    Assert-SelectionFails 'integration' 'Missing coverage directory for integration*'
    Write-Host '[PASS] Coverage selector: missing suite rejected' -ForegroundColor Green
    New-Item -ItemType Directory -Path (Join-Path $fixture 'integration') | Out-Null
    Assert-SelectionFails 'integration' 'Missing coverage report for integration*'
    Write-Host '[PASS] Coverage selector: empty suite rejected' -ForegroundColor Green
} finally {
    if (Test-Path -LiteralPath $fixture) { Remove-Item -LiteralPath $fixture -Recurse -Force }
}
