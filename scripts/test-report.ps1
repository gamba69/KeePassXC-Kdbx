# Read the authoritative VSTest TRX after each suite, including all theory cases.
function Write-TestReport([string]$Path, [string]$Suite, [int]$ExitCode, [string]$ReportPath, [int]$LiveCount = 0) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Missing test report: $Path (runner exit $ExitCode)" }
    [xml]$trx = Get-Content -LiteralPath $Path -Raw
    $ns = [System.Xml.XmlNamespaceManager]::new($trx.NameTable)
    $ns.AddNamespace('t', 'http://microsoft.com/schemas/VisualStudio/TeamTest/2010')
    $cases = @($trx.SelectNodes('/t:TestRun/t:Results/t:UnitTestResult', $ns))
    $counts = $trx.SelectSingleNode('/t:TestRun/t:ResultSummary/t:Counters', $ns)
    if ($null -eq $counts -or $cases.Count -eq 0) { throw "No test results for $Suite" }
    $lines = [System.Collections.Generic.List[string]]::new()
    $heading = "[TESTS] ${Suite}: $($cases.Count) individual results"
    $lines.Add($heading)
    Write-Host $heading -ForegroundColor Cyan
    $pass = 0; $fail = 0; $skip = 0
    foreach ($case in ($cases | Sort-Object { $_.GetAttribute('endTime') })) {
        $name = $case.GetAttribute('testName') -replace '[\x00-\x1F\x7F]', ' '
        $elapsed = $case.GetAttribute('duration')
        switch ($case.GetAttribute('outcome')) {
            'Passed' { $pass++; $status = 'PASS'; $color = 'Green' }
            'NotExecuted' { $skip++; $status = 'SKIP'; $color = 'Yellow' }
            default { $fail++; $status = 'FAIL'; $color = 'Red' }
        }
        $line = "[$status] $name ($elapsed)"
        $lines.Add($line)
        if ($LiveCount -ne $cases.Count) { Write-Host $line -ForegroundColor $color }
    }
    $summary = "[SUMMARY] ${Suite}: $pass passed, $fail failed, $skip skipped, $($cases.Count) total"
    $lines.Add($summary)
    $lines.Add('')
    Write-Host $summary
    if ($ReportPath) {
        [IO.File]::AppendAllLines($ReportPath, $lines, [Text.UTF8Encoding]::new($false))
        Write-Host "[INFO] Individual test results: $ReportPath"
    }
    if ($ExitCode -ne 0 -or $fail -ne 0 -or $pass -eq 0 -or
        [int]$counts.GetAttribute('total') -ne $cases.Count -or
        [int]$counts.GetAttribute('passed') -ne $pass -or
        [int]$counts.GetAttribute('failed') -ne 0 -or
        [int]$counts.GetAttribute('executed') -notin @($pass, $cases.Count) -or
        $trx.SelectSingleNode('/t:TestRun/t:ResultSummary', $ns).GetAttribute('outcome') -notin @('Completed','Passed')) {
        throw "$Suite failed or produced inconsistent/incomplete results (runner exit $ExitCode)."
    }
}

# Console logger is for immediate feedback; the TRX remains the authoritative result.
function Invoke-LiveTestSuite([string[]]$Arguments, [string]$Path, [string]$Suite, [string]$ReportPath) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $completed = 0
    & dotnet @Arguments | ForEach-Object {
        $line = [string]$_
        if ($line -match '^\s*(Passed|Failed|Skipped)\s+(.+?)\s+\[([^\]]+)\]\s*$') {
            $completed++
            $status = switch ($Matches[1]) { 'Passed' { 'PASS' } 'Failed' { 'FAIL' } default { 'SKIP' } }
            $name = $Matches[2] -replace '[\x00-\x1F\x7F]', ' '
            $duration = $Matches[3]
            $color = switch ($status) { 'PASS' { 'Green' } 'FAIL' { 'Red' } default { 'Yellow' } }
            Write-Host "[$status] #$completed $name ($duration)" -ForegroundColor $color
        } else { Write-Host $line }
    }
    $code = $LASTEXITCODE
    Write-Host "[TIME] ${Suite}: $($watch.Elapsed)"
    Write-TestReport $Path $Suite $code $ReportPath $completed
}

function Write-SlowestTests([string]$Results) {
    $all = @(foreach ($suite in @('unit','integration','consumer')) {
        $path = Join-Path (Join-Path $Results $suite) 'results.trx'
        if (-not (Test-Path -LiteralPath $path)) { continue }
        [xml]$trx = Get-Content -LiteralPath $path -Raw
        $ns = [System.Xml.XmlNamespaceManager]::new($trx.NameTable)
        $ns.AddNamespace('t', 'http://microsoft.com/schemas/VisualStudio/TeamTest/2010')
        foreach ($case in $trx.SelectNodes('/t:TestRun/t:Results/t:UnitTestResult', $ns)) {
            [pscustomobject]@{ Suite = $suite; Name = ($case.GetAttribute('testName') -replace '[\x00-\x1F\x7F]', ' '); Duration = [TimeSpan]::Parse($case.GetAttribute('duration'), [Globalization.CultureInfo]::InvariantCulture) }
        }
    })
    Write-Host '[SUMMARY] TOP 10 SLOWEST TEST CASES' -ForegroundColor Cyan
    $lines = @(foreach ($case in ($all | Sort-Object Duration -Descending | Select-Object -First 10)) {
        $line = "[TIME] $($case.Duration) $($case.Suite): $($case.Name)"
        Write-Host $line
        $line
    })
    Set-Content -LiteralPath (Join-Path $Results 'slowest-tests.txt') -Value $lines -Encoding UTF8
}
