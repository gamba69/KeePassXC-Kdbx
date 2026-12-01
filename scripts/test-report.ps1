# Read the authoritative VSTest TRX after each suite, including all theory cases.
function Write-TestReport([string]$Path, [string]$Suite, [int]$ExitCode, [string]$ReportPath) {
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
        Write-Host $line -ForegroundColor $color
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
