# Run after build.bat. Each sample has its own uninstrumented test host.
param(
    [ValidateRange(3,20)][int]$Repeats = 3,
    [ValidateSet(1,16,64)][int[]]$SizesMiB = @(16),
    [ValidateSet('3.1','4.0','4.1')][string[]]$Versions = @('3.1','4.0','4.1'),
    [ValidateSet('Aes256Cbc','ChaCha20','Twofish256Cbc')][string[]]$Ciphers = @('Aes256Cbc','ChaCha20','Twofish256Cbc'),
    [ValidateSet('false','true')][string[]]$Compression = @('false','true')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$project = 'tests/KeePassXC.Kdbx.Tests/KeePassXC.Kdbx.Tests.csproj'
$variables = @('KDBX_BENCHMARK_MAJOR','KDBX_BENCHMARK_MINOR','KDBX_BENCHMARK_CIPHER','KDBX_BENCHMARK_COMPRESS','KDBX_BENCHMARK_MIB','KDBX_BENCHMARK_OUTPUT')
$original = @{}
foreach ($name in $variables) { $original[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
$culture = [Globalization.CultureInfo]::InvariantCulture
Push-Location $root
try {
    $results = Join-Path $root ('artifacts/benchmarks/' + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss-fff', $culture))
    New-Item -ItemType Directory -Path $results -Force | Out-Null
    $rows = [Collections.Generic.List[object]]::new()
    foreach ($version in ($Versions | Select-Object -Unique)) {
        $parts = $version.Split('.')
        $env:KDBX_BENCHMARK_MAJOR = $parts[0]
        $env:KDBX_BENCHMARK_MINOR = $parts[1]
        foreach ($cipher in ($Ciphers | Select-Object -Unique)) {
            $env:KDBX_BENCHMARK_CIPHER = $cipher
            foreach ($compressed in ($Compression | Select-Object -Unique)) {
                $env:KDBX_BENCHMARK_COMPRESS = $compressed
                foreach ($size in ($SizesMiB | Select-Object -Unique)) {
                    if ($version -eq '3.1' -and $size -eq 64) { continue }
                    $env:KDBX_BENCHMARK_MIB = [string]$size
                    for ($repeat = 1; $repeat -le $Repeats; $repeat++) {
                        $id = "$version-$cipher-$compressed-$size-$repeat"
                        $sample = Join-Path $results $id
                        New-Item -ItemType Directory -Path $sample | Out-Null
                        $env:KDBX_BENCHMARK_OUTPUT = Join-Path $sample 'sample.csv'
                        Write-Host "[BENCHMARK] $id" -ForegroundColor Cyan
                        & dotnet test $project -c Release --no-build --no-restore --tl:off --filter 'FullyQualifiedName=KeePassXC.Kdbx.Tests.IsolatedBenchmarkTests.MeasureSelectedCase' --logger 'trx;LogFileName=results.trx' --results-directory $sample
                        if ($LASTEXITCODE -ne 0) { throw "Benchmark failed: $id" }
                        [xml]$trx = Get-Content -LiteralPath (Join-Path $sample 'results.trx') -Raw
                        $counters = $trx.SelectSingleNode('//*[local-name()="Counters"]')
                        if ($null -eq $counters -or $counters.GetAttribute('total') -ne '1' -or $counters.GetAttribute('passed') -ne '1') { throw "Expected exactly one passed benchmark case: $id" }
                        $record = @(Import-Csv -LiteralPath $env:KDBX_BENCHMARK_OUTPUT)
                        if ($record.Count -ne 1) { throw "Missing benchmark sample: $id" }
                        if ($record[0].version -ne $version -or $record[0].cipher -ne $cipher -or $record[0].compressed -ne $compressed -or $record[0].mib -ne [string]$size) { throw "Wrong benchmark sample: $id" }
                        $record[0] | Add-Member -NotePropertyName repeat -NotePropertyValue $repeat
                        $total = [double]::Parse($record[0].save_ms, $culture) + [double]::Parse($record[0].open_ms, $culture)
                        $record[0] | Add-Member -NotePropertyName save_open_ms -NotePropertyValue ($total.ToString('F3',$culture))
                        $rows.Add($record[0])
                    }
                }
            }
        }
    }
    if ($rows.Count -eq 0) { throw 'No eligible benchmark cases; KDBX 3.1 omits the 64 MiB case.' }
    $rows | Export-Csv -LiteralPath (Join-Path $results 'samples.csv') -NoTypeInformation -Encoding UTF8
    $summary = foreach ($group in ($rows | Group-Object version,cipher,compressed,mib)) {
        $first = $group.Group[0]
        foreach ($metric in @('save_ms','open_ms','save_open_ms','aes_kdf_ms','argon2id_ms','cipher_write_ms','gzip_write_ms','xml_write_ms','raw_file_roundtrip_ms','thread_allocated_bytes','total_allocated_bytes','gc0','gc1','gc2','heap_after_last_gc_bytes','loh_after_last_gc_bytes','working_set_bytes','process_peak_working_set_bytes')) {
            $values = @($group.Group | ForEach-Object { [double]::Parse($_.$metric, $culture) } | Sort-Object)
            $mid = [int][Math]::Floor($values.Count / 2)
            $median = if ($values.Count % 2 -eq 0) { ($values[$mid-1] + $values[$mid]) / 2 } else { $values[$mid] }
            [pscustomobject]@{ version = $first.version; cipher = $first.cipher; compressed = $first.compressed; mib = $first.mib; metric = $metric; count = $values.Count; median = $median.ToString('F3',$culture); min = $values[0].ToString('F3',$culture); max = $values[-1].ToString('F3',$culture) }
        }
    }
    $summary | Export-Csv -LiteralPath (Join-Path $results 'summary.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "[PASS] Benchmark reports: $results" -ForegroundColor Green
}
finally {
    foreach ($name in $variables) { [Environment]::SetEnvironmentVariable($name, $original[$name], 'Process') }
    Pop-Location
}
