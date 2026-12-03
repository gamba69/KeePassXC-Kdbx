param([Parameter(Mandatory)][string]$Archive,[Parameter(Mandatory)][string]$Stage)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.IO.Compression.FileSystem
$root = (Resolve-Path -LiteralPath $Stage).Path.TrimEnd([char[]]@('\','/'))
$expected = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
foreach ($file in Get-ChildItem -LiteralPath $root -Recurse -File -Force) {
    $relative = $file.FullName.Substring($root.Length + 1).Replace('\','/')
    $expected.Add($relative, $file.FullName)
}
if ($expected.Count -eq 0) { throw 'Distribution staging tree is empty' }
$seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $Archive).Path)
try {
    foreach ($entry in $zip.Entries) {
        $name = $entry.FullName.Replace('\','/')
        # Compress-Archive may emit directory entries; validate actual files.
        if ($name.EndsWith('/')) {
            if ($entry.Length -ne 0 -or @($expected.Keys | Where-Object { $_.StartsWith($name, [StringComparison]::Ordinal) }).Count -eq 0) { throw "Unexpected directory in distribution: $name" }
            continue
        }
        if (-not $seen.Add($name) -or -not $expected.ContainsKey($name)) { throw "Unexpected or duplicate distribution entry: $name" }
        $file = Get-Item -LiteralPath $expected[$name]
        if ($entry.Length -ne $file.Length) { throw "Distribution length mismatch: $name" }
        $stream = $entry.Open()
        try { $actual = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash } finally { $stream.Dispose() }
        if ($actual -cne (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash) { throw "Distribution content mismatch: $name" }
    }
    if ($seen.Count -ne $expected.Count) { throw 'Distribution archive is missing staged files' }
    Write-Host "[PASS] Distribution contents verified: $Archive ($($seen.Count) files)"
} finally { $zip.Dispose() }
