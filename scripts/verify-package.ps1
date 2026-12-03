param([Parameter(Mandatory)][string]$Package,[Parameter(Mandatory)][string]$Version)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.IO.Compression.FileSystem
$root = Split-Path -Parent $PSScriptRoot
$documents = @('LICENSE','README.md','UPSTREAM.md','THIRD-PARTY-NOTICES.md','COMPLIANCE.md','API.md','ARCHITECTURE.md','SECURITY.md','PERFORMANCE.md','TESTING.md','CHANGELOG.md','tools/KeePassXC.Kdbx.CompatibilityTester/README.md')
$zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $Package).Path)
try {
    # Case-insensitive uniqueness prevents ambiguous paths on Windows.
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $zip.Entries) {
        if (-not $seen.Add($entry.FullName)) { throw "Duplicate package entry: $($entry.FullName)" }
    }
    foreach ($name in (@('KeePassXC.Kdbx.nuspec','lib/net10.0/KeePassXC.Kdbx.dll','lib/net10.0/KeePassXC.Kdbx.xml') + $documents)) {
        $entry = $zip.GetEntry($name)
        if ($null -eq $entry -or $entry.Length -le 0) { throw "Missing or empty package file: $name" }
    }
    foreach ($name in $documents) {
        $stream = $zip.GetEntry($name).Open()
        try { $actual = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash } finally { $stream.Dispose() }
        $expected = (Get-FileHash -LiteralPath (Join-Path $root $name) -Algorithm SHA256).Hash
        if ($actual -cne $expected) { throw "Package document differs from source: $name" }
    }
    $reader = New-Object IO.StreamReader($zip.GetEntry('KeePassXC.Kdbx.nuspec').Open())
    try { [xml]$nuspec = $reader.ReadToEnd() } finally { $reader.Dispose() }
    $meta = $nuspec.package.metadata
    if ($meta.id -ne 'KeePassXC.Kdbx' -or $meta.version -ne $Version) { throw 'Unexpected package identity' }
    if ($meta.title -cne 'KeePassXC Kdbx' -or $meta.authors -cne 'gamba69' -or $meta.projectUrl -cne 'https://github.com/gamba69/KeePassXC-Kdbx') { throw 'Unexpected package branding' }
    if ($meta.license.type -cne 'file' -or $meta.license.InnerText -cne 'LICENSE' -or $meta.readme -cne 'README.md') { throw 'Unexpected package license or readme metadata' }
    if ($meta.repository.type -cne 'git' -or $meta.repository.url -cne 'https://github.com/gamba69/KeePassXC-Kdbx') { throw 'Unexpected package repository metadata' }
    $deps = @($meta.dependencies.group.dependency)
    if ($deps.Count -ne 1 -or $deps[0].id -ne 'BouncyCastle.Cryptography') { throw 'Unexpected runtime dependencies' }
    $reader = New-Object IO.StreamReader($zip.GetEntry('lib/net10.0/KeePassXC.Kdbx.xml').Open())
    try { [xml]$api = $reader.ReadToEnd() } finally { $reader.Dispose() }
    if ($api.doc.assembly.name -cne 'KeePassXC.Kdbx' -or @($api.SelectNodes('/doc/members/member')).Count -eq 0) { throw 'Invalid library XML documentation' }
    Write-Host '[PASS] Package identity, source-identical documents, XML API docs, runtime dependency and license'
} finally { $zip.Dispose() }
