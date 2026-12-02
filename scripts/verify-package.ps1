param([Parameter(Mandatory)][string]$Package,[Parameter(Mandatory)][string]$Version)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $Package).Path)
try {
    $names = @($zip.Entries | ForEach-Object FullName)
    foreach ($name in @('KeePassXC.Kdbx.nuspec','lib/net10.0/KeePassXC.Kdbx.dll','lib/net10.0/KeePassXC.Kdbx.xml','LICENSE','README.md','UPSTREAM.md','THIRD-PARTY-NOTICES.md','COMPLIANCE.md')) {
        if ($name -cnotin $names) { throw "Missing package file: $name" }
    }
    $reader = New-Object IO.StreamReader($zip.GetEntry('KeePassXC.Kdbx.nuspec').Open())
    try { [xml]$nuspec = $reader.ReadToEnd() } finally { $reader.Dispose() }
    if ($nuspec.package.metadata.id -ne 'KeePassXC.Kdbx' -or $nuspec.package.metadata.version -ne $Version) { throw 'Unexpected package identity' }
    if ($nuspec.package.metadata.title -cne 'KeePassXC Kdbx' -or $nuspec.package.metadata.authors -cne 'gamba69' -or $nuspec.package.metadata.projectUrl -cne 'https://github.com/gamba69/KeePassXC-Kdbx') { throw 'Unexpected package branding' }
    $deps = @($nuspec.package.metadata.dependencies.group.dependency)
    if ($deps.Count -ne 1 -or $deps[0].id -ne 'BouncyCastle.Cryptography') { throw 'Unexpected runtime dependencies' }
    Write-Host '[PASS] Package identity, docs, runtime dependency and license'
} finally { $zip.Dispose() }
