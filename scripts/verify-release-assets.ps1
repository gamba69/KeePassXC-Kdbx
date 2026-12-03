param([Parameter(Mandatory)][string]$Version,[Parameter(Mandatory)][string]$Directory,[switch]$BuildOutput)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'release-common.ps1')
$names = @(Get-ReleaseAssetNames $Version)
$root = (Resolve-Path -LiteralPath $Directory).Path
$allowed = @($names)
if ($BuildOutput) { $allowed += "KeePassXC.Kdbx.$Version.snupkg" }
foreach ($file in Get-ChildItem -LiteralPath $root -Force) {
    if ($file.PSIsContainer -or $file.Name -cnotin $allowed) { throw "Unexpected release output: $($file.Name)" }
}
foreach ($name in $names) {
    $path = Join-Path $root $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or (Get-Item -LiteralPath $path).Length -le 0) { throw "Missing or empty release asset: $name" }
    if ($name.EndsWith('.sha256')) { continue }
    $line = (Get-Content -LiteralPath "$path.sha256" -Raw).TrimEnd([char[]]"`r`n")
    if ($line -cnotmatch "^([0-9a-f]{64})  $([regex]::Escape($name))$") { throw "Invalid checksum sidecar for $name" }
    $digest = $Matches[1]
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $digest) { throw "Checksum mismatch: $name" }
    Write-Host "[PASS] SHA-256 $name"
}
$pkgName = "KeePassXC.Kdbx.$Version.nupkg"
$pkg = Join-Path $root $pkgName
& (Join-Path $PSScriptRoot 'verify-package.ps1') -Package $pkg -Version $Version
Add-Type -AssemblyName System.IO.Compression.FileSystem
# Verify the library ZIP really contains the same package, DLL and XML docs.
$library = [IO.Compression.ZipFile]::OpenRead((Join-Path $root "KeePassXC-Kdbx-$Version.zip"))
$package = [IO.Compression.ZipFile]::OpenRead($pkg)
function Get-EntryDigest($entry) {
    if ($null -eq $entry -or $entry.Length -le 0) { throw 'Missing or empty ZIP entry' }
    $s = $entry.Open()
    try { return (Get-FileHash -InputStream $s -Algorithm SHA256).Hash } finally { $s.Dispose() }
}
try {
    if ((Get-EntryDigest ($library.GetEntry($pkgName))) -cne (Get-FileHash -LiteralPath $pkg -Algorithm SHA256).Hash) { throw 'Library ZIP embeds a different NuGet package' }
    foreach ($file in @('KeePassXC.Kdbx.dll','KeePassXC.Kdbx.xml')) {
        if ((Get-EntryDigest ($library.GetEntry($file))) -cne (Get-EntryDigest ($package.GetEntry("lib/net10.0/$file")))) { throw "Library ZIP differs from package: $file" }
    }
} finally { $package.Dispose(); $library.Dispose() }
$tester = [IO.Compression.ZipFile]::OpenRead((Join-Path $root "KeePassXC-Kdbx-CompatibilityTester-$Version-win-x64.zip"))
try {
    foreach ($file in @('KeePassXC.Kdbx.CompatibilityTester.exe','README.md','LICENSE','THIRD-PARTY-NOTICES.md','package-notices.zip')) {
        [void](Get-EntryDigest ($tester.GetEntry($file)))
    }
    if (@($tester.Entries | Where-Object { $_.FullName -match '\.dll$' }).Count -ne 0) { throw 'Unexpected loose DLL in Native AOT tester archive' }
} finally { $tester.Dispose() }
Write-Host '[PASS] Exact release inventory, package and distributions verified.'
