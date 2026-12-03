function Get-ReleaseAssetNames([string]$Version) {
    if ($Version -cnotmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$') { throw 'Use an exact three-component version, without v prefix.' }
    foreach ($name in @("KeePassXC.Kdbx.$Version.nupkg", "KeePassXC-Kdbx-$Version.zip", "KeePassXC-Kdbx-CompatibilityTester-$Version-win-x64.zip")) {
        $name
        "$name.sha256"
    }
}
