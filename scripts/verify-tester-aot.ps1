param([Parameter(Mandatory)][string]$Directory, [Parameter(Mandatory)][string]$Executable)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Windows PowerShell 5.1 has no dependency on System.Reflection.Metadata.
# Inspect the PE optional header directly: a managed PE has a CLR directory.
function Assert-NativePe([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    try {
        $reader = [IO.BinaryReader]::new($stream)
        try {
            if ($stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5A4D) { throw "Invalid PE: $Path" }
            $stream.Position = 60
            $pe = [long]$reader.ReadUInt32()
            if ($pe -lt 64 -or $pe + 24 -gt $stream.Length) { throw "Invalid PE offset: $Path" }
            $stream.Position = $pe
            if ($reader.ReadUInt32() -ne 0x4550) { throw "Invalid PE signature: $Path" }
            $machine = $reader.ReadUInt16()
            if ($machine -ne 0x8664) { throw "Non-x64 PE in win-x64 tester: $Path" }
            $stream.Position = $pe + 20
            $optionalSize = $reader.ReadUInt16()
            $optional = $pe + 24
            if ($optionalSize -lt 112 -or $optional + $optionalSize -gt $stream.Length) { throw "Invalid PE optional header: $Path" }
            $stream.Position = $optional
            if ($reader.ReadUInt16() -ne 0x20B) { throw "Expected PE32+: $Path" }
            $stream.Position = $optional + 108
            $directoryCount = $reader.ReadUInt32()
            if ($directoryCount -gt 14) {
                $clr = $optional + 112 + 14 * 8
                if ($clr + 8 -gt $optional + $optionalSize) { throw "Invalid PE CLR directory: $Path" }
                $stream.Position = $clr
                $rva = $reader.ReadUInt32()
                $size = $reader.ReadUInt32()
                if ($rva -ne 0 -or $size -ne 0) { throw "Managed binary in Native AOT tester: $Path" }
            }
        } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
}

$executables = @(Get-ChildItem -LiteralPath $Directory -Recurse -File -Filter '*.exe')
if ($executables.Count -ne 1 -or $executables[0].FullName -ne [IO.Path]::GetFullPath($Executable)) {
    throw 'Expected only the Compatibility Tester application EXE in the native publish directory'
}
Assert-NativePe $Executable
$dlls = @(Get-ChildItem -LiteralPath $Directory -Recurse -File -Filter '*.dll')
foreach ($dll in $dlls) {
    if ($dll.Name -match '^(coreclr|clrjit|hostfxr|hostpolicy|mscordaccore|mscordbi|System\..*|Microsoft\.NETCore\..*)\.dll$') {
        throw "Loose managed runtime component in Native AOT tester: $($dll.Name)"
    }
    Assert-NativePe $dll.FullName
}
$runtimeFiles = @(Get-ChildItem -LiteralPath $Directory -Recurse -File | Where-Object { $_.Name -match '\.(deps|runtimeconfig(?:\.dev)?)\.json$' })
if ($runtimeFiles.Count -ne 0) { throw 'Loose .NET runtime configuration in Native AOT tester' }
Write-Host "[PASS] Compatibility Tester native PE layout: one application EXE, $($dlls.Count) native DLL(s)" -ForegroundColor Green
foreach ($dll in $dlls) { Write-Host "[INFO] Native dependency: $($dll.Name)" }
