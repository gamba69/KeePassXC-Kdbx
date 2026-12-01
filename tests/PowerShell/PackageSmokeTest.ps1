param(
    [Parameter(Mandatory)]
    [string] $AssemblyPath,

    [Parameter(Mandatory)]
    [string] $DependencyPath
)

$ErrorActionPreference = 'Stop'

if ([Environment]::Version.Major -lt 10) {
    throw "A PowerShell host running .NET 10 or later is required."
}

Add-Type -Path (Resolve-Path $DependencyPath)
Add-Type -Path (Resolve-Path $AssemblyPath)

$databasePath = Join-Path ([System.IO.Path]::GetTempPath()) "$([guid]::NewGuid()).kdbx"

try {
    $database = [KeePassXC.Kdbx.KdbxDatabase]::Create('password')
    try {
        $database.Metadata.Name = 'PowerShell smoke test'

        $entry = [KeePassXC.Kdbx.Entry]::new()
        $entry.Title = 'GitHub'
        $entry.UserName = 'alice'
        $entry.Password = 'secret'
        $database.RootGroup.AddEntry($entry)
        $database.SaveAs($databasePath)
    }
    finally {
        $database.Dispose()
    }

    $reopened = [KeePassXC.Kdbx.KdbxDatabase]::Open($databasePath, 'password')
    try {
        $reopenedEntry = $reopened.FindEntry('GitHub')

        if ($null -eq $reopenedEntry -or $reopenedEntry.UserName -ne 'alice') {
            throw 'The database entry was not preserved after reopening the database.'
        }
    }
    finally {
        $reopened.Dispose()
    }
}
finally {
    Remove-Item -LiteralPath $databasePath -Force -ErrorAction SilentlyContinue
}
