# Read-only GitHub release guard; based on the Cloud Transport release procedure.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][ValidateSet('Draft','Published')][string]$Phase,
    [string]$ExpectedReleaseId = '',
    [string]$ExpectedTagCommit = '',
    [string]$SourceRoot = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'release-common.ps1')
$repository = 'gamba69/KeePassXC-Kdbx'
$expectedNames = @(Get-ReleaseAssetNames $Version)
function Assert-Release([bool]$Condition,[string]$Message) {
    if (-not $Condition) { throw $Message }
    Write-Host "[PASS] ReleaseGuard / $Message"
}
function Git-Read([string[]]$Arguments) {
    $result = & git @Arguments
    if ($LASTEXITCODE -ne 0) { throw "git $($Arguments -join ' ') failed" }
    return ($result | Out-String).Trim()
}
function Gh-Read([string[]]$Arguments) {
    $result = & gh @Arguments
    if ($LASTEXITCODE -ne 0) { throw "gh $($Arguments -join ' ') failed" }
    return ($result | Out-String).Trim()
}
Assert-Release ($env:GITHUB_REPOSITORY -ceq $repository) 'Expected publisher repository'
Assert-Release ($env:GITHUB_REF -ceq 'refs/heads/main') 'Release dispatched from main'
$root = if ($SourceRoot) { (Resolve-Path -LiteralPath $SourceRoot).Path } else { Split-Path -Parent $PSScriptRoot }
Push-Location $root
try {
    [xml]$props = Get-Content -LiteralPath Directory.Build.props -Raw
    Assert-Release ([string]$props.Project.PropertyGroup.Version -ceq $Version) 'Source version matches release'
    Assert-Release ((Get-Content -LiteralPath CHANGELOG.md -Raw) -match "(?m)^## \[$([regex]::Escape($Version))\](?:\s|$)") 'Changelog entry present'
    $head = Git-Read @('rev-parse','HEAD')
    $tagCommit = Git-Read @('rev-parse',"refs/tags/$Version^{commit}")
    Assert-Release ($head -ceq $tagCommit) 'HEAD matches tag'
    if ($ExpectedTagCommit) { Assert-Release ($head -ceq $ExpectedTagCommit) 'Tag commit unchanged since preflight' }
    & git merge-base --is-ancestor $head origin/main
    Assert-Release ($LASTEXITCODE -eq 0) 'Tag commit belongs to main history'
    # Read the remote tag again through GitHub API, including annotated tags.
    $ref = Gh-Read @('api',"repos/$repository/git/ref/tags/$Version") | ConvertFrom-Json
    $obj = $ref.object
    for ($i=0; $obj.type -eq 'tag' -and $i -lt 8; $i++) {
        $tag = Gh-Read @('api',"repos/$repository/git/tags/$($obj.sha)") | ConvertFrom-Json
        $obj = $tag.object
    }
    Assert-Release ($obj.type -ceq 'commit' -and $obj.sha -ceq $head) 'Remote tag matches checked-out commit'
    if ($Phase -eq 'Draft') {
        # By-tag REST lookup omits drafts; authenticated write-scoped listing is required.
        $pages = Gh-Read @('api','--paginate','--slurp',"repos/$repository/releases?per_page=100") | ConvertFrom-Json
        $matches = @()
        foreach ($page in $pages) {
            foreach ($entry in @($page)) {
                if ($null -ne $entry -and [string]$entry.tag_name -ceq $Version) { $matches += $entry }
            }
        }
        Assert-Release ($matches.Count -eq 1) 'Exactly one release for requested tag'
        $release = $matches[0]
    } else {
        $release = Gh-Read @('api',"repos/$repository/releases/tags/$Version") | ConvertFrom-Json
    }
    Assert-Release ([string]$release.tag_name -ceq $Version) 'Release tag matches version'
    Assert-Release (-not [bool]$release.prerelease) 'Release is not a GitHub prerelease'
    if ($ExpectedReleaseId) { Assert-Release ([string]$release.id -ceq $ExpectedReleaseId) 'Release identity unchanged' }
    $assets = @($release.assets | Where-Object { $null -ne $_ })
    if ($Phase -eq 'Draft') {
        Assert-Release ([bool]$release.draft) 'Release is still a draft'
        Assert-Release ($assets.Count -eq 0) 'Draft has no existing assets'
    } else {
        Assert-Release (-not [bool]$release.draft) 'Release is published'
        Assert-Release ($release.PSObject.Properties.Name -contains 'immutable' -and $release.immutable -eq $true) 'Release is immutable'
        Assert-Release ($assets.Count -eq $expectedNames.Count) 'Exact release asset count'
        foreach ($name in $expectedNames) {
            $match = @($assets | Where-Object { $_.name -ceq $name -and $_.state -eq 'uploaded' -and $_.size -gt 0 })
            Assert-Release ($match.Count -eq 1) "Verified release asset metadata: $name"
        }
        [void](Gh-Read @('release','verify',$Version,'--repo',$repository))
        Write-Host '[PASS] GitHub release attestation verified'
    }
    if ($env:GITHUB_OUTPUT) {
        Add-Content -LiteralPath $env:GITHUB_OUTPUT -Encoding UTF8 -Value "release_id=$($release.id)"
        Add-Content -LiteralPath $env:GITHUB_OUTPUT -Encoding UTF8 -Value "tag_commit=$head"
    }
} finally { Pop-Location }
