#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $Ref,
    [Parameter(Mandatory)][string] $ExpectedSha,
    [Parameter(Mandatory)][string] $DefaultBranch
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

if ($Ref -cnotmatch '^refs/tags/v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') {
    throw "Expected a stable version tag, not '$Ref'."
}
if ($ExpectedSha -cnotmatch '^[0-9a-f]{40}$') { throw 'Expected a full GitHub event SHA.' }
git check-ref-format "refs/heads/$DefaultBranch"

$trustedRef = "refs/remotes/origin/$DefaultBranch"
$tagObject = git rev-parse --verify "${Ref}^{tag}"
$commit = git rev-parse --verify "${Ref}^{commit}"
$head = git rev-parse HEAD
$signedName = git for-each-ref --format='%(tag)' $Ref
if (($ExpectedSha -cne $tagObject -and $ExpectedSha -cne $commit) -or $commit -cne $head -or
    $signedName -cne $Ref.Substring('refs/tags/'.Length)) {
    throw "The signed tag name or target does not match the release event and checkout."
}
if ((git merge-base $commit $trustedRef) -cne $commit) {
    throw "The release commit must already be on the default branch."
}

# Trust the allowlist on the default branch, not the copy in the tagged tree.
$allowlist = New-TemporaryFile
try {
    git show "${trustedRef}:.ssh-allowed-signers" | Set-Content -LiteralPath $allowlist.FullName -Encoding utf8NoBOM
    git -c "gpg.ssh.allowedSignersFile=$($allowlist.FullName)" -c gpg.ssh.program=ssh-keygen `
        -c gpg.program=false -c gpg.x509.program=false verify-tag $tagObject | Out-Host
} finally {
    Remove-Item -LiteralPath $allowlist.FullName
}

"tag_object=$tagObject"
