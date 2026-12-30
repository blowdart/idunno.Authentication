#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $PackageDirectory,
    [Parameter(Mandatory)][string] $OutputDirectory,
    [string] $BinaryDirectory,
    [string] $ReleaseTag
)

$ErrorActionPreference = 'Stop'
$packages = @(Get-ChildItem -LiteralPath $PackageDirectory -File -Filter '*.nupkg')
if ($packages.Count -eq 0) { throw 'No NuGet packages were found.' }

function Export-Entry([IO.Compression.ZipArchive] $Archive, [string] $EntryPath, [string] $Destination, [string] $PackageName) {
    $entry = $Archive.GetEntry($EntryPath)
    if (!$entry -or !$entry.Length) { throw "$PackageName is missing a non-empty $EntryPath." }
    [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $Destination)
}

New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
foreach ($package in $packages) {
    $archive = [System.IO.Compression.ZipFile]::OpenRead($package.FullName)
    try {
        $manifest = @($archive.Entries | Where-Object FullName -Match '^[\w.-]+\.nuspec$')
        if ($manifest.Count -ne 1) { throw "$($package.Name) must contain exactly one NuGet manifest." }

        $reader = [IO.StreamReader]::new($manifest[0].Open())
        try { [xml] $nuspec = $reader.ReadToEnd() } finally { $reader.Dispose() }
        $id = $nuspec.package.metadata.id
        $version = $nuspec.package.metadata.version
        if ($id -cnotmatch '^[\w.-]+$' -or $version -cnotmatch '^[\w.+-]+$' -or $package.BaseName -cne "$id.$version") {
            throw "$($package.Name) does not match its NuGet metadata."
        }
        if ($ReleaseTag -and $ReleaseTag -cne "v$version") {
            throw "$($package.Name) does not match the release tag '$ReleaseTag'."
        }

        $binaries = @($archive.Entries | Where-Object FullName -Match '^lib/[\w.-]+/[\w.-]+\.dll$')
        if (!$binaries.Count) { throw "$($package.Name) contains no library DLLs." }

        Copy-Item -LiteralPath $package.FullName -Destination $OutputDirectory
        $frameworks = $binaries.FullName | ForEach-Object { $_.Split('/')[1] } | Sort-Object -Unique
        foreach ($framework in $frameworks) {
            foreach ($format in 'cdx', 'spdx') {
                $destination = Join-Path $OutputDirectory "$($package.BaseName).$framework.$format.json"
                Export-Entry $archive "sbom/$framework/bom.$format.json" $destination $package.Name
            }
        }

        foreach ($extension in 'spdx.json', 'spdx.json.sha256') {
            $destination = Join-Path $OutputDirectory "$($package.BaseName).$extension"
            Export-Entry $archive "_manifest/spdx_2.2/manifest.$extension" $destination $package.Name
        }

        if ($BinaryDirectory) {
            foreach ($binary in $binaries) {
                $framework = $binary.FullName.Split('/')[1]
                $directory = Join-Path $BinaryDirectory $package.BaseName $framework
                New-Item -ItemType Directory -Force -Path $directory | Out-Null
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($binary, (Join-Path $directory $binary.Name))
            }
        }
    } finally {
        $archive.Dispose()
    }
}
