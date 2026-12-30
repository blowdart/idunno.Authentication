#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $OutputDirectory,
    [Parameter(Mandatory)][string] $Syft,
    [Parameter(Mandatory)][string] $SpdxValidator,
    [switch] $PublicRelease
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$releaseProperties = @('-p:Configuration=Release', "-p:PublicRelease=$($PublicRelease.IsPresent.ToString().ToLowerInvariant())")
$cycloneDxValidator = Join-Path $PSScriptRoot 'Validate-CycloneDx.mjs'
$env:SYFT_CHECK_FOR_APP_UPDATE = 'false'

Push-Location (Join-Path $PSScriptRoot '..')
try {
    $output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
    if (Test-Path -LiteralPath $output) { throw "SBOM output directory already exists: $output" }

    $projects = @(Get-ChildItem -Path 'src/*/*.csproj' -File)
    if ($projects.Count -eq 0) { throw 'No package projects were found.' }
    foreach ($project in $projects) {
        $properties = (dotnet msbuild $project.FullName -t:GetBuildVersion `
            -getProperty:IsPackable,PackageId,NuGetPackageVersion,TargetFramework,TargetFrameworks,PackageLicenseExpression `
            -nologo @releaseProperties | ConvertFrom-Json).Properties
        if ($properties.IsPackable -ne 'true') { continue }
        $id = $properties.PackageId
        $version = $properties.NuGetPackageVersion
        $license = $properties.PackageLicenseExpression
        $frameworks = $properties.TargetFrameworks
        if (!$frameworks) { $frameworks = $properties.TargetFramework }
        if (!$id -or !$version -or !$license -or !$frameworks) {
            throw "Missing package metadata for $($project.Name). Build the Release configuration before generating SBOMs."
        }

        foreach ($framework in $frameworks.Split(';')) {
            $destination = Join-Path $output $project.BaseName $framework
            New-Item -ItemType Directory -Path $destination | Out-Null
            $cdxFile = Join-Path $destination 'bom.cdx.json'
            $spdxFile = Join-Path $destination 'bom.spdx.json'

            # CycloneDX aggregates dependencies from multi-target assets files even with --framework.
            dotnet restore $project.FullName @releaseProperties "-p:TargetFramework=$framework" --verbosity quiet
            dotnet tool run dotnet-CycloneDX $project.FullName --disable-package-restore --output $destination `
                --filename 'bom.cdx.json' --output-format Json --set-name $id --set-version $version `
                --set-type Library --include-project-references --set-nuget-purl --spec-version 1.6

            $bom = Get-Content -LiteralPath $cdxFile -Raw | ConvertFrom-Json -AsHashtable
            $root = $bom.metadata.component
            if ($root.name -cne $id -or $root.version -cne $version -or !$root.'bom-ref') {
                throw "$id $version ($framework): CycloneDX has the wrong root component."
            }
            $root.licenses = @(@{ expression = $license })

            # SPDX has no equivalent of CycloneDX's excluded scope.
            $bom.components = @($bom.components | Where-Object { $_ -and $_.scope -ne 'excluded' })
            $references = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            [void] $references.Add($root.'bom-ref')
            foreach ($component in $bom.components) {
                if (!$component.'bom-ref' -or !$references.Add($component.'bom-ref')) {
                    throw "$id ($framework): CycloneDX has a missing or duplicate component reference."
                }
            }
            $bom.dependencies = @($bom.dependencies | Where-Object { $_ -and $references.Contains($_.ref) })
            foreach ($dependency in $bom.dependencies) {
                $dependency.dependsOn = @($dependency.dependsOn | Where-Object { $references.Contains($_) })
            }
            $bom | ConvertTo-Json -Depth 100 | Set-Content -LiteralPath $cdxFile
            node $cycloneDxValidator $cdxFile

            & $Syft convert $cdxFile -o "spdx-json=$spdxFile"
            $spdx = Get-Content -LiteralPath $spdxFile -Raw | ConvertFrom-Json -AsHashtable
            $rootPackage = @($spdx.packages | Where-Object { $_.name -ceq $id -and $_.versionInfo -ceq $version })
            if ($rootPackage.Count -ne 1 -or $rootPackage[0].licenseDeclared -cne $license) {
                throw "$id $version ($framework): SPDX has the wrong root package or license."
            }

            # Replace Syft's synthetic source package with the actual NuGet package as the described subject.
            $spdx.name = "$id $version ($framework)"
            $spdx.packages = @($spdx.packages | Where-Object { $_.SPDXID -notlike 'SPDXRef-DocumentRoot-*' })
            $spdx.relationships = @($spdx.relationships | Where-Object {
                $_.relationshipType -ne 'DESCRIBES' -and $_.spdxElementId -notlike 'SPDXRef-DocumentRoot-*' -and
                    $_.relatedSpdxElement -notlike 'SPDXRef-DocumentRoot-*'
            })
            $spdx.relationships += @{
                spdxElementId = $spdx.SPDXID
                relatedSpdxElement = $rootPackage[0].SPDXID
                relationshipType = 'DESCRIBES'
            }
            $spdx | ConvertTo-Json -Depth 100 | Set-Content -LiteralPath $spdxFile
            & $SpdxValidator --infile $spdxFile --version SPDX-2.3
        }
    }
} finally {
    # Restore the normal multi-target assets for pack --no-build.
    try { dotnet restore @releaseProperties --verbosity quiet } finally { Pop-Location }
}
