param(
    [Parameter(Mandatory)]
    [string] $PackageDirectory
)

$ErrorActionPreference = 'Stop'
$directory = (Resolve-Path -LiteralPath $PackageDirectory).Path
$packages = @(Get-ChildItem -LiteralPath $directory -Filter 'idunno.Authentication.Basic.*.nupkg' -File)
if ($packages.Count -ne 1) {
    throw "Expected one Basic NuGet package in $directory; found $($packages.Count)."
}

$version = $packages[0].BaseName.Substring('idunno.Authentication.Basic.'.Length)
$hash = (Get-FileHash -LiteralPath $packages[0].FullName).Hash
$restorePath = Join-Path $directory "smoke-restore/$hash"
$consumer = Join-Path $PSScriptRoot 'Basic.PackageSmoke'
dotnet build (Join-Path $consumer 'Basic.PackageSmoke.csproj') "-p:BasicPackageVersion=$version" "-p:RestoreAdditionalProjectSources=$directory" "-p:RestorePackagesPath=$restorePath"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& (Join-Path $consumer 'bin\Debug\net48\Basic.PackageSmoke.exe')
exit $LASTEXITCODE
