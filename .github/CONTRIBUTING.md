# How to contribute

The following guidelines for contribution should be followed if you want to submit a pull request.

## How to prepare

* You need a [GitHub account](https://github.com/signup/free)
* Submit an [issue](https://github.com/blowdart/idunno.Authentication/issues) for your issue if there isn't yet.
    * If your issue asks how to harden any of the authentication handlers against hackers it will be closed immediatly. Suggestions for this are in the readme.
* Describe the issue and include steps to reproduce the problem if it's a bug.
* Ensure you mention the earliest version that you know is affected.
* If you are able and want to fix this, fork the repository on GitHub

## Make Changes

* In your forked repository, create a topic branch for your upcoming patch. (e.g. `feature--onlyworkonssl`)
    * Usually this is based on `main`; avoid working directly on `main`.
* Make sure you stick to the coding style that is used already.
* Make commits of logical units and describe them properly.
* Check for unnecessary whitespace with `git diff --check` before committing.
* If possible, submit tests to your patch / new feature so it can be tested easily.
* Assure nothing is broken by running all the tests. Of course if you want to submit tests that would be just super.

## Submit Changes

* Push your changes to a topic branch in your fork of the repository.
* Open a pull request to the original repository and choose the right original branch you want to patch.
* If not done in commit messages (which you really should do) please reference and update your issue with the code changes. But _please do not close the issue yourself_.

## Build and test locally

Install the .NET SDK selected by [`global.json`](../global.json), then run these commands from the repository root:

```shell
dotnet build
dotnet test --no-build
dotnet build -c Release
dotnet test -c Release --no-build
dotnet pack -c Release --no-build --output .artifacts/packages
```

The Basic and SharedKey tests target `net6.0`, `net8.0`, `net9.0` and `net10.0`, so each shipped build is tested on its own runtime. They use xUnit v3 with Microsoft Testing Platform 2, except on `net6.0`, which uses xUnit v3 1.1.0 and Microsoft Testing Platform 1, the last releases supporting .NET 6. The Basic and Certificate tests also target `net472`, which tests their `netstandard2.0` builds against ASP.NET Core 2.3 on .NET Framework; the Certificate tests target nothing else, because Certificate only ships for ASP.NET Core 2.3. `net472` is the oldest .NET Framework that xUnit v3 supports.

Every test target is built, but by default `dotnet test` only runs the `net10.0` tests and, on Windows, the `net472` tests, so you don't need the older .NET runtimes installed. The `net472` tests only run on Windows. To also run the `net6.0`, `net8.0` and `net9.0` tests, as CI does, install the .NET 6, 8 and 9 ASP.NET Core runtimes and set `TestAllTargetFrameworks` to `true` for both the build and the test run. MSBuild reads it from an environment variable or a `-p:` property:

```shell
dotnet build -p:TestAllTargetFrameworks=true
dotnet test --no-build -p:TestAllTargetFrameworks=true
```

To produce a TRX file and Cobertura report per test module:

```shell
dotnet test --no-build --results-directory .artifacts/test-results --results-directory-layout per-module -- --report-trx --coverage --coverage-output-format cobertura
```

CI runs each test target in its own job on its own runtime (.NET 6, 8, 9 and 10, plus .NET Framework on Windows), then runs the `net10.0` test binaries again on .NET 11. Release builds run the same tests, with the .NET Framework tests in a separate Windows job. On Windows, run `pwsh -File .build/Test-BasicPackage.ps1 -PackageDirectory .artifacts/packages` after packing to verify that a .NET Framework 4.8 consumer loads the Basic package's `netstandard2.0` assembly. Keep the output directory limited to one version of the Basic package. The smoke consumer is visible in the solution but is built separately because it needs a freshly packed `.nupkg`.

## Release workflows

Release and Prerelease share the build, test, and pack workflow. Both start with a coherency job that runs `dotnet run .build/CoherenceChecks.cs`, which reads `GITHUB_REF`, `GITHUB_REF_TYPE`, and `GITHUB_WORKFLOW`. To run it locally, pass them as options, for example `dotnet run .build/CoherenceChecks.cs -- --github-ref=refs/heads/version/v3.0.0 --github-ref-type=branch --github-workflow=prerelease`.

Prerelease is dispatched from a `version/vX.Y.Z` branch whose `version.json` is `X.Y.Z-prerelease`, and the changelog must have an `## X.Y.Z` heading. It uses Azure Artifact Signing and can publish to GitHub Packages and MyGet. Publishing is off by default and requires signing. For a build-only run, turn off both options.

For a production release:

1. Make sure `version.json` has the release version `X.Y.Z` and that the [changelog](../CHANGELOG.md) heading is `## X.Y.Z - YYYY-MM-DD`. The GitHub release notes come from the text below that heading, up to the next version heading. Any `PublicAPI.Unshipped.txt` entries fail the release.
2. Push a `vX.Y.Z` tag signed with an SSH key in [`.ssh-allowed-signers`](../.ssh-allowed-signers). The coherency job validates the tag signature with [tag-validate-action](https://github.com/lfreleng-actions/tag-validate-action), then checks that the tag matches `version.json` and the changelog.
3. Approve the `release` and `publish` deployments. The workflow signs with Azure Key Vault, publishes to NuGet.org using trusted publishing, then creates the GitHub release from the tag and attaches the signed packages and SBOMs.

Before pushing the first release tag, add a **tag** deployment rule for `v*.*.*` to both the `release` and `publish` environments and keep required reviewers enabled. The `prerelease` and `publish` environments need a branch rule for `version/v*` for prerelease runs. Protect `v*.*.*` tags with a repository ruleset that restricts creation to release maintainers and blocks updates and deletions. The tag-push workflow runs from the tagged revision, so signer verification in the workflow does not replace these repository protections.

Release and prerelease packages contain validated CycloneDX 1.6 and SPDX 2.3 SBOMs at `sbom/<tfm>/`, alongside the existing package-wide SPDX 2.2 manifest under `_manifest/`. Signing verifies the NuGet signatures, then attests the signed packages, their extracted library DLLs, and JSON SBOM sidecars. Use `gh attestation verify <file> --repo blowdart/idunno.Authentication` to verify a downloaded asset or a DLL extracted from a signed release package.

# Additional Resources

* [General GitHub documentation](http://help.github.com/)
* [GitHub pull request documentation](http://help.github.com/send-pull-requests/)
