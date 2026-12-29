# Version History

## 3.0.0 - Unreleased

### Added

* Add .NET 9 and .NET 10 builds of Basic and Shared Key Authentication. Basic Authentication continues to ship a .NET Standard 2.0 build.
* Restore `idunno.Authentication.Certificate` as a .NET Standard 2.0 package for legacy ASP.NET Core applications. On ASP.NET Core 3.0 or later, use Microsoft's certificate authentication package.
* Include per-framework CycloneDX and SPDX SBOMs in release and prerelease packages, and publish build provenance for signed packages and the DLLs they contain.

### Fixed

* Update the .NET Standard 2.0 Basic Authentication and Certificate Authentication packages to use `Microsoft.AspNetCore.WebUtilities` 2.3.15, which includes the fix for the ASP.NET Core denial of service vulnerability [CVE-2026-118750](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-118750) (fixed in 2.3.14).

## 2.4.0 - 2024-08-09

### Added

* Add a dedicated .NET 8 build ([#145](https://github.com/blowdart/idunno.Authentication/issues/145)).

## 2.3.1 - 2023-06-07

### Added

* Allow Basic Authentication credentials to use UTF-8 or Latin-1 encoding.

## 2.3.0 - 2023-01-09

### Added

* Publish Shared Key Authentication packages.
* Add ASP.NET 7 support to Basic Authentication.

## 2.2.3 - 2022-02-10

### Added

* Add .NET 5 and .NET 6 support to Basic Authentication.

## 2.2.2 - 2020-03-31

### Added

* Add ASP.NET Core 3.0 and 3.1 support to Basic Authentication.

## 2.2.1 - 2020-02-26

### Fixed

* Basic Authentication rejects HTTP requests with a 421 response unless `AllowInsecureProtocol` is enabled.

## 2.2.0 - 2020-02-26

### Added

* Allow applications to suppress the `WWW-Authenticate` header scheme.

### Fixed

* Handle invalid Base64 credentials without throwing.
