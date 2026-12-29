#!/usr/bin/env dotnet
#:include ReleaseChangelog.cs
#:property PublishAot=false
using System.Text.Json;

if (args is not (["release"] or ["prerelease"]))
{
    Console.Error.WriteLine("Usage: dotnet run .build/CoherenceChecks.cs -- release|prerelease");
    return 1;
}

bool release = args[0] == "release";
string? gitRef = Environment.GetEnvironmentVariable("GITHUB_REF");
string? refType = Environment.GetEnvironmentVariable("GITHUB_REF_TYPE");

try
{
    using var versionFile = JsonDocument.Parse(File.ReadAllText("version.json"));
    string version = versionFile.RootElement.GetProperty("version").GetString() ?? string.Empty;
    string baseVersion = !release && version.EndsWith("-prerelease", StringComparison.Ordinal)
        ? version[..^"-prerelease".Length]
        : version;
    if (!ReleaseChangelog.StableVersion().IsMatch(baseVersion))
    {
        throw new InvalidDataException($"version.json contains an invalid {args[0]} version: '{version}'.");
    }

    if (release && (refType != "tag" || gitRef != $"refs/tags/v{version}"))
    {
        throw new InvalidDataException($"Expected the tag refs/tags/v{version}, not '{gitRef}'.");
    }

    if (!release)
    {
        if (refType != "branch" || gitRef is null || !gitRef.StartsWith("refs/heads/", StringComparison.Ordinal))
        {
            throw new InvalidDataException($"Prerelease must be built from a branch, not '{gitRef}'.");
        }

        if (gitRef.StartsWith("refs/heads/version/", StringComparison.Ordinal) && gitRef != $"refs/heads/version/v{baseVersion}")
        {
            throw new InvalidDataException($"Version branch '{gitRef}' does not match '{baseVersion}' in version.json.");
        }
    }

    ReleaseChangelog.ReadNotes(baseVersion, requireDate: release);
    Console.WriteLine($"{args[0]} coherence checks passed for {gitRef}.");
    return 0;
}
catch (Exception ex) when (ex is IOException or InvalidDataException or JsonException or KeyNotFoundException)
{
    Console.Error.WriteLine(ex.Message);
    return 1;
}
