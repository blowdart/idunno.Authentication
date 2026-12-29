#!/usr/bin/env dotnet
#:include ReleaseChangelog.cs
#:property PublishAot=false

string? tag = Environment.GetEnvironmentVariable("GITHUB_REF_NAME");
if (args is not ["--output-file", var output] || tag is null ||
    !tag.StartsWith("v", StringComparison.Ordinal) || !ReleaseChangelog.StableVersion().IsMatch(tag[1..]) ||
    Environment.GetEnvironmentVariable("GITHUB_REF") != $"refs/tags/{tag}" ||
    Environment.GetEnvironmentVariable("GITHUB_REF_TYPE") != "tag")
{
    Console.Error.WriteLine("Usage: dotnet run .build/ExtractReleaseNotes.cs -- --output-file PATH (on a vX.Y.Z tag)");
    return 1;
}

try
{
    string notes = ReleaseChangelog.ReadNotes(tag[1..], requireDate: true);
    File.WriteAllText(output, notes);
    return 0;
}
catch (Exception ex) when (ex is IOException or InvalidDataException)
{
    Console.Error.WriteLine(ex.Message);
    return 1;
}
