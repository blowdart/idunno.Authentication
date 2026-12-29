using System.Globalization;
using System.Text.RegularExpressions;

internal static partial class ReleaseChangelog
{
    [GeneratedRegex(@"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z", RegexOptions.CultureInvariant)]
    internal static partial Regex StableVersion();

    internal static string ReadNotes(string version, bool requireDate)
    {
        const string separator = " - ";
        string versionHeading = $"## {version}";
        string[] lines = File.ReadAllLines("CHANGELOG.md");
        int[] headings = [.. Enumerable.Range(0, lines.Length).Where(i =>
            lines[i] == versionHeading || lines[i].StartsWith(versionHeading + separator, StringComparison.Ordinal))];
        if (headings.Length != 1)
        {
            throw new InvalidDataException($"CHANGELOG.md must have exactly one heading for {version}.");
        }

        int heading = headings[0];
        string prefix = versionHeading + separator;
        if (!lines[heading].StartsWith(prefix, StringComparison.Ordinal))
        {
            throw new InvalidDataException($"Expected '{prefix}YYYY-MM-DD' in CHANGELOG.md.");
        }

        string date = lines[heading][prefix.Length..];
        if (!DateOnly.TryParseExact(date, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _) &&
            (requireDate || date != "Unreleased"))
        {
            throw new InvalidDataException($"Expected a release date (YYYY-MM-DD) for {version} in CHANGELOG.md.");
        }

        string notes = string.Join('\n', lines.Skip(heading + 1)
            .TakeWhile(line => !line.StartsWith("## ", StringComparison.Ordinal))).Trim();
        if (notes.Length == 0)
        {
            throw new InvalidDataException($"CHANGELOG.md has no release notes for {version}.");
        }

        return notes + "\n";
    }
}
