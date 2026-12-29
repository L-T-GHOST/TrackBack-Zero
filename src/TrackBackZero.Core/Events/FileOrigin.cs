using System.Globalization;

namespace TrackBackZero.Core.Events;

/// <summary>Label is Observed, Unavailable or Unknown. Nothing is guessed.</summary>
public sealed record OriginFact(string Name, string? Value, string Label);

/// <summary>File metadata and Mark-of-the-Web, as they are on disk now.</summary>
public static class FileOrigin
{
    public static bool IsLocal(string? path) =>
        !string.IsNullOrEmpty(path) && Path.IsPathFullyQualified(path) && !path.StartsWith(@"\\", StringComparison.Ordinal);

    /// <summary>The Zone.Identifier text, or null when the file has none or it cannot be read.</summary>
    public static string? ReadZone(string path)
    {
        try
        {
            using var reader = new StreamReader(path + ":Zone.Identifier");
            var buffer = new char[8192];
            return new string(buffer, 0, reader.ReadBlock(buffer));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException) { return null; }
    }

    public static bool IsFromInternet(string? zone) => int.TryParse(Field(zone, "ZoneId"), out var id) && id >= 3;

    public static IReadOnlyList<OriginFact> Describe(string? path)
    {
        if (!IsLocal(path)) return [new("Program file", null, "Unknown")];
        var file = new FileInfo(path!);
        if (!file.Exists)       // also the answer when the service account may not look
            return [new("Program file", path, "Unavailable")];
        var zone = ReadZone(path!);
        static OriginFact Fact(string name, string? value) => new(name, value, value is null ? "Unknown" : "Observed");
        static string Utc(DateTime t) => t.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
        return
        [
            Fact("Program file", path),
            Fact("Created", Utc(file.CreationTimeUtc)),
            Fact("Last changed", Utc(file.LastWriteTimeUtc)),
            Fact("Internet zone mark", Field(zone, "ZoneId")),
            Fact("Download address", SafeUrl(Field(zone, "HostUrl"))),
            Fact("Referring page", SafeUrl(Field(zone, "ReferrerUrl"))),
        ];
    }

    private static string? Field(string? zone, string name) => zone?.Split('\n')
        .Select(l => l.Trim())
        .FirstOrDefault(l => l.StartsWith(name + "=", StringComparison.OrdinalIgnoreCase))?[(name.Length + 1)..];

    /// <summary>Query, fragment and user details are dropped: download links often carry access tokens.</summary>
    public static string? SafeUrl(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && (u.Scheme == "http" || u.Scheme == "https")
            ? u.GetComponents(UriComponents.SchemeAndServer | UriComponents.Path, UriFormat.UriEscaped) : null;
}
