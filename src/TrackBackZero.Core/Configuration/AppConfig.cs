using System.Text.Json;
using System.Text.Json.Serialization;

namespace TrackBackZero.Core.Configuration;

/// <summary>Settings with safe defaults. Optional sources are off until deliberately enabled.</summary>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record AppConfig
{
    public string DataDirectory { get; init; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "TrackBackZero");
    public int EventRetentionDays { get; init; } = 30;
    public int AlertRetentionDays { get; init; } = 90;
    public int DiagnosticsRetentionDays { get; init; } = 14;
    public bool SysmonEnabled { get; init; }
    public bool CommandLineCaptureEnabled { get; init; }
    /// <summary>The only account that may use the interface.</summary>
    public string? AllowedUserSid { get; init; }
    public string? UserProfileDirectory { get; init; }
    /// <summary>Off by default.</summary>
    public bool QuarantineEnabled { get; init; }

    /// <summary>A missing file gives defaults. A bad file also gives defaults, with the reason in <c>Error</c>.</summary>
    public static (AppConfig Config, string? Error) Load(string path)
    {
        if (!File.Exists(path)) return (new AppConfig(), null);
        try
        {
            if (new FileInfo(path).Length > 64 * 1024) return (new AppConfig(), "Configuration file is too large.");
            var config = JsonSerializer.Deserialize<AppConfig>(File.ReadAllText(path));
            if (config is null) return (new AppConfig(), "Configuration file is empty.");
            var error = config.Validate();
            return error is null ? (config, null) : (new AppConfig(), error);
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            return (new AppConfig(), $"Configuration could not be read ({ex.GetType().Name}).");
        }
    }

    public string? Validate()
    {
        if (string.IsNullOrWhiteSpace(DataDirectory) || !Path.IsPathFullyQualified(DataDirectory))
            return "DataDirectory must be a full path.";
        if (AllowedUserSid is not null && !System.Text.RegularExpressions.Regex.IsMatch(AllowedUserSid, @"^S-1-(5-21|12-1)-[0-9-]{3,100}$"))
            return "AllowedUserSid must be a user account.";
        foreach (var days in new[] { EventRetentionDays, AlertRetentionDays, DiagnosticsRetentionDays })
            if (days is < 1 or > 3650) return "Retention days must be between 1 and 3650.";
        return null;
    }
}
