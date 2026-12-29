using System.Globalization;
using System.Text.Json;

namespace TrackBackZero.Core.Diagnostics;

public enum LogLevel { Info, Warning, Error }

/// <summary>JSON-lines diagnostic log, kept apart from evidence. Sensitive field names are redacted.</summary>
public sealed class StructuredLog(string directory, string? userProfile = null, TimeProvider? clock = null)
{
    private static readonly string[] Sensitive = ["password", "token", "secret", "content", "commandline"];
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private readonly Lock _gate = new();

    public void Write(LogLevel level, string code, string message,
        IReadOnlyDictionary<string, string?>? fields = null)
    {
        var safe = fields?.ToDictionary(
            f => f.Key,
            f => Sensitive.Any(s => f.Key.Contains(s, StringComparison.OrdinalIgnoreCase)) ? "[redacted]" : Redact(f.Value));
        var now = _clock.GetUtcNow();
        var line = JsonSerializer.Serialize(new
        {
            utc = now.ToString("O", CultureInfo.InvariantCulture),
            level = level.ToString(),
            code,
            message = Redact(message),
            fields = safe,
        });
        lock (_gate)
        {
            Directory.CreateDirectory(directory);
            File.AppendAllText(Path.Combine(directory, $"tbz-{now:yyyyMMdd}.log"), line + "\n");
        }
    }

    public int Purge(int keepDays)
    {
        if (!Directory.Exists(directory)) return 0;
        var cutoff = _clock.GetUtcNow().UtcDateTime.Date.AddDays(-keepDays);
        var removed = 0;
        foreach (var file in Directory.GetFiles(directory, "tbz-*.log"))
        {
            var stamp = Path.GetFileNameWithoutExtension(file)[4..];
            if (DateTime.TryParseExact(stamp, "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var day)
                && day < cutoff)
            {
                File.Delete(file);
                removed++;
            }
        }
        return removed;
    }

    private string? Redact(string? text) =>
        string.IsNullOrEmpty(userProfile) || text is null
            ? text
            : text.Replace(userProfile, "<USERPROFILE>", StringComparison.OrdinalIgnoreCase);
}
