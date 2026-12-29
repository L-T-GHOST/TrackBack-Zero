using System.Globalization;

namespace TrackBackZero.Core.Ipc;

/// <summary>Wording shown in the interface. Status is always words, never colour alone.</summary>
public static class Display
{
    public const string ScoreNote = "This score ranks what to review first. It is not proof or a probability of malware.";

    public static string Time(string? utc) => DateTimeOffset.TryParse(utc, CultureInfo.InvariantCulture,
        DateTimeStyles.AssumeUniversal, out var t) ? t.ToLocalTime().ToString("g", CultureInfo.CurrentCulture)
        + " (UTC" + t.ToLocalTime().ToString("zzz", CultureInfo.InvariantCulture) + ")" : "Unknown";

    public static string FileName(string? path) =>
        string.IsNullOrEmpty(path) ? "Unknown" : path[(path.LastIndexOf('\\') + 1)..];

    public static string Tier(string tier) => tier switch
    {
        "CriticalReview" => "▲▲ Review first",
        "High" => "▲ High priority for review",
        "Medium" => "■ Medium priority",
        _ => "● Low priority",
    };

    public static string Monitoring(HealthView? health)
    {
        if (health is null) return "✖ Monitoring unavailable: the service cannot be reached.";
        var core = health.Sources.FirstOrDefault(s => s.Source == "SecurityLog");
        if (core is null) return "✖ Monitoring unavailable: no event source has reported.";
        var main = core.Status == "Active" ? "✔ Monitoring active" : $"! Monitoring {core.Status.ToLowerInvariant()}: {core.Info}";
        // An optional source never hides, or replaces, the state of decoy monitoring.
        var extra = health.Sources.FirstOrDefault(s => s.Source != "SecurityLog" && s.Status != "Active");
        return extra is null ? main : $"{main}. Optional {extra.Source}: {extra.Status.ToLowerInvariant()}";
    }

    public static string WhatHappened(AlertDetail detail)
    {
        var who = detail.Alert.Program is { } p ? FileName(p) : "An unidentified program";
        var decoys = detail.Events.Select(e => e.Decoy).Where(d => d is not null).Distinct().Count();
        var what = decoys > 1 ? $"{decoys} decoy files" : $"the decoy file {FileName(detail.Alert.Decoy)}";
        return $"{who} read {what}. First seen {Time(detail.Alert.CreatedUtc)}.";
    }

    /// <summary>How an event is tied to this alert.</summary>
    public static string Link(string basis, string confidence) => basis switch
    {
        "ExactProcess" => "Observed: same process",
        "ProcessTree" => "Inferred: related process",
        _ => "Uncertain: close in time only",
    } + $" (confidence {confidence.ToLowerInvariant()})";

    public static string Event(EventView e)
    {
        var what = e.Type switch
        {
            "DecoyRead" => $"read the decoy {FileName(e.Decoy)}",
            "Network" => $"connected to {e.Detail}",
            "Dns" => $"looked up {e.Detail}",
            "FileCreate" => $"created the file {e.Detail}",
            "RegistrySet" => $"set the registry entry {e.Detail}",
            "ChildProcess" => $"started {e.Detail}",
            _ => e.Type,
        };
        return $"{Time(e.TimeUtc)}: {what} (source {e.Source}). {Link(e.Basis, e.Confidence)}";
    }

    /// <summary>Text process tree. Only what Windows recorded is shown.</summary>
    public static string Tree(AlertDetail detail)
    {
        var e = detail.Events.FirstOrDefault(x => x.Program is not null);
        if (e is null) return "Process tree unavailable: the program was not identified.";
        var parent = e.ParentPid is { } p ? $"Parent: PID {p} (observed; its name was not recorded)" : "Parent: unknown";
        return $"{parent}{Environment.NewLine}  └─ {FileName(e.Program)} (PID {e.Pid}) read a decoy (observed)";
    }

    public static string Identity(AlertDetail detail)
    {
        var e = detail.Events.FirstOrDefault(x => x.Program is not null);
        if (e is null)
            return $"Program: unknown (PID {detail.Events.FirstOrDefault()?.Pid?.ToString(CultureInfo.InvariantCulture) ?? "unknown"}). "
                + "It could not be identified, so nothing about it is assumed.";
        return string.Join(Environment.NewLine,
            $"Image: {e.Program}",
            $"PID: {e.Pid}    Started: {Time(e.ProcessStartUtc)}",
            $"Parent PID: {e.ParentPid?.ToString(CultureInfo.InvariantCulture) ?? "Unknown"}",
            $"SHA-256: {e.Sha256 ?? "Unavailable"}",
            $"Signature: {e.Signer ?? "Unavailable"}",
            $"Publisher: {e.Publisher ?? "Unavailable"}");
    }
}
