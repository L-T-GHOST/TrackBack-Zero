using TrackBackZero.Core.Events;

namespace TrackBackZero.Core.Ipc;

// Shared by service and UI. Decoy contents are never part of any response.
public sealed record SourceHealth(string Source, string Status, string? LastEventUtc, string? Info, string UpdatedUtc);
public sealed record HealthView(IReadOnlyList<SourceHealth> Sources);
public sealed record AlertSummary(
    string AlertId, string CreatedUtc, int Score, string Tier, string Status, string? Program, string? Decoy);
public sealed record DashboardView(
    int OpenAlerts, IReadOnlyDictionary<string, int> OpenByTier, string? LastEventUtc, IReadOnlyList<AlertSummary> Recent);
public sealed record ReasonView(string RuleId, int Points, string Explanation);
public sealed record EventView(
    string TimeUtc, string Type, string Source, string? Decoy, long? Pid, string? Program,
    string? ProcessStartUtc, long? ParentPid, string? Sha256, string? Signer, string Basis, string Confidence, string? Publisher = null,
    string? Detail = null);
public sealed record AlertDetail(AlertSummary Alert, IReadOnlyList<ReasonView> Reasons, IReadOnlyList<EventView> Events, IReadOnlyList<OriginFact> Origin);
public sealed record DecoyView(string Path, string Format, string Status, string CreatedUtc);
public sealed record DecoyList(IReadOnlyList<DecoyView> Decoys);
public sealed record QuarantinePreview(string Token, string Path, string Sha256, string Reason, string Impact, string Restore,
    string? Signature = null);
public sealed record QuarantineView(string ItemId, string OriginalPath, string Sha256, string Status, string UpdatedUtc);
public sealed record QuarantineList(IReadOnlyList<QuarantineView> Items);
public sealed record ActionDone(string ItemId);
public sealed record AllowView(
    string EntryId, string Program, string Decoy, string Sha256, string CreatedUtc, string? RevokedUtc);
public sealed record AllowList(IReadOnlyList<AllowView> Entries);
public sealed record SettingsView(
    bool Paused, bool CommandLineCapture, bool Sysmon, int EventDays, int AlertDays, int DiagnosticsDays, bool Quarantine);
