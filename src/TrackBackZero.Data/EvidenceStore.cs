using System.Data.Common;
using TrackBackZero.Core.Events;
using TrackBackZero.Core.Rules;

namespace TrackBackZero.Data;

public sealed record ImageFacts(string? Sha256, SignerStatus Signer, string? Publisher = null, bool MarkOfTheWeb = false);
public sealed record HealthRow(string Source, string Status, string? LastEventUtc, string? Info, string UpdatedUtc);

/// <summary>Stores one access and its alert in a single transaction.</summary>
public sealed class EvidenceStore(DbConnection db)
{
    private static string NewId() => Guid.NewGuid().ToString("N");

    /// <returns>The alert id, or null when this event was already stored.</returns>
    public string? Record(FileAccessEvent access, ProcessInfo? process, ImageFacts facts)
    {
        using var tx = db.BeginTransaction();
        var recordId = access.RecordId.ToString(System.Globalization.CultureInfo.InvariantCulture);
        if (db.Query(tx, "SELECT 1 FROM TelemetryEvent WHERE source='SecurityLog' AND source_event_id=$r AND event_utc=$t",
                r => 1, ("$r", recordId), ("$t", access.TimeUtc.Iso())).Count > 0) return null;

        var instance = process?.InstanceId;
        if (instance is not null)
            db.Run(tx, """
                INSERT OR IGNORE INTO ProcessInstance VALUES ($id,$pid,$start,$parent,$image,$sha,$signer,$publisher)
                """,
                ("$id", instance), ("$pid", (long)process!.Pid), ("$start", process.StartUtc!.Value.Iso()),
                ("$parent", process.ParentPid is { } pp ? (long)pp : null), ("$image", process.ImagePath),
                ("$sha", facts.Sha256), ("$signer", facts.Signer.ToString()), ("$publisher", facts.Publisher));

        var decoy = db.Query(tx, "SELECT decoy_id FROM Decoy WHERE path=$p AND status<>'Removed'",
            r => r.GetString(0), ("$p", access.ObjectName)).FirstOrDefault();
        var eventId = NewId();
        db.Run(tx, """
            INSERT INTO TelemetryEvent VALUES
            ($id,'SecurityLog',$r,$t,'DecoyRead',$raw,$decoy,$instance,$linkage,$pid,$mask,NULL)
            """,
            ("$id", eventId), ("$r", recordId), ("$t", access.TimeUtc.Iso()), ("$raw", "Security/4663/" + recordId),
            ("$decoy", decoy), ("$instance", instance), ("$linkage", instance is null ? "Unresolved" : "Resolved"),
            ("$pid", (long)access.ProcessId), ("$mask", (long)access.AccessMask));

        // One open alert per process instance; an unresolved read always gets its own.
        var alert = instance is null ? null : db.Query(tx, """
            SELECT a.alert_id FROM Alert a JOIN EvidenceLink l ON l.alert_id=a.alert_id
            JOIN TelemetryEvent e ON e.event_id=l.event_id
            WHERE a.status='Open' AND e.process_instance_id=$i LIMIT 1
            """, r => r.GetString(0), ("$i", instance)).FirstOrDefault();

        var decoys = instance is null ? 1 : (int)db.Query(tx, """
            SELECT COUNT(DISTINCT decoy_id) FROM TelemetryEvent
            WHERE process_instance_id=$i AND event_utc >= $since
            """, r => r.GetInt64(0), ("$i", instance), ("$since", access.TimeUtc.AddMinutes(-5).Iso())).Single();

        var result = RuleEngine.Assess(new AlertContext(instance is not null, process?.ImagePath ?? access.ProcessName,
            facts.Signer, facts.Publisher, facts.MarkOfTheWeb, decoys,
            OutboundNetwork: instance is not null && db.Query(tx,
                "SELECT 1 FROM TelemetryEvent WHERE process_instance_id=$i AND event_type='Network'",
                r => 1, ("$i", instance)).Count > 0,
            Allowlisted: instance is not null && facts.Sha256 is not null && db.Query(tx, """
                SELECT 1 FROM AllowEntry WHERE revoked_utc IS NULL AND sha256=$s AND image_path=$i AND decoy_path=$d
                """, r => 1, ("$s", facts.Sha256), ("$i", process!.ImagePath), ("$d", access.ObjectName)).Count > 0));

        // A later read must not lower an alert that already scored higher.
        var previous = alert is null ? -1 : (int)db.Query(tx, "SELECT priority_score FROM Alert WHERE alert_id=$a",
            r => r.GetInt64(0), ("$a", alert)).Single();
        if (alert is null)
        {
            alert = NewId();
            db.Run(tx, "INSERT INTO Alert VALUES ($a,$t,$s,$tier,'Open',$v)", ("$a", alert),
                ("$t", access.TimeUtc.Iso()), ("$s", result.Score), ("$tier", result.Tier), ("$v", RuleEngine.Version));
        }
        else if (result.Score > previous)
        {
            db.Run(tx, "UPDATE Alert SET priority_score=$s, severity_tier=$tier WHERE alert_id=$a",
                ("$s", result.Score), ("$tier", result.Tier), ("$a", alert));
            db.Run(tx, "DELETE FROM AlertReason WHERE alert_id=$a", ("$a", alert));
        }
        if (result.Score > previous)
            foreach (var hit in result.Reasons)
                db.Run(tx, "INSERT INTO AlertReason VALUES ($id,$a,$rule,$v,$p,$why)", ("$id", NewId()), ("$a", alert),
                    ("$rule", hit.RuleId), ("$v", RuleEngine.Version), ("$p", hit.Points), ("$why", hit.Explanation));

        db.Run(tx, "INSERT INTO EvidenceLink VALUES ($id,$a,$e,$basis,$confidence,$v)", ("$id", NewId()),
            ("$a", alert), ("$e", eventId), ("$basis", instance is null ? "TimeOnly" : "ExactProcess"),
            ("$confidence", instance is null ? "Unknown" : "Confirmed"), ("$v", RuleEngine.Version));
        tx.Commit();
        return alert;
    }

    public void SetHealth(string source, string status, string? info, DateTimeOffset? lastEvent, DateTimeOffset now) =>
        db.Run(null, """
            INSERT INTO CollectorHealth VALUES ($s,$st,$last,$info,$now)
            ON CONFLICT(source) DO UPDATE SET status=$st, failure_info=$info,
            last_event_utc=IFNULL($last,last_event_utc), updated_utc=$now
            """, ("$s", source), ("$st", status), ("$last", lastEvent?.Iso()), ("$info", info), ("$now", now.Iso()));

    public void RemoveHealth(string source) =>
        db.Run(null, "DELETE FROM CollectorHealth WHERE source=$s", ("$s", source));

    public IReadOnlyList<HealthRow> Health() => db.Query(null,
        "SELECT source,status,last_event_utc,failure_info,updated_utc FROM CollectorHealth",
        r => new HealthRow(r.GetString(0), r.GetString(1), r.Text(2), r.Text(3), r.GetString(4)));
}
