using System.Data.Common;
using System.Globalization;
using TrackBackZero.Core.Events;
using TrackBackZero.Core.Rules;

namespace TrackBackZero.Data;

/// <summary>Attaches Sysmon records to the open alert of one process instance.</summary>
public sealed class Enrichment(DbConnection db)
{
    private const int PerAlert = 100;

    /// <returns>The processes that have an open alert, newest first, to match new records against.</returns>
    public IReadOnlyList<ProcessInfo> AlertedProcesses() => db.Query(null, """
        SELECT DISTINCT p.pid, p.start_utc, p.parent_pid, p.image_path
        FROM Alert a JOIN EvidenceLink l ON l.alert_id=a.alert_id JOIN TelemetryEvent e ON e.event_id=l.event_id
        JOIN ProcessInstance p ON p.process_instance_id=e.process_instance_id
        WHERE a.status='Open' AND p.start_utc IS NOT NULL ORDER BY p.start_utc DESC LIMIT 50
        """,
        r => new ProcessInfo((ulong)r.GetInt64(0),
            DateTimeOffset.Parse(r.GetString(1), CultureInfo.InvariantCulture),
            r.IsDBNull(2) ? null : (ulong)r.GetInt64(2), r.Text(3)));

    public void Attach(ProcessInfo process, IEnumerable<Related> related)
    {
        using var tx = db.BeginTransaction();
        var alert = db.Query(tx, """
            SELECT a.alert_id, a.priority_score FROM Alert a JOIN EvidenceLink l ON l.alert_id=a.alert_id
            JOIN TelemetryEvent e ON e.event_id=l.event_id
            WHERE a.status='Open' AND e.process_instance_id=$i LIMIT 1
            """, r => (Id: r.GetString(0), Score: (int)r.GetInt64(1)), ("$i", process.InstanceId)).FirstOrDefault();
        if (alert.Id is null) return;

        var count = db.Query(tx, "SELECT COUNT(*) FROM EvidenceLink WHERE alert_id=$a",
            r => r.GetInt64(0), ("$a", alert.Id)).Single();
        var network = false;
        foreach (var item in related)
        {
            if (count >= PerAlert) break;
            var e = item.Event;
            var record = e.RecordId.ToString(CultureInfo.InvariantCulture);
            var eventId = Guid.NewGuid().ToString("N");
            if (db.Run(tx, """
                    INSERT OR IGNORE INTO TelemetryEvent (event_id, source, source_event_id, event_utc, event_type,
                        raw_reference, process_instance_id, linkage_status, pid, detail)
                    VALUES ($id,'Sysmon',$r,$t,$type,$raw,$i,'Resolved',$pid,$d)
                    """,
                    ("$id", eventId), ("$r", record), ("$t", e.TimeUtc.Iso()), ("$type", e.Type),
                    ("$raw", $"Sysmon/{e.EventId}/{record}"), ("$i", process.InstanceId), ("$pid", (long)e.Pid),
                    ("$d", e.Detail)) == 0) continue;
            db.Run(tx, "INSERT INTO EvidenceLink VALUES ($id,$a,$e,$basis,$confidence,$v)",
                ("$id", Guid.NewGuid().ToString("N")), ("$a", alert.Id), ("$e", eventId), ("$basis", item.Basis),
                ("$confidence", item.Confidence), ("$v", RuleEngine.Version));
            count++;
            network |= e.Type == "Network";
        }

        if (network && db.Query(tx, "SELECT 1 FROM AlertReason WHERE alert_id=$a AND rule_id='R009'",
                r => 1, ("$a", alert.Id)).Count == 0)
        {
            var score = Math.Min(100, alert.Score + 15);
            db.Run(tx, "UPDATE Alert SET priority_score=$s, severity_tier=$tier WHERE alert_id=$a",
                ("$s", score), ("$tier", RuleEngine.Tier(score)), ("$a", alert.Id));
            db.Run(tx, "INSERT INTO AlertReason VALUES ($id,$a,'R009',$v,15,'The same program made an outbound connection.')",
                ("$id", Guid.NewGuid().ToString("N")), ("$a", alert.Id), ("$v", RuleEngine.Version));
        }
        tx.Commit();
    }
}
