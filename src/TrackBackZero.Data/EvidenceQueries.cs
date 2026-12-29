using System.Data.Common;
using TrackBackZero.Core.Ipc;

namespace TrackBackZero.Data;

/// <summary>Read-only views for the UI. Result sizes are bounded to stay within the IPC limit.</summary>
public sealed class EvidenceQueries(DbConnection db)
{
    private const string Summary = """
        SELECT a.alert_id, a.created_utc, a.priority_score, a.severity_tier, a.status, p.image_path, d.path
        FROM Alert a
        JOIN EvidenceLink l ON l.link_id=(SELECT x.link_id FROM EvidenceLink x
            JOIN TelemetryEvent y ON y.event_id=x.event_id
            WHERE x.alert_id=a.alert_id ORDER BY y.event_type<>'DecoyRead', y.event_utc LIMIT 1)
        JOIN TelemetryEvent e ON e.event_id=l.event_id
        LEFT JOIN ProcessInstance p ON p.process_instance_id=e.process_instance_id
        LEFT JOIN Decoy d ON d.decoy_id=e.decoy_id
        """;

    private static AlertSummary Read(DbDataReader r) => new(r.GetString(0), r.GetString(1), (int)r.GetInt64(2),
        r.GetString(3), r.GetString(4), r.Text(5), r.Text(6));

    public DashboardView Dashboard()
    {
        var tiers = db.Query(null, "SELECT severity_tier, COUNT(*) FROM Alert WHERE status='Open' GROUP BY severity_tier",
            r => (Tier: r.GetString(0), Count: (int)r.GetInt64(1))).ToDictionary(x => x.Tier, x => x.Count);
        var last = db.Query(null, "SELECT MAX(event_utc) FROM TelemetryEvent", r => r.Text(0)).FirstOrDefault();
        var recent = db.Query(null, Summary + " ORDER BY a.created_utc DESC LIMIT 100", Read);
        return new DashboardView(tiers.Values.Sum(), tiers, last, recent);
    }

    public AlertDetail? Alert(string alertId)
    {
        var alert = db.Query(null, Summary + " WHERE a.alert_id=$a", Read, ("$a", alertId)).FirstOrDefault();
        if (alert is null) return null;
        var reasons = db.Query(null,
            "SELECT rule_id, contribution, explanation FROM AlertReason WHERE alert_id=$a ORDER BY rule_id",
            r => new ReasonView(r.GetString(0), (int)r.GetInt64(1), r.GetString(2)), ("$a", alertId));
        var events = db.Query(null, """
            SELECT e.event_utc, e.event_type, e.source, d.path, e.pid, p.image_path, p.start_utc, p.parent_pid,
                   p.sha256, p.signer_status, l.link_basis, l.confidence, p.publisher, e.detail
            FROM EvidenceLink l JOIN TelemetryEvent e ON e.event_id=l.event_id
            LEFT JOIN ProcessInstance p ON p.process_instance_id=e.process_instance_id
            LEFT JOIN Decoy d ON d.decoy_id=e.decoy_id
            WHERE l.alert_id=$a ORDER BY e.event_utc LIMIT 200
            """,
            r => new EventView(r.GetString(0), r.GetString(1), r.GetString(2), r.Text(3),
                r.IsDBNull(4) ? null : r.GetInt64(4), r.Text(5), r.Text(6), r.IsDBNull(7) ? null : r.GetInt64(7),
                r.Text(8), r.Text(9), r.GetString(10), r.GetString(11), r.Text(12), r.Text(13)),
            ("$a", alertId));
        return new AlertDetail(alert, reasons, events, []);    // origin is added by the service
    }

    public DecoyList Decoys() => new(db.Query(null,
        "SELECT path, format, status, created_utc FROM Decoy WHERE status<>'Removed' ORDER BY path",
        r => new DecoyView(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3))));
}
