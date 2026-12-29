using System.Data.Common;
using TrackBackZero.Core.Ipc;

namespace TrackBackZero.Data;

/// <summary>
/// DATA_RETENTION_POLICY. One transaction per run. Unresolved quarantine records, active exceptions and
/// quarantined files are never removed here.
/// </summary>
public sealed class Retention(DbConnection db)
{
    // $alerts and $events are cut-off times. $only limits a manual deletion to one alert ('' = all old ones).
    private static readonly string[] Statements =
    [
        "CREATE TEMP TABLE IF NOT EXISTS Expired (alert_id TEXT PRIMARY KEY)",
        "DELETE FROM Expired",
        """
        INSERT INTO Expired SELECT a.alert_id FROM Alert a
        WHERE ($only='' OR a.alert_id=$only)
          AND NOT EXISTS (SELECT 1 FROM EvidenceLink l JOIN TelemetryEvent e ON e.event_id=l.event_id
                          WHERE l.alert_id=a.alert_id AND e.event_utc >= $alerts)
          AND NOT EXISTS (SELECT 1 FROM EvidenceLink l JOIN TelemetryEvent e ON e.event_id=l.event_id
                          JOIN QuarantineItem q ON q.process_instance_id=e.process_instance_id
                          WHERE l.alert_id=a.alert_id AND q.status IN ('Proposed','Pending','Quarantined'))
        """,
        "UPDATE UserAction SET alert_id=NULL WHERE alert_id IN (SELECT alert_id FROM Expired)",
        "DELETE FROM AlertReason WHERE alert_id IN (SELECT alert_id FROM Expired)",
        "DELETE FROM EvidenceLink WHERE alert_id IN (SELECT alert_id FROM Expired)",
        "DELETE FROM Alert WHERE alert_id IN (SELECT alert_id FROM Expired)",
        "DELETE FROM TelemetryEvent WHERE event_id NOT IN (SELECT event_id FROM EvidenceLink)",
        "UPDATE TelemetryEvent SET raw_reference=NULL, access_mask=NULL, detail=NULL WHERE event_utc < $events",
        "DELETE FROM QuarantineItem WHERE status IN ('Restored','Failed') AND updated_utc < $alerts",
        "DELETE FROM AllowEntry WHERE revoked_utc < $alerts",
        """
        DELETE FROM UserAction WHERE action_utc < $alerts AND alert_id IS NULL
          AND action_id NOT IN (SELECT approval_action_id FROM QuarantineItem WHERE approval_action_id IS NOT NULL)
          AND action_id NOT IN (SELECT action_id FROM AllowEntry)
        """,
        """
        DELETE FROM ProcessInstance
        WHERE process_instance_id NOT IN (SELECT process_instance_id FROM TelemetryEvent WHERE process_instance_id IS NOT NULL)
          AND process_instance_id NOT IN (SELECT process_instance_id FROM QuarantineItem WHERE process_instance_id IS NOT NULL)
        """,
        "DELETE FROM Decoy WHERE status='Removed' AND decoy_id NOT IN (SELECT decoy_id FROM TelemetryEvent WHERE decoy_id IS NOT NULL)",
    ];

    public void Purge(DateTimeOffset now, int eventDays, int alertDays) =>
        Run(now.AddDays(-alertDays), now.AddDays(-eventDays), "");

    /// <summary>User-requested deletion of every alert that has no unresolved quarantine item.</summary>
    public void Clear(DateTimeOffset now) => Run(now.AddYears(1), now.AddDays(-36500), "");

    public void Delete(string alertId, DateTimeOffset now)
    {
        Run(now.AddYears(1), now.AddDays(-36500), alertId);
        if (db.Query(null, "SELECT 1 FROM Alert WHERE alert_id=$a", r => 1, ("$a", alertId)).Count > 0)
            throw new IpcException("ERR_FILE_NOT_ELIGIBLE", "Restore the quarantined program before deleting this alert.");
    }

    private void Run(DateTimeOffset alerts, DateTimeOffset events, string only)
    {
        db.Run(null, "PRAGMA secure_delete=ON");     // removed rows are overwritten in the file
        using var tx = db.BeginTransaction();
        foreach (var sql in Statements)
            db.Run(tx, sql, ("$alerts", alerts.Iso()), ("$events", events.Iso()), ("$only", only));
        tx.Commit();
    }
}
