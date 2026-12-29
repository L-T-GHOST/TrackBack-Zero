using System.Data.Common;
using TrackBackZero.Core.Ipc;

namespace TrackBackZero.Data;

/// <summary>"Expected" feedback: visible, scoped to hash + path + decoy, reversible, evidence kept.</summary>
public sealed class AllowlistRecords(DbConnection db)
{
    /// <returns>How many scoped exceptions were stored.</returns>
    public int MarkBenign(string alertId, bool remember, string actor, DateTimeOffset now)
    {
        using var tx = db.BeginTransaction();
        var action = Guid.NewGuid().ToString("N");
        if (db.Run(tx, "UPDATE Alert SET status='Benign' WHERE alert_id=$a AND status='Open'", ("$a", alertId)) != 1)
            throw new IpcException("ERR_INVALID_PAYLOAD", "That alert is not open.");
        Audit(tx, action, alertId, "MarkBenign", actor, now);

        var added = 0;
        if (remember)
        {
            var scopes = db.Query(tx, """
                SELECT DISTINCT p.sha256, p.image_path, d.path
                FROM EvidenceLink l JOIN TelemetryEvent e ON e.event_id=l.event_id
                JOIN ProcessInstance p ON p.process_instance_id=e.process_instance_id
                JOIN Decoy d ON d.decoy_id=e.decoy_id
                WHERE l.alert_id=$a AND p.sha256 IS NOT NULL AND p.image_path IS NOT NULL
                """, r => (Sha: r.GetString(0), Image: r.GetString(1), Decoy: r.GetString(2)), ("$a", alertId));
            // Without a hash an exception would trust a file name, so nothing is remembered.
            if (scopes.Count == 0)
                throw new IpcException("ERR_PROCESS_UNRESOLVED", "This program could not be verified, so it cannot be remembered.");
            foreach (var s in scopes)
                added += db.Run(tx, "INSERT INTO AllowEntry VALUES ($id,$s,$i,$d,$act,$t,NULL)",
                    ("$id", Guid.NewGuid().ToString("N")), ("$s", s.Sha), ("$i", s.Image), ("$d", s.Decoy),
                    ("$act", action), ("$t", now.Iso()));
        }
        tx.Commit();
        return added;
    }

    /// <summary>Reopens the alert and revokes the exceptions it created.</summary>
    public void Undo(string alertId, string actor, DateTimeOffset now)
    {
        using var tx = db.BeginTransaction();
        if (db.Run(tx, "UPDATE Alert SET status='Open' WHERE alert_id=$a AND status='Benign'", ("$a", alertId)) != 1)
            throw new IpcException("ERR_INVALID_PAYLOAD", "That alert is not marked as expected.");
        db.Run(tx, """
            UPDATE AllowEntry SET revoked_utc=$t WHERE revoked_utc IS NULL
            AND action_id IN (SELECT action_id FROM UserAction WHERE alert_id=$a)
            """, ("$t", now.Iso()), ("$a", alertId));
        Audit(tx, Guid.NewGuid().ToString("N"), alertId, "RevokeAllow", actor, now);
        tx.Commit();
    }

    public void Revoke(string entryId, string actor, DateTimeOffset now)
    {
        using var tx = db.BeginTransaction();
        if (db.Run(tx, "UPDATE AllowEntry SET revoked_utc=$t WHERE entry_id=$e AND revoked_utc IS NULL",
                ("$t", now.Iso()), ("$e", entryId)) != 1)
            throw new IpcException("ERR_INVALID_PAYLOAD", "That exception is not active.");
        Audit(tx, Guid.NewGuid().ToString("N"), null, "RevokeAllow", actor, now);
        tx.Commit();
    }

    /// <summary>Audit entry for a user action that changes no alert: Export, Pause or Resume.</summary>
    public void Record(string type, string? alertId, string actor, DateTimeOffset now)
    {
        using var tx = db.BeginTransaction();
        Audit(tx, Guid.NewGuid().ToString("N"), alertId, type, actor, now);
        tx.Commit();
    }

    public AllowList List() => new(db.Query(null,
        "SELECT entry_id,image_path,decoy_path,sha256,created_utc,revoked_utc FROM AllowEntry ORDER BY created_utc DESC LIMIT 200",
        r => new AllowView(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.Text(5))));

    private void Audit(DbTransaction tx, string id, string? alertId, string type, string actor, DateTimeOffset now) =>
        db.Run(tx, "INSERT INTO UserAction VALUES ($id,$a,$type,$t,$id,$actor)",
            ("$id", id), ("$a", alertId), ("$type", type), ("$t", now.Iso()), ("$actor", actor));
}
