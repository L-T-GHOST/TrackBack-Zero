using System.Data.Common;
using TrackBackZero.Core.Ipc;
using TrackBackZero.Core.Response;

namespace TrackBackZero.Data;

public sealed class QuarantineRecords(DbConnection db) : IQuarantineRecords
{
    public QuarantineTarget? Target(string alertId) => db.Query(null, """
        SELECT p.image_path, p.sha256, p.process_instance_id, a.severity_tier, p.signer_status, p.publisher
        FROM Alert a JOIN EvidenceLink l ON l.alert_id=a.alert_id JOIN TelemetryEvent e ON e.event_id=l.event_id
        LEFT JOIN ProcessInstance p ON p.process_instance_id=e.process_instance_id
        WHERE a.alert_id=$a LIMIT 1
        """,
        r => new QuarantineTarget(r.Text(0), r.Text(1), r.Text(2), $"It read a decoy file (alert tier {r.GetString(3)}).",
            r.Text(4), r.Text(5)),
        ("$a", alertId)).FirstOrDefault();

    public void Begin(string itemId, string alertId, string? processInstanceId, string actionType, string actionId,
        string actor, string originalPath, string quarantinePath, string sha256, DateTimeOffset now)
    {
        using var tx = db.BeginTransaction();
        db.Run(tx, "INSERT INTO UserAction VALUES ($id,$a,$type,$t,$id,$actor)", ("$id", actionId), ("$a", alertId),
            ("$type", actionType), ("$t", now.Iso()), ("$actor", actor));
        db.Run(tx, "INSERT INTO QuarantineItem VALUES ($i,$p,$ap,$o,$q,$sha,'Pending',$t,$t)", ("$i", itemId),
            ("$p", processInstanceId), ("$ap", actionId), ("$o", originalPath), ("$q", quarantinePath),
            ("$sha", sha256), ("$t", now.Iso()));
        tx.Commit();
    }

    public void SetStatus(string itemId, string status, string? approvalId, DateTimeOffset now) => db.Run(null, """
        UPDATE QuarantineItem SET status=$s, approval_action_id=IFNULL($ap,approval_action_id), updated_utc=$t WHERE item_id=$i
        """, ("$s", status), ("$ap", approvalId), ("$t", now.Iso()), ("$i", itemId));

    public QuarantineRecord? Find(string itemId) => db.Query(null,
        "SELECT item_id,original_path,quarantine_path,sha256,status FROM QuarantineItem WHERE item_id=$i",
        r => new QuarantineRecord(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4)),
        ("$i", itemId)).FirstOrDefault();

    public IReadOnlyList<QuarantineRecord> Pending() => db.Query(null,
        "SELECT item_id,original_path,quarantine_path,sha256,status FROM QuarantineItem WHERE status='Pending'",
        r => new QuarantineRecord(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4)));

    public void RecordRestore(string actionId, string actor, DateTimeOffset now) => db.Run(null,
        "INSERT INTO UserAction VALUES ($id,NULL,'Restore',$t,$id,$actor)",
        ("$id", actionId), ("$t", now.Iso()), ("$actor", actor));

    public QuarantineList List() => new(db.Query(null,
        "SELECT item_id,original_path,sha256,status,updated_utc FROM QuarantineItem ORDER BY created_utc DESC LIMIT 200",
        r => new QuarantineView(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4))));
}
