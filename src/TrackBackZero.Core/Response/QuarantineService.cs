using System.Security.Cryptography;
using TrackBackZero.Core.Ipc;

namespace TrackBackZero.Core.Response;

public sealed record QuarantineTarget(string? Path, string? Sha256, string? ProcessInstanceId, string Reason,
    string? Signer = null, string? Publisher = null);
public sealed record QuarantineRecord(string ItemId, string OriginalPath, string QuarantinePath, string Sha256, string Status);

public interface IQuarantineRecords
{
    QuarantineTarget? Target(string alertId);
    /// <summary>Stores the approval and a Pending item together, before any file is touched.</summary>
    void Begin(string itemId, string alertId, string? processInstanceId, string actionType, string actionId,
        string actor, string originalPath, string quarantinePath, string sha256, DateTimeOffset now);
    void SetStatus(string itemId, string status, string? approvalId, DateTimeOffset now);
    QuarantineRecord? Find(string itemId);
    IReadOnlyList<QuarantineRecord> Pending();
    void RecordRestore(string actionId, string actor, DateTimeOffset now);
}

/// <summary>
/// Prepare then confirm. <c>asUser</c> runs file access with the calling user's
/// own rights, so the service can never be used to move a file that user could not move.
/// </summary>
public sealed class QuarantineService(IQuarantineRecords records, string quarantineFolder, string? userProfile,
    IReadOnlyList<string> excluded, Func<string, bool> onLocalNtfsDisk, Action<Action> asUser,
    Func<DateTimeOffset> clock)
{
    private const long MaxBytes = 512L * 1024 * 1024;
    private readonly ConfirmTokens _tokens = new(clock);

    /// <summary>
    /// Settles items left Pending by an interrupted move. "Quarantined" means the
    /// copy is complete and the program is gone from both its path and its temporary name. Nothing is
    /// moved or deleted.
    /// </summary>
    public int Recover()
    {
        var settled = 0;
        foreach (var item in records.Pending())
        {
            var complete = false;
            if (File.Exists(item.QuarantinePath) && !File.Exists(item.OriginalPath)
                && !File.Exists(item.OriginalPath + ".tbz-" + item.ItemId))
            {
                using var copy = File.OpenRead(item.QuarantinePath);
                complete = Hash(copy) == item.Sha256;
            }
            records.SetStatus(item.ItemId, complete ? "Quarantined" : "Failed", null, clock());
            settled++;
        }
        return settled;
    }

    public QuarantinePreview PrepareQuarantine(string alertId)
    {
        var target = records.Target(alertId) ?? throw Invalid("That alert does not exist.");
        Require(target.Path);
        var sha = "";
        asUser(() =>
        {
            using var file = OpenExclusive(target.Path!);
            sha = Hash(file);
        });
        if (target.Sha256 is not null && sha != target.Sha256)
            throw new IpcException("ERR_FILE_CHANGED", "The file has changed since the alert. Investigate it again.");
        var token = _tokens.Issue(new("Quarantine", alertId, target.Path!, "", sha));
        return new QuarantinePreview(token, target.Path!, sha, target.Reason,
            "The program is moved to a protected folder and may stop working. It is not deleted or closed.",
            "You can restore it from the Quarantine tab.",
            $"Signature at the time of the alert: {target.Signer ?? "Unavailable"}; publisher: {target.Publisher ?? "Unavailable"}");
    }

    public string ConfirmQuarantine(string token, string actor)
    {
        var action = _tokens.Take(token, "Quarantine") ?? throw Expired();
        var target = records.Target(action.SubjectId) ?? throw Invalid("That alert does not exist.");
        Require(action.Source);                                   // checked again at execution time
        var itemId = Guid.NewGuid().ToString("N");
        var stored = Path.Combine(quarantineFolder, itemId + ".quarantined");     // never an executable name
        records.Begin(itemId, action.SubjectId, target.ProcessInstanceId, "Approve", token[..32], actor,
            action.Source, stored, action.Sha256, clock());
        try
        {
            var pending = action.Source + ".tbz-" + itemId;
            asUser(() => File.Move(action.Source, pending));      // from here the path cannot be swapped unnoticed
            try
            {
                asUser(() =>
                {
                    using var source = OpenExclusive(pending);
                    if (Hash(source) != action.Sha256)
                        throw new IpcException("ERR_FILE_CHANGED", "The file changed. Nothing was quarantined.");
                });
                Transfer(() => Read(pending), stored, action.Sha256, writeAsUser: false);
                asUser(() => File.Delete(pending));               // only after the copy is verified
            }
            catch
            {
                asUser(() => { if (File.Exists(pending)) File.Move(pending, action.Source); });
                if (File.Exists(stored)) File.Delete(stored);
                throw;
            }
        }
        catch (Exception ex)
        {
            records.SetStatus(itemId, "Failed", null, clock());
            if (ex is IpcException) throw;
            throw new IpcException("ERR_QUARANTINE_FAILED", "The file could not be moved. It was left where it was.");
        }
        records.SetStatus(itemId, "Quarantined", token[..32], clock());
        return itemId;
    }

    public QuarantinePreview PrepareRestore(string itemId, bool newName)
    {
        var item = records.Find(itemId);
        if (item is not { Status: "Quarantined" }) throw Invalid("That item is not in quarantine.");
        var destination = newName
            ? Path.Combine(Path.GetDirectoryName(item.OriginalPath)!,
                Path.GetFileNameWithoutExtension(item.OriginalPath) + ".restored" + Path.GetExtension(item.OriginalPath))
            : item.OriginalPath;
        var exists = false;
        asUser(() => exists = File.Exists(destination) || Directory.Exists(destination));
        if (exists) throw Conflict();
        var token = _tokens.Issue(new("Restore", itemId, item.QuarantinePath, destination, item.Sha256));
        return new QuarantinePreview(token, destination, item.Sha256, "Restore requested",
            "The program is put back and can be started again. Restoring does not mean it is safe.", "");
    }

    public void ConfirmRestore(string token, string actor)
    {
        var action = _tokens.Take(token, "Restore") ?? throw Expired();
        using (var check = File.OpenRead(action.Source))
            if (Hash(check) != action.Sha256)
                throw new IpcException("ERR_FILE_CHANGED", "The quarantined copy has changed. It was not restored.");
        try { Transfer(() => File.OpenRead(action.Source), action.Destination, action.Sha256, writeAsUser: true); }
        catch (IOException)
        {
            var exists = false;
            asUser(() => exists = File.Exists(action.Destination));
            if (exists) throw Conflict();
            throw new IpcException("ERR_QUARANTINE_FAILED", "The file could not be restored. The copy is kept.");
        }
        records.RecordRestore(token[..32], actor, clock());
        records.SetStatus(action.SubjectId, "Restored", null, clock());
        File.Delete(action.Source);
    }

    private void Require(string? path)
    {
        string? refusal = null;
        asUser(() => refusal = QuarantineEligibility.Refusal(path, userProfile, excluded, onLocalNtfsDisk));
        if (refusal is not null) throw new IpcException("ERR_FILE_NOT_ELIGIBLE", refusal);
    }

    private FileStream Read(string path)
    {
        FileStream? stream = null;
        asUser(() => stream = File.OpenRead(path));   // the handle keeps the user's access check
        return stream!;
    }

    /// <summary>Copies to a new file only, then verifies the hash of what was written.</summary>
    private void Transfer(Func<FileStream> open, string destination, string sha256, bool writeAsUser)
    {
        using var source = open();
        FileStream? output = null;
        void Create() => output = new FileStream(destination, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
        if (writeAsUser) asUser(Create);
        else { Directory.CreateDirectory(quarantineFolder); Create(); }
        var good = false;
        try
        {
            source.CopyTo(output!);
            output!.Flush(flushToDisk: true);
            good = Hash(output) == sha256;
        }
        finally
        {
            output!.Dispose();
            if (!good)
            {
                if (writeAsUser) asUser(() => File.Delete(destination));
                else File.Delete(destination);
            }
        }
        if (!good) throw new IpcException("ERR_QUARANTINE_FAILED", "The copy did not match. Nothing was changed.");
    }

    /// <summary>A running or locked program cannot be opened this way. Nothing is ever terminated.</summary>
    private static FileStream OpenExclusive(string path)
    {
        try
        {
            var stream = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            if (stream.Length <= MaxBytes) return stream;
            stream.Dispose();
            throw new IpcException("ERR_FILE_NOT_ELIGIBLE", "The file is too large to quarantine.");
        }
        catch (IOException)
        {
            throw new IpcException("ERR_FILE_LOCKED", "The program is running or in use. Close it yourself, then try again.");
        }
        catch (UnauthorizedAccessException)
        {
            throw new IpcException("ERR_FILE_NOT_ELIGIBLE", "The file is read-only or you may not change it.");
        }
    }

    private static string Hash(FileStream file)
    {
        file.Position = 0;
        var hash = Convert.ToHexString(SHA256.HashData(file)).ToLowerInvariant();
        file.Position = 0;
        return hash;
    }

    private static IpcException Invalid(string message) => new("ERR_INVALID_PAYLOAD", message);
    private static IpcException Expired() => new("ERR_REQUEST_REPLAYED", "The preview expired or was already used. Start again.");
    private static IpcException Conflict() => new("ERR_RESTORE_CONFLICT", "A file is already there. It will not be overwritten.");
}
