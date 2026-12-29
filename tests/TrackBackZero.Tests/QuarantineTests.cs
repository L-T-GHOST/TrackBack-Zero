using System.Security.Cryptography;
using TrackBackZero.Core.Ipc;
using TrackBackZero.Core.Response;

namespace TrackBackZero.Tests;

public class QuarantineTests
{
    private sealed class Records(QuarantineTarget target) : IQuarantineRecords
    {
        public QuarantineRecord? Item;
        public QuarantineTarget? Target(string alertId) => target;
        public void Begin(string itemId, string alertId, string? p, string type, string actionId, string actor,
            string original, string stored, string sha, DateTimeOffset now) => Item = new(itemId, original, stored, sha, "Pending");
        public void SetStatus(string itemId, string status, string? approval, DateTimeOffset now) => Item = Item! with { Status = status };
        public QuarantineRecord? Find(string itemId) => Item;
        public void RecordRestore(string actionId, string actor, DateTimeOffset now) { }
        public IReadOnlyList<QuarantineRecord> Pending() => Item is { Status: "Pending" } ? [Item] : [];
    }

    private static string Code(Action action)
    {
        try { action(); return "ok"; }
        catch (IpcException ex) { return ex.Code; }
    }

    [Fact]
    public void Move_needs_a_token_keeps_the_hash_and_never_overwrites()
    {
        var root = Directory.CreateTempSubdirectory("tbz").FullName;
        try
        {
            var profile = Path.Combine(root, "user");
            Directory.CreateDirectory(profile);
            var exe = Path.Combine(profile, "tool.exe");
            File.WriteAllText(exe, "harmless test content");
            var now = DateTimeOffset.UtcNow;
            var records = new Records(new(exe, null, null, "test"));
            var service = new QuarantineService(records, Path.Combine(root, "q"), profile, [], _ => true, a => a(), () => now);

            Assert.Equal("ERR_REQUEST_REPLAYED", Code(() => service.ConfirmQuarantine(new string('A', 64), "u")));
            var late = service.PrepareQuarantine("x").Token;
            now = now.AddMinutes(3);
            Assert.Equal("ERR_REQUEST_REPLAYED", Code(() => service.ConfirmQuarantine(late, "u")));
            Assert.True(File.Exists(exe));

            var changed = service.PrepareQuarantine("x").Token;
            File.AppendAllText(exe, "!");
            Assert.Equal("ERR_FILE_CHANGED", Code(() => service.ConfirmQuarantine(changed, "u")));
            Assert.True(File.Exists(exe));

            var preview = service.PrepareQuarantine("x");
            var item = service.ConfirmQuarantine(preview.Token, "u");
            Assert.False(File.Exists(exe));
            Assert.Equal("Quarantined", records.Item!.Status);
            Assert.Equal("ERR_REQUEST_REPLAYED", Code(() => service.ConfirmQuarantine(preview.Token, "u")));

            File.WriteAllText(exe, "someone else's file");
            Assert.Equal("ERR_RESTORE_CONFLICT", Code(() => service.PrepareRestore(item, false)));
            var restore = service.PrepareRestore(item, true);
            service.ConfirmRestore(restore.Token, "u");
            Assert.Equal(preview.Sha256, Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(restore.Path))).ToLowerInvariant());
            Assert.Equal("someone else's file", File.ReadAllText(exe));
        }
        finally { Directory.Delete(root, true); }
    }

    [Fact]
    public void An_interrupted_move_is_settled_without_touching_files()
    {
        var stored = Path.Combine(Path.GetTempPath(), "tbz-" + Guid.NewGuid());
        File.WriteAllText(stored, "partial");
        var records = new Records(new(null, null, null, "x")) { Item = new("i", "o", stored, new string('a', 64), "Pending") };
        var service = new QuarantineService(records, "q", null, [], _ => true, a => a(), () => DateTimeOffset.UtcNow);
        Assert.Equal(1, service.Recover());
        Assert.Equal("Failed", records.Item!.Status);
        Assert.True(File.Exists(stored));
        records.Item = records.Item with { Status = "Pending",
            Sha256 = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(stored))).ToLowerInvariant() };
        service.Recover();
        Assert.Equal("Quarantined", records.Item!.Status);
        records.Item = records.Item with { Status = "Pending", OriginalPath = stored };   // program still there
        service.Recover();
        Assert.Equal("Failed", records.Item!.Status);
        File.Delete(stored);
    }

    [Fact]
    public void Only_programs_in_the_user_folder_are_eligible()
    {
        var root = Path.Combine(Path.GetTempPath(), "tbz-none");
        string? Refusal(string path) => QuarantineEligibility.Refusal(path, root, [Path.Combine(root, "app")], _ => true);
        Assert.True(Refusal(Path.Combine(root, "a.txt"))!.Contains(".exe"));
        Assert.True(Refusal(Path.Combine(Path.GetTempPath(), "a.exe"))!.Contains("your own"));
        Assert.True(Refusal(Path.Combine(root, "app", "a.exe"))!.Contains("protected"));
        Assert.True(Refusal(Path.Combine(root, "x", "..", "a.exe"))!.Contains("plain"));
        Assert.True(Refusal(Path.Combine(root, "a.exe"))!.Contains("no longer"));
    }
}
