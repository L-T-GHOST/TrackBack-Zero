using System.Security.Principal;
using TrackBackZero.Core.Decoys;
using TrackBackZero.Data;

try
{
    switch (args)
    {
        // Run from a NORMAL prompt, so files in the user's folders are written with the user's own rights.
        case ["create-decoys", var manifest]:
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            {
                Console.Error.WriteLine("Run create-decoys from a normal prompt, not as administrator.");
                return 2;
            }
            var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var result = new DecoyManager(new ListRegistry(), profile).Install();
            foreach (var skipped in result.Skipped) Console.WriteLine($"Skipped {skipped}");
            if (result.Created.Count == 0) return 1;
            DecoyManifest.Save(manifest, result.Created);
            foreach (var decoy in result.Created) Console.WriteLine($"Created {decoy.Path}");
            Console.WriteLine($"Profile:  {profile}\nManifest: {Path.GetFullPath(manifest)}");
            return 0;
        }

        // The commands below are run by the elevated scripts.
        case ["register", var manifest, var profile, var database]:
        {
            var records = DecoyManifest.Load(manifest, profile);
            using var db = EvidenceDatabase.Open(database);
            var registry = new DecoyRegistry(db);
            foreach (var record in records)
            {
                registry.Add(record);
                Console.WriteLine(record.Path);   // the only output: the script reads these paths
            }
            return 0;
        }

        case ["verify", var database]:
        {
            using var db = EvidenceDatabase.Open(database);
            var checks = new DecoyManager(new DecoyRegistry(db), "").Verify();
            foreach (var check in checks) Console.WriteLine($"{check.Status}: {check.Decoy.Path}");
            return checks.Count > 0 && checks.All(c => c.Status == DecoyStatus.Active) ? 0 : 1;
        }

        case ["remove-decoys", var database]:
        {
            using var db = EvidenceDatabase.Open(database);
            var registry = new DecoyRegistry(db);
            var manager = new DecoyManager(registry, "");
            foreach (var decoy in registry.All().Where(r => r.Status != DecoyStatus.Removed))
                Console.WriteLine(manager.Remove(decoy.DecoyId)
                    ? $"Removed {decoy.Path}" : $"KEPT (file was changed) {decoy.Path}");
            return 0;
        }

        default:
            Console.Error.WriteLine(
                "Usage: create-decoys <manifest> | register <manifest> <profile> <db> | verify <db> | remove-decoys <db>");
            return 2;
    }
}
catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException
    or InvalidOperationException or System.Data.Common.DbException)
{
    Console.Error.WriteLine($"Error: {ex.Message}");
    return 2;
}

internal sealed class ListRegistry : IDecoyRegistry
{
    private readonly List<DecoyRecord> _items = [];
    public IReadOnlyList<DecoyRecord> All() => _items.ToList();
    public void Add(DecoyRecord record) => _items.Add(record);
    public void SetStatus(string decoyId, DecoyStatus status) => throw new InvalidOperationException("Not stored.");
}
