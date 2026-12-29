using System.Security.Cryptography;
using System.Text;

namespace TrackBackZero.Core.Decoys;

public enum DecoyStatus { Active, Missing, Modified, Removed }

public sealed record DecoyRecord(
    string DecoyId, string Path, DecoyFormat Format, string ExpectedSha256,
    string? FileIdentity, DecoyStatus Status, DateTimeOffset CreatedUtc);

public interface IDecoyRegistry
{
    IReadOnlyList<DecoyRecord> All();
    void Add(DecoyRecord record);
    void SetStatus(string decoyId, DecoyStatus status);
}

public sealed record InstallResult(IReadOnlyList<DecoyRecord> Created, IReadOnlyList<string> Skipped);
public sealed record DecoyCheck(DecoyRecord Decoy, DecoyStatus Status, string? FoundAt);

/// <summary>
/// Creates, checks and removes decoys. Never overwrites or silently recreates a file.
/// Note for the collector: hashing a decoy raises 4663 for this process, which it must ignore.
/// </summary>
public sealed class DecoyManager(IDecoyRegistry registry, string profileRoot, TimeProvider? clock = null)
{
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    public InstallResult Install()
    {
        var created = new List<DecoyRecord>();
        var skipped = new List<string>();
        var known = registry.All();

        foreach (var group in DecoyPlacement.Curated.GroupBy(s => s.Folder))
        {
            var paths = group.Select(s => (Spec: s, Path: DecoyPlacement.Resolve(profileRoot, s))).ToList();
            var folder = Path.GetDirectoryName(paths[0].Path)!;
            var ours = known.Any(r => string.Equals(Path.GetDirectoryName(r.Path), folder, StringComparison.OrdinalIgnoreCase));
            if (Directory.Exists(folder) && !ours)
            {
                skipped.Add($"{folder}: folder already exists and is not owned by TrackBack Zero.");
                continue;
            }

            foreach (var (spec, path) in paths)
            {
                if (known.Any(r => r.Status != DecoyStatus.Removed
                        && string.Equals(r.Path, path, StringComparison.OrdinalIgnoreCase)))
                {
                    skipped.Add($"{path}: already registered.");
                    continue;
                }
                if (File.Exists(path))
                {
                    skipped.Add($"{path}: a file already exists.");
                    continue;
                }

                Directory.CreateDirectory(folder);
                var bytes = Encoding.UTF8.GetBytes(DecoyGenerator.Generate(spec.Format));
                using (var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    stream.Write(bytes);

                var record = new DecoyRecord(Guid.NewGuid().ToString("N"), path, spec.Format,
                    Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(),
                    null, DecoyStatus.Active, _clock.GetUtcNow());
                try { registry.Add(record); }
                catch
                {
                    File.Delete(path);   // an unregistered decoy must not be left behind
                    throw;
                }
                DoNotIndex(path);
                DoNotIndex(folder);
                created.Add(record);
            }
        }
        return new InstallResult(created, skipped);
    }

    public IReadOnlyList<DecoyCheck> Verify()
    {
        var all = registry.All().Where(r => r.Status != DecoyStatus.Removed).ToList();
        var results = new List<DecoyCheck>();
        foreach (var decoy in all)
        {
            DecoyStatus status;
            string? foundAt = null;
            if (File.Exists(decoy.Path))
                status = Hash(decoy.Path) == decoy.ExpectedSha256 ? DecoyStatus.Active : DecoyStatus.Modified;
            else
            {
                status = DecoyStatus.Missing;
                foundAt = all.Select(r => Path.GetDirectoryName(r.Path)!).Distinct()
                    .SelectMany(FilesIn)
                    .FirstOrDefault(f => Hash(f) == decoy.ExpectedSha256);
            }
            if (status != decoy.Status) registry.SetStatus(decoy.DecoyId, status);
            results.Add(new DecoyCheck(decoy with { Status = status }, status, foundAt));
        }
        return results;
    }

    /// <summary>Deletes only the exact registered file. Returns false if something else is at that path.</summary>
    public bool Remove(string decoyId)
    {
        var decoy = registry.All().Single(r => r.DecoyId == decoyId);
        if (File.Exists(decoy.Path))
        {
            if (Hash(decoy.Path) != decoy.ExpectedSha256)
            {
                registry.SetStatus(decoyId, DecoyStatus.Modified);
                return false;
            }
            File.Delete(decoy.Path);
        }
        registry.SetStatus(decoyId, DecoyStatus.Removed);
        var folder = Path.GetDirectoryName(decoy.Path)!;
        if (Directory.Exists(folder) && !Directory.EnumerateFileSystemEntries(folder).Any()) Directory.Delete(folder);
        return true;
    }

    internal static string? Hash(string path)
    {
        try
        {
            using var stream = File.OpenRead(path);
            return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    // The service account may not be allowed to list a folder; that must not stop verification.
    private static string[] FilesIn(string folder)
    {
        try { return Directory.GetFiles(folder); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return []; }
    }

    private static void DoNotIndex(string path)
    {
        try { File.SetAttributes(path, File.GetAttributes(path) | FileAttributes.NotContentIndexed); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { }
    }
}
