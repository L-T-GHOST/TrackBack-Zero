using System.Text.Json;

namespace TrackBackZero.Core.Decoys;

/// <summary>
/// Hand-over file between the unelevated step that creates decoys and the elevated step that registers them.
/// The file is user-writable, so the elevated side treats every field as untrusted.
/// </summary>
public static class DecoyManifest
{
    private const int MaxBytes = 64 * 1024;

    public static void Save(string file, IEnumerable<DecoyRecord> records) =>
        File.WriteAllText(file, JsonSerializer.Serialize(records.ToList()));

    public static IReadOnlyList<DecoyRecord> Load(string file, string profileRoot)
    {
        if (new FileInfo(file).Length > MaxBytes) throw new InvalidDataException("Manifest is too large.");
        List<DecoyRecord>? entries;
        try { entries = JsonSerializer.Deserialize<List<DecoyRecord>>(File.ReadAllText(file)); }
        catch (JsonException) { throw new InvalidDataException("Manifest is not valid."); }
        if (entries is null || entries.Count == 0 || entries.Count > DecoyPlacement.Curated.Count)
            throw new InvalidDataException("Manifest has no decoys or too many.");

        var allowed = DecoyPlacement.Curated.ToDictionary(
            s => DecoyPlacement.Resolve(profileRoot, s), s => s.Format, StringComparer.OrdinalIgnoreCase);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new List<DecoyRecord>();
        foreach (var entry in entries)
        {
            // Only the curated paths are accepted, each once. Nothing else can be audited or later deleted.
            if (entry?.Path is null || !allowed.TryGetValue(entry.Path, out var format) || entry.Format != format
                || !seen.Add(entry.Path) || !Guid.TryParseExact(entry.DecoyId, "N", out _))
                throw new InvalidDataException("Manifest entry is not an expected decoy.");
            if (!File.Exists(entry.Path) || DecoyManager.Hash(entry.Path) != entry.ExpectedSha256)
                throw new InvalidDataException("A decoy file is missing or does not match the manifest.");
            result.Add(entry with { Status = DecoyStatus.Active, FileIdentity = null });
        }
        return result;
    }
}
