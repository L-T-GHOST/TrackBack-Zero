using TrackBackZero.Core.Configuration;
using TrackBackZero.Core.Decoys;
using TrackBackZero.Core.Diagnostics;

namespace TrackBackZero.Tests;

public sealed class MemoryRegistry : IDecoyRegistry
{
    private readonly List<DecoyRecord> _items = [];
    public IReadOnlyList<DecoyRecord> All() => _items.ToList();
    public void Add(DecoyRecord record) => _items.Add(record);
    public void SetStatus(string id, DecoyStatus status)
    {
        var i = _items.FindIndex(r => r.DecoyId == id);
        _items[i] = _items[i] with { Status = status };
    }
}

public class CoreTests
{
    private static string TempDir() => Directory.CreateTempSubdirectory("tbz-").FullName;

    [Fact]
    public void Every_format_is_synthetic()
    {
        foreach (var format in Enum.GetValues<DecoyFormat>())
        {
            var text = DecoyGenerator.Generate(format);
            Assert.True(text.Contains("Dummy-"));
            Assert.True(text.Contains("example.invalid"));
        }
    }

    [Fact]
    public void Install_creates_registered_decoys_once()
    {
        var home = TempDir();
        var manager = new DecoyManager(new MemoryRegistry(), home);
        Assert.Equal(DecoyPlacement.Curated.Count, manager.Install().Created.Count);
        Assert.Equal(0, manager.Install().Created.Count);
        Assert.True(manager.Verify().All(c => c.Status == DecoyStatus.Active));
        Directory.Delete(home, true);
    }

    [Fact]
    public void Existing_folder_is_left_alone()
    {
        var home = TempDir();
        Directory.CreateDirectory(Path.Combine(home, "Project Config"));
        var result = new DecoyManager(new MemoryRegistry(), home).Install();
        Assert.Equal(3, result.Created.Count);
        Assert.Equal(0, Directory.GetFiles(Path.Combine(home, "Project Config")).Length);
        Directory.Delete(home, true);
    }

    [Fact]
    public void Drift_is_reported_and_replacements_are_kept()
    {
        var home = TempDir();
        var manager = new DecoyManager(new MemoryRegistry(), home);
        var created = manager.Install().Created;
        var (changed, moved) = (created[0], created[1]);
        File.WriteAllText(changed.Path, "someone else's file");
        var newPlace = moved.Path + ".moved";
        File.Move(moved.Path, newPlace);

        var checks = manager.Verify();
        Assert.Equal(DecoyStatus.Modified, checks.Single(c => c.Decoy.DecoyId == changed.DecoyId).Status);
        var missing = checks.Single(c => c.Decoy.DecoyId == moved.DecoyId);
        Assert.Equal(DecoyStatus.Missing, missing.Status);
        Assert.Equal(newPlace, missing.FoundAt);

        Assert.False(manager.Remove(changed.DecoyId));
        Assert.True(File.Exists(changed.Path));
        manager.Install();
        Assert.False(File.Exists(moved.Path));
        Directory.Delete(home, true);
    }

    [Fact]
    public void Placement_rejects_credential_locations_and_escapes()
    {
        var home = TempDir();
        foreach (var folder in new[] { ".ssh", "AppData", "OneDrive - Personal", "..", "../other" })
        {
            Assert.Throws<InvalidOperationException>(() =>
            {
                DecoyPlacement.Resolve(home, new DecoySpec(folder, "x.txt", DecoyFormat.Txt));
            });
        }
        Directory.Delete(home, true);
    }

    [Fact]
    public void Bad_configuration_falls_back_to_safe_defaults()
    {
        var file = Path.Combine(TempDir(), "config.json");
        foreach (var bad in new[] { "nope", "{\"Unknown\":1}", "{\"EventRetentionDays\":0}" })
        {
            File.WriteAllText(file, bad);
            var (config, error) = AppConfig.Load(file);
            Assert.True(error is not null);
            Assert.Equal(30, config.EventRetentionDays);
            Assert.False(config.CommandLineCaptureEnabled);
        }
    }

    [Fact]
    public void Log_redacts_secrets_and_profile_paths()
    {
        var folder = TempDir();
        var log = new StructuredLog(folder, @"C:\Users\jordan");
        log.Write(LogLevel.Info, "T1", @"read C:\Users\jordan\file",
            new Dictionary<string, string?> { ["password"] = "hunter2" });
        var text = File.ReadAllText(Directory.GetFiles(folder).Single());
        Assert.False(text.Contains("hunter2"));
        Assert.False(text.Contains("jordan"));
    }
}
