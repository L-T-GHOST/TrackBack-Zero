using TrackBackZero.Core.Decoys;

namespace TrackBackZero.Tests;

public class ManifestTests
{
    [Fact]
    public void Accepts_real_decoys_and_rejects_tampering()
    {
        var home = Directory.CreateTempSubdirectory("tbz-m-").FullName;
        var file = Path.Combine(home, "manifest.json");
        var created = new DecoyManager(new MemoryRegistry(), home).Install().Created;

        DecoyManifest.Save(file, created);
        Assert.Equal(created.Count, DecoyManifest.Load(file, home).Count);

        var outside = Path.Combine(home, "important.txt");
        File.WriteAllText(outside, "keep");
        foreach (var bad in new[]
        {
            new[] { created[0] with { Path = outside } },
            new[] { created[0], created[0] },
            new[] { created[0] with { ExpectedSha256 = new string('0', 64) } },
            new[] { created[0] with { DecoyId = "x" } },
        })
        {
            DecoyManifest.Save(file, bad);
            Assert.Throws<InvalidDataException>(() => { DecoyManifest.Load(file, home); });
        }
        Directory.Delete(home, true);
    }
}
