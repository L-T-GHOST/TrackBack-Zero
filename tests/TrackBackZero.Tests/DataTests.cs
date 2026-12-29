using Microsoft.Data.Sqlite;
using TrackBackZero.Core.Decoys;
using TrackBackZero.Data;

namespace TrackBackZero.Tests;

public class DataTests
{
    private static string TempDb() => Path.Combine(Directory.CreateTempSubdirectory("tbz-db-").FullName, "evidence.db");

    [Fact]
    public void Registry_round_trips_and_rejects_duplicate_live_paths()
    {
        using var db = EvidenceDatabase.Open(TempDb());
        var registry = new DecoyRegistry(db);
        var record = new DecoyRecord("a", @"C:\x\a.txt", DecoyFormat.Txt, new string('a', 64), null,
            DecoyStatus.Active, DateTimeOffset.UnixEpoch);
        registry.Add(record);
        Assert.Equal(record, registry.All().Single());
        Assert.Throws<SqliteException>(() => { registry.Add(record with { DecoyId = "b" }); });
    }

    [Fact]
    public void Upgrade_from_the_first_schema_keeps_data()
    {
        var path = TempDb();
        using var db = new SqliteConnection($"Data Source={path};Pooling=False;Foreign Keys=True");
        db.Open();
        Migrator Upgrade(IReadOnlyList<Migration> steps) => new(db, steps,
            file => EvidenceDatabase.Backup(db, file), _ => { }, _ => { });
        Upgrade([Migrator.All[0]]).Migrate(path + ".bak");
        using var command = db.CreateCommand();
        command.CommandText = "INSERT INTO Alert VALUES ('a','t',20,'Low','Open',1)";
        command.ExecuteNonQuery();
        Upgrade(Migrator.All).Migrate(path + ".bak");
        Assert.Equal(Migrator.All.Count, Upgrade(Migrator.All).CurrentVersion());
        command.CommandText = "SELECT COUNT(*) FROM Alert";
        Assert.Equal(1L, (long)command.ExecuteScalar()!);
        Assert.True(File.Exists(path + ".bak"));
    }

    [Fact]
    public void Failed_migration_keeps_existing_data()
    {
        var path = TempDb();
        using var db = EvidenceDatabase.Open(path);
        var broken = new[] { Migrator.All[0], Migrator.All[1], Migrator.All[2], new Migration(4, "DROP TABLE Decoy; THIS IS NOT SQL;") };
        var migrator = new Migrator(db, broken,
            file => EvidenceDatabase.Backup(db, file),
            file => { using var s = new SqliteConnection($"Data Source={file};Pooling=False"); s.Open(); s.BackupDatabase(db); },
            _ => { });
        Assert.Throws<SqliteException>(() => { migrator.Migrate(path + ".bak"); });
        Assert.Equal(3, migrator.CurrentVersion());
        Assert.Equal(0, new DecoyRegistry(db).All().Count);
    }
}
