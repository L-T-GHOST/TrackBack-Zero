using Microsoft.Data.Sqlite;

namespace TrackBackZero.Data;

/// <summary>The only file that depends on the SQLite provider.</summary>
public static class EvidenceDatabase
{
    public static SqliteConnection Open(string path, Action<string>? log = null)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var connection = Connect(path, SqliteOpenMode.ReadWriteCreate);
        try
        {
            new Migrator(connection, Migrator.All,
                    backupTo: file => Backup(connection, file),
                    restoreFrom: file =>
                    {
                        using var source = Connect(file, SqliteOpenMode.ReadOnly);
                        source.BackupDatabase(connection);
                    },
                    log ?? (_ => { }))
                .Migrate(path + ".pre-migration.bak");
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    public static void Backup(SqliteConnection source, string file)
    {
        File.Delete(file);
        using var target = Connect(file, SqliteOpenMode.ReadWriteCreate);
        source.BackupDatabase(target);
        using var check = target.CreateCommand();
        check.CommandText = "PRAGMA integrity_check";
        if (check.ExecuteScalar() as string != "ok") throw new InvalidOperationException("Backup verification failed.");
    }

    private static SqliteConnection Connect(string path, SqliteOpenMode mode)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path, Mode = mode, ForeignKeys = true, Pooling = false,
        }.ToString());
        connection.Open();
        return connection;
    }
}
