using System.Data.Common;
using System.Globalization;

namespace TrackBackZero.Data;

public sealed record Migration(int Version, string Sql);

/// <summary>Forward-only migrations with backup and restore.</summary>
public sealed class Migrator(
    DbConnection connection,
    IReadOnlyList<Migration> migrations,
    Action<string> backupTo,
    Action<string> restoreFrom,
    Action<string> log)
{
    public static IReadOnlyList<Migration> All { get; } = 
        [new(1, Resource("schema_v1.sql")), new(2, Resource("schema_v2.sql")),
         new(3, Resource("schema_v3.sql"))];

    public void Migrate(string backupPath)
    {
        var current = CurrentVersion();
        var latest = migrations.Max(m => m.Version);
        if (current > latest)
            throw new InvalidOperationException($"Database schema {current} is newer than this program ({latest}).");
        if (current == latest) return;

        if (current > 0) backupTo(backupPath);   // nothing to lose on a new database
        log($"Migration start: {current} -> {latest}");
        try
        {
            foreach (var step in migrations.Where(m => m.Version > current).OrderBy(m => m.Version))
            {
                using var transaction = connection.BeginTransaction();
                Execute(step.Sql, transaction);
                Execute("INSERT INTO SchemaInfo(version, applied_utc) VALUES (" +
                    step.Version.ToString(CultureInfo.InvariantCulture) + ", strftime('%Y-%m-%dT%H:%M:%fZ','now'))", transaction);
                if (Scalar("SELECT COUNT(*) FROM pragma_foreign_key_check", transaction) is not (long and 0L))
                    throw new InvalidOperationException("Foreign key check failed.");
                transaction.Commit();
            }
            if (Scalar("PRAGMA integrity_check") as string != "ok")
                throw new InvalidOperationException("Integrity check failed.");
            log($"Migration complete: {latest}");
        }
        catch
        {
            log($"Migration failed: {current} -> {latest}");
            if (current > 0) restoreFrom(backupPath);
            throw;
        }
    }

    public int CurrentVersion()
    {
        if (Scalar("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='SchemaInfo'") is (long and 0L))
            return 0;
        return Convert.ToInt32(Scalar("SELECT IFNULL(MAX(version),0) FROM SchemaInfo"), CultureInfo.InvariantCulture);
    }

    private void Execute(string sql, DbTransaction transaction)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    private object? Scalar(string sql, DbTransaction? transaction = null)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        return command.ExecuteScalar();
    }

    private static string Resource(string name)
    {
        using var stream = typeof(Migrator).Assembly.GetManifestResourceStream(name)
            ?? throw new InvalidOperationException($"Missing resource {name}.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
}
