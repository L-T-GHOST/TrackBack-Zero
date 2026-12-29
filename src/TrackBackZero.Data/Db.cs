using System.Data.Common;
using System.Globalization;

namespace TrackBackZero.Data;

internal static class Db
{
    public static DbCommand Command(this DbConnection db, DbTransaction? tx, string sql,
        params (string Name, object? Value)[] parameters)
    {
        var command = db.CreateCommand();
        command.Transaction = tx;
        command.CommandText = sql;
        foreach (var (name, value) in parameters)
        {
            var parameter = command.CreateParameter();
            parameter.ParameterName = name;
            parameter.Value = value ?? DBNull.Value;
            command.Parameters.Add(parameter);
        }
        return command;
    }

    public static int Run(this DbConnection db, DbTransaction? tx, string sql, params (string, object?)[] p)
    {
        using var command = db.Command(tx, sql, p);
        return command.ExecuteNonQuery();
    }

    public static List<T> Query<T>(this DbConnection db, DbTransaction? tx, string sql,
        Func<DbDataReader, T> map, params (string, object?)[] p)
    {
        using var command = db.Command(tx, sql, p);
        using var reader = command.ExecuteReader();
        var rows = new List<T>();
        while (reader.Read()) rows.Add(map(reader));
        return rows;
    }

    public static string Iso(this DateTimeOffset time) => time.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
    public static string? Text(this DbDataReader r, int i) => r.IsDBNull(i) ? null : r.GetString(i);
}
