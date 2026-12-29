using System.Data.Common;
using System.Globalization;
using TrackBackZero.Core.Decoys;

namespace TrackBackZero.Data;

public sealed class DecoyRegistry(DbConnection connection) : IDecoyRegistry
{
    public IReadOnlyList<DecoyRecord> All()
    {
        using var command = Command(
            "SELECT decoy_id, path, format, expected_sha256, file_identity, status, created_utc FROM Decoy");
        using var reader = command.ExecuteReader();
        var records = new List<DecoyRecord>();
        while (reader.Read())
        {
            records.Add(new DecoyRecord(
                reader.GetString(0), reader.GetString(1), Enum.Parse<DecoyFormat>(reader.GetString(2)),
                reader.GetString(3), reader.IsDBNull(4) ? null : reader.GetString(4),
                Enum.Parse<DecoyStatus>(reader.GetString(5)),
                DateTimeOffset.Parse(reader.GetString(6), CultureInfo.InvariantCulture)));
        }
        return records;
    }

    public void Add(DecoyRecord record)
    {
        using var command = Command(
            "INSERT INTO Decoy VALUES ($id, $path, $format, $hash, $identity, $status, $created)",
            ("$id", record.DecoyId), ("$path", record.Path), ("$format", record.Format.ToString()),
            ("$hash", record.ExpectedSha256), ("$identity", record.FileIdentity),
            ("$status", record.Status.ToString()),
            ("$created", record.CreatedUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture)));
        command.ExecuteNonQuery();
    }

    public void SetStatus(string decoyId, DecoyStatus status)
    {
        using var command = Command("UPDATE Decoy SET status = $status WHERE decoy_id = $id",
            ("$status", status.ToString()), ("$id", decoyId));
        if (command.ExecuteNonQuery() != 1) throw new InvalidOperationException("Unknown decoy.");
    }

    private DbCommand Command(string sql, params (string Name, object? Value)[] parameters)
    {
        var command = connection.CreateCommand();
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
}
