using System.Security.Cryptography;
using System.Text.Json;

namespace TrackBackZero.Core.Decoys;

public enum DecoyFormat { Txt, Csv, Json, Env, Ini, Config, VaultExport }

/// <summary>Synthetic, non-functional content only. Domains use the reserved .invalid suffix.</summary>
public static class DecoyGenerator
{
    private static string Dummy() => "Dummy-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant();

    public static string Generate(DecoyFormat format) => format switch
    {
        DecoyFormat.Txt => Lines(
            "site: mail.example.invalid", "user: jordan.test@example.invalid", $"password: {Dummy()}", "",
            "site: vpn.example.invalid", "user: jtest@example.invalid", $"password: {Dummy()}"),
        DecoyFormat.Csv => Lines(
            "name,url,username,password",
            $"Mail,https://mail.example.invalid,jordan.test@example.invalid,{Dummy()}",
            $"Files,https://files.example.invalid,jtest@example.invalid,{Dummy()}"),
        DecoyFormat.Json => Json(new
        {
            accounts = new[] { new { host = "db.example.invalid", user = "svc_report", password = Dummy() } },
        }),
        DecoyFormat.Env => Lines(
            "APP_ENV=production", "DB_HOST=db.example.invalid", "DB_USER=app_user", $"DB_PASSWORD={Dummy()}",
            $"API_KEY={Dummy()}"),
        DecoyFormat.Ini => Lines(
            "[server]", "host=ftp.example.invalid", "user=backup", $"password={Dummy()}"),
        DecoyFormat.Config => Lines(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>", "<configuration>", "  <appSettings>",
            "    <add key=\"SmtpHost\" value=\"smtp.example.invalid\" />",
            $"    <add key=\"SmtpPassword\" value=\"{Dummy()}\" />",
            "  </appSettings>", "</configuration>"),
        // A generic lookalike, deliberately not any real password manager's native format.
        DecoyFormat.VaultExport => Json(new
        {
            exportVersion = 1,
            items = new[]
            {
                new { title = "Bank", url = "https://bank.example.invalid", username = "jordan.test", password = Dummy() },
                new { title = "Cloud", url = "https://cloud.example.invalid", username = "jtest", password = Dummy() },
            },
        }),
        _ => throw new ArgumentOutOfRangeException(nameof(format)),
    };

    private static string Lines(params string[] lines) => string.Join("\r\n", lines) + "\r\n";
    private static string Json(object value) =>
        JsonSerializer.Serialize(value, new JsonSerializerOptions { WriteIndented = true });
}
