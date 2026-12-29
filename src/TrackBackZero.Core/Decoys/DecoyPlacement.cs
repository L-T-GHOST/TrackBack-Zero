namespace TrackBackZero.Core.Decoys;

public sealed record DecoySpec(string Folder, string FileName, DecoyFormat Format);

/// <summary>Curated placement with a denylist of real credential locations.</summary>
public static class DecoyPlacement
{
    public static IReadOnlyList<DecoySpec> Curated { get; } =
    [
        new("Account Backup", "accounts-backup.txt", DecoyFormat.Txt),
        new("Account Backup", "passwords-export.csv", DecoyFormat.Csv),
        new("Account Backup", "vault-export.json", DecoyFormat.VaultExport),
        new("Project Config", ".env", DecoyFormat.Env),
        new("Project Config", "settings.ini", DecoyFormat.Ini),
        new("Project Config", "app.config", DecoyFormat.Config),
        new("Project Config", "service-accounts.json", DecoyFormat.Json),
    ];

    private static readonly string[] Denied =
        ["AppData", ".ssh", ".aws", ".azure", ".kube", ".gnupg", ".docker"];

    public static string Resolve(string profileRoot, DecoySpec spec)
    {
        var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(profileRoot));
        var full = Path.GetFullPath(Path.Combine(root, spec.Folder, spec.FileName));
        if (!full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Decoy path leaves the user profile.");

        var current = root;
        foreach (var part in Path.GetRelativePath(root, full).Split(Path.DirectorySeparatorChar))
        {
            if (Denied.Contains(part, StringComparer.OrdinalIgnoreCase)
                || part.StartsWith("OneDrive", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException($"Decoy path uses a denied location: {part}");
            current = Path.Combine(current, part);
            var info = new FileInfo(current);
            if ((info.Exists || Directory.Exists(current)) && (info.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("Decoy path contains a link or junction.");
        }
        return full;
    }
}
