namespace TrackBackZero.Core.Rules;

public enum SignerStatus { Valid, Invalid, Unsigned, Unavailable, Error }

public sealed record AlertContext(
    bool Resolved, string? ImagePath, SignerStatus Signer, string? Publisher = null,
    bool MarkOfTheWeb = false, int DecoysInFiveMinutes = 1, bool OutboundNetwork = false, bool Allowlisted = false);

public sealed record RuleHit(string RuleId, int Points, string Explanation);
public sealed record Assessment(int Score, string Tier, IReadOnlyList<RuleHit> Reasons);

/// <summary>Ruleset version 1. The score is a review priority, not a probability of malware.</summary>
public static class RuleEngine
{
    public const int Version = 1;
    private static readonly string[] Shells =
        ["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "python.exe", "pythonw.exe"];
    private static readonly string[] WindowsReaders =
        ["SearchProtocolHost.exe", "SearchIndexer.exe", "SearchFilterHost.exe", "MsMpEng.exe"];
    private static readonly string[] Protected =
        [@":\Windows\", @":\Program Files\Windows Defender\", @":\ProgramData\Microsoft\Windows Defender\"];

    public static Assessment Assess(AlertContext c)
    {
        var hits = new List<RuleHit> { new("R001", 20, "A program read a decoy file.") };
        void Add(bool when, string id, int points, string why) { if (when) hits.Add(new(id, points, why)); }

        var path = c.ImagePath ?? "";
        var name = path[(path.LastIndexOf('\\') + 1)..];
        var inProtected = path.Length > 1 && Protected.Any(p => path.AsSpan(1).StartsWith(p, StringComparison.OrdinalIgnoreCase));

        if (!c.Resolved) Add(true, "R012", 10, "The program could not be identified, so confidence is limited.");
        else
        {
            Add(c.Signer == SignerStatus.Unsigned, "R002", 25, "The program is not digitally signed.");
            Add(c.Signer == SignerStatus.Invalid, "R003", 35, "The program's digital signature is invalid.");
            Add(c.Signer is SignerStatus.Unavailable or SignerStatus.Error, "R004", 10, "The signature could not be checked.");
            Add(!inProtected && new[] { @"\Users\", @"\ProgramData\", @"\Temp\" }
                .Any(p => path.Contains(p, StringComparison.OrdinalIgnoreCase)),
                "R005", 15, "The program runs from a folder that ordinary users can change.");
            Add(c.MarkOfTheWeb, "R006", 10, "The program file is marked as downloaded from the internet.");
            Add(c.DecoysInFiveMinutes >= 2, "R007", 20, "The same program read several decoys within 5 minutes.");
            Add(Shells.Contains(name, StringComparer.OrdinalIgnoreCase), "R008", 10, "The reader is a shell or script tool.");
            Add(c.OutboundNetwork, "R009", 15, "The same program made an outbound connection.");
            // A file name alone never lowers a score.
            Add(inProtected && c.Signer == SignerStatus.Valid && c.Publisher?.Contains("Microsoft") == true
                && WindowsReaders.Contains(name, StringComparer.OrdinalIgnoreCase),
                "R010", -15, "Recognised Windows indexing or security component.");
            Add(c.Allowlisted, "R011", -30, "You marked this program as expected.");
        }

        var score = Math.Clamp(hits.Sum(h => h.Points), 0, 100);
        return new Assessment(score, Tier(score), hits);
    }

    public static string Tier(int score) =>
        score >= 74 ? "CriticalReview" : score >= 48 ? "High" : score >= 22 ? "Medium" : "Low";
}
