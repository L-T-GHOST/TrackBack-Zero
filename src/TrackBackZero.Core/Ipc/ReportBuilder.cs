using System.Text;
using System.Text.RegularExpressions;

namespace TrackBackZero.Core.Ipc;

/// <summary>Text report of one alert, redacted. Command lines are never included.</summary>
public static partial class ReportBuilder
{
    public static string Build(AlertDetail d, string userName)
    {
        var text = new StringBuilder();
        void Section(string title, IEnumerable<string> lines)
        {
            text.AppendLine().AppendLine(title);
            foreach (var line in lines) text.AppendLine(line);
        }
        text.AppendLine("TrackBack Zero investigation report").AppendLine(Display.ScoreNote);
        Section("What happened", [Display.WhatHappened(d)]);
        Section("Priority", [$"{Display.Tier(d.Alert.Tier)} (score {d.Alert.Score} of 100), status {d.Alert.Status}"]);
        Section("Why", d.Reasons.Select(r => $"{r.RuleId} ({r.Points:+0;-0}): {r.Explanation}"));
        Section("Process", [Display.Identity(d), Display.Tree(d)]);
        Section("Origin", d.Origin.Select(o => $"{o.Name}: {o.Value ?? "-"} ({o.Label})"));
        Section("Timeline", d.Events.Select(Display.Event));
        Section("Limits", ["This report may be incomplete if monitoring had gaps. Read it before sharing it."]);
        return Redact(text.ToString(), userName);
    }

    public static string Redact(string text, string userName)
    {
        text = Profile().Replace(text, "${root}<user>");
        text = Url().Replace(text, "${site}/<removed>");
        if (userName.Length >= 3)
            text = Regex.Replace(text, $@"\b{Regex.Escape(userName)}\b", "<user>", RegexOptions.IgnoreCase);
        return text;
    }

    // The folder name after \Users\ may contain spaces; it ends at the next separator.
    [GeneratedRegex(@"(?<root>[\\/]Users[\\/])[^\\/\r\n]+", RegexOptions.IgnoreCase)]
    private static partial Regex Profile();

    [GeneratedRegex(@"(?<site>https?://[^/\s]+)/\S*", RegexOptions.IgnoreCase)]
    private static partial Regex Url();
}
