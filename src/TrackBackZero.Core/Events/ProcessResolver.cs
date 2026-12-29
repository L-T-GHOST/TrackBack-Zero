using System.Globalization;
using System.Xml;
using System.Xml.Linq;

namespace TrackBackZero.Core.Events;

public sealed record ProcessInfo(
    ulong Pid, DateTimeOffset? StartUtc, ulong? ParentPid, string? ImagePath, string? CommandLine = null)
{
    /// <summary>PID plus start time. Never PID alone.</summary>
    public string? InstanceId => StartUtc is null ? null
        : string.Create(CultureInfo.InvariantCulture, $"{Pid}-{StartUtc.Value.UtcTicks}");
}

/// <summary>Keeps recent 4688 records in memory only, to identify decoy readers (ADR-010).</summary>
public sealed class ProcessResolver(Func<DateTimeOffset> bootTimeUtc, int capacity = 5000)
{
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/win/2004/08/events/event";
    private readonly Queue<ProcessInfo> _recent = new();
    private readonly Lock _gate = new();

    public bool Observe(string? xml)
    {
        if (string.IsNullOrWhiteSpace(xml) || xml.Length > Event4663Parser.MaxXmlLength) return false;
        XElement? root;
        try
        {
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
            using var reader = XmlReader.Create(new StringReader(xml), settings);
            root = XDocument.Load(reader).Root;
        }
        catch (XmlException) { return false; }

        var system = root?.Element(Ns + "System");
        var data = root?.Element(Ns + "EventData");
        if (system?.Element(Ns + "EventID")?.Value != "4688" || data is null) return false;
        string? Field(string name) => data.Elements(Ns + "Data")
            .FirstOrDefault(e => (string?)e.Attribute("Name") == name)?.Value;

        // In 4688, NewProcessId is the child and ProcessId is the parent.
        if (!TryHex(Field("NewProcessId"), out var pid) || string.IsNullOrEmpty(Field("NewProcessName"))) return false;
        if (!DateTimeOffset.TryParse((string?)system.Element(Ns + "TimeCreated")?.Attribute("SystemTime"),
                CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out var time)) return false;

        lock (_gate)
        {
            _recent.Enqueue(new ProcessInfo(pid, time, TryHex(Field("ProcessId"), out var parent) ? parent : null,
                Field("NewProcessName"), Field("CommandLine")));
            while (_recent.Count > capacity) _recent.Dequeue();
        }
        return true;
    }

    /// <summary>Null means unresolved. A guess is never returned.</summary>
    public ProcessInfo? Resolve(FileAccessEvent access)
    {
        lock (_gate)
        {
            var latest = _recent
                .Where(p => p.Pid == access.ProcessId && p.StartUtc <= access.TimeUtc && p.StartUtc >= bootTimeUtc())
                .MaxBy(p => p.StartUtc);
            // If the newest process with this PID has another image, an older match would be a wrong join.
            return latest is not null
                && string.Equals(latest.ImagePath, access.ProcessName, StringComparison.OrdinalIgnoreCase)
                ? latest : null;
        }
    }

    private static bool TryHex(string? text, out ulong value)
    {
        value = 0;
        return text is not null && text.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            && ulong.TryParse(text.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);
    }
}
