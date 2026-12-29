using System.Globalization;
using System.Net;
using System.Xml;
using System.Xml.Linq;

namespace TrackBackZero.Core.Events;

/// <summary>One Sysmon record reduced to what may be kept. Command lines and registry values are never read.</summary>
public sealed record SysmonEvent(
    int EventId, long RecordId, DateTimeOffset TimeUtc, string ProcessGuid, ulong Pid, string Image,
    string Type, string Detail, string? ParentGuid = null, ulong? ParentPid = null, string? ParentImage = null);

public static class SysmonParser
{
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/win/2004/08/events/event";

    public static SysmonEvent? Parse(string? xml)
    {
        if (string.IsNullOrWhiteSpace(xml) || xml.Length > Event4663Parser.MaxXmlLength) return null;
        XElement? root;
        try
        {
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
            using var reader = XmlReader.Create(new StringReader(xml), settings);
            root = XDocument.Load(reader).Root;
        }
        catch (XmlException) { return null; }

        var system = root?.Element(Ns + "System");
        var data = root?.Element(Ns + "EventData");
        if (data is null || !int.TryParse(system?.Element(Ns + "EventID")?.Value, out var id)
            || !long.TryParse(system.Element(Ns + "EventRecordID")?.Value, out var record)) return null;
        string Field(string name) => Short(data.Elements(Ns + "Data")
            .FirstOrDefault(e => (string?)e.Attribute("Name") == name)?.Value ?? "");

        var (type, detail) = id switch
        {
            1 => ("ProcessCreate", Field("Image")),
            3 when Field("Initiated") == "true" && !IsLoopback(Field("DestinationIp")) =>
                ("Network", $"{Field("DestinationIp")}:{Field("DestinationPort")}"),
            11 => ("FileCreate", Field("TargetFilename")),
            13 => ("RegistrySet", Field("TargetObject")),
            22 => ("Dns", Field("QueryName")),
            _ => ("", ""),
        };
        if (type.Length == 0 || Field("Image").Length == 0
            || !ulong.TryParse(Field("ProcessId"), out var pid)
            || !DateTimeOffset.TryParse(Field("UtcTime"), CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time)) return null;
        return new SysmonEvent(id, record, time, Field("ProcessGuid"), pid, Field("Image"), type, detail,
            id == 1 ? Field("ParentProcessGuid") : null,
            id == 1 && ulong.TryParse(Field("ParentProcessId"), out var parent) ? parent : null,
            id == 1 ? Field("ParentImage") : null);
    }

    private static string Short(string value) => value.Length <= 1024 ? value : value[..1024];
    private static bool IsLoopback(string ip) => IPAddress.TryParse(ip, out var a) && IPAddress.IsLoopback(a);
}

public sealed record Related(SysmonEvent Event, string Basis, string Confidence);

/// <summary>Recent Sysmon records, in memory only. Only those tied to an alerted process are ever stored.</summary>
public sealed class SysmonBuffer(int capacity = 5000)
{
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(5);
    private readonly Queue<SysmonEvent> _recent = new();
    private readonly Lock _gate = new();

    public void Add(SysmonEvent e)
    {
        lock (_gate)
        {
            _recent.Enqueue(e);
            while (_recent.Count > capacity) _recent.Dequeue();
        }
    }

    public IReadOnlyList<Related> For(ProcessInfo process)
    {
        lock (_gate) return _recent.Select(e => Match(e, process)).OfType<Related>().ToList();
    }

    /// <summary>Null when the record cannot be tied to this process instance.</summary>
    public Related? Match(SysmonEvent e, ProcessInfo process)
    {
        if (process.StartUtc is not { } start || process.ImagePath is null) return null;
        bool Same(string? a) => string.Equals(a, process.ImagePath, StringComparison.OrdinalIgnoreCase);
        string? guid;
        lock (_gate)
            guid = _recent.FirstOrDefault(x => x.EventId == 1 && x.Pid == process.Pid && Same(x.Image)
                && (x.TimeUtc - start).Duration() < TimeSpan.FromSeconds(1))?.ProcessGuid;

        var after = e.TimeUtc >= start.AddSeconds(-1);
        var near = after && e.TimeUtc <= start + Window;
        if (e.EventId == 1)
            return (guid is not null && e.ParentGuid == guid)
                || (guid is null && near && e.ParentPid == process.Pid && Same(e.ParentImage))
                ? new Related(e with { Type = "ChildProcess" }, "ProcessTree", "Probable") : null;
        if (guid is not null) return e.ProcessGuid == guid ? new Related(e, "ExactProcess", "Confirmed") : null;
        // Without Sysmon's own process record the PID could have been reused, so this is only probable.
        return near && e.Pid == process.Pid && Same(e.Image) ? new Related(e, "ExactProcess", "Probable") : null;
    }
}
