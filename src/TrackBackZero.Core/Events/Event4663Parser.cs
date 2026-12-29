using System.Globalization;
using System.Xml;
using System.Xml.Linq;

namespace TrackBackZero.Core.Events;

public sealed record FileAccessEvent(
    long RecordId,
    string SourceTime,
    DateTimeOffset TimeUtc,
    string ObjectName,
    ulong ProcessId,
    string? ProcessName,
    uint AccessMask,
    string? AccessList)
{
    public bool IncludesReadData => (AccessMask & 0x1) != 0;
}

/// <summary>Parses Security event 4663 XML. Input is untrusted: bad records are rejected, never thrown.</summary>
public static class Event4663Parser
{
    public const int MaxXmlLength = 64 * 1024;
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/win/2004/08/events/event";

    public static bool TryParse(string? xml, out FileAccessEvent? result)
    {
        result = null;
        if (string.IsNullOrWhiteSpace(xml) || xml.Length > MaxXmlLength) return false;

        XDocument doc;
        try
        {
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
            using var reader = XmlReader.Create(new StringReader(xml), settings);
            doc = XDocument.Load(reader);
        }
        catch (XmlException)
        {
            return false;
        }

        var system = doc.Root?.Element(Ns + "System");
        var eventData = doc.Root?.Element(Ns + "EventData");
        if (system is null || eventData is null) return false;
        if (system.Element(Ns + "EventID")?.Value != "4663") return false;

        string? Field(string name) => eventData.Elements(Ns + "Data")
            .FirstOrDefault(e => (string?)e.Attribute("Name") == name)?.Value;

        var time = (string?)system.Element(Ns + "TimeCreated")?.Attribute("SystemTime");
        var objectName = Field("ObjectName");

        if (!long.TryParse(system.Element(Ns + "EventRecordID")?.Value, NumberStyles.None,
                CultureInfo.InvariantCulture, out var recordId)) return false;
        if (!DateTimeOffset.TryParse(time, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var utc)) return false;
        if (string.IsNullOrEmpty(objectName)) return false;
        if (!TryHex(Field("ProcessId"), out var pid)) return false;
        if (!TryHex(Field("AccessMask"), out var mask) || mask > uint.MaxValue) return false;

        result = new FileAccessEvent(recordId, time!, utc, objectName, pid,
            Field("ProcessName"), (uint)mask, Field("AccessList")?.Trim());
        return true;
    }

    private static bool TryHex(string? text, out ulong value)
    {
        value = 0;
        return text is not null
            && text.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            && ulong.TryParse(text.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);
    }
}
