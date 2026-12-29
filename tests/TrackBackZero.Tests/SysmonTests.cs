using TrackBackZero.Core.Events;

namespace TrackBackZero.Tests;

public class SysmonTests
{
    private static string Xml(int id, string fields) => $"""
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System><EventID>{id}</EventID><EventRecordID>7</EventRecordID></System>
          <EventData><Data Name="UtcTime">2026-12-28 10:00:05.000</Data><Data Name="ProcessGuid">g</Data>
          <Data Name="ProcessId">16</Data><Data Name="Image">C:\a.exe</Data>{fields}</EventData></Event>
        """;

    [Fact]
    public void Parses_only_wanted_records_and_never_guesses_the_process()
    {
        string Net(string ip) => $"""<Data Name="Initiated">true</Data><Data Name="DestinationIp">{ip}</Data><Data Name="DestinationPort">443</Data>""";
        var net = SysmonParser.Parse(Xml(3, Net("203.0.113.5")))!;
        Assert.Equal("203.0.113.5:443", net.Detail);
        Assert.True(SysmonParser.Parse(Xml(3, Net("127.0.0.1"))) is null);
        Assert.True(SysmonParser.Parse(Xml(7, "")) is null);
        Assert.True(SysmonParser.Parse("<!DOCTYPE x [<!ENTITY a 'b'>]><x>&a;</x>") is null);

        var start = DateTimeOffset.Parse("2026-12-28T10:00:00Z");
        var process = new ProcessInfo(16, start, 4, @"C:\a.exe");
        var buffer = new SysmonBuffer();
        Assert.Equal("Probable", buffer.Match(net, process)!.Confidence);
        Assert.True(buffer.Match(net with { Image = @"C:\b.exe" }, process) is null);
        Assert.True(buffer.Match(net with { TimeUtc = start.AddHours(1) }, process) is null);
        buffer.Add(net with { EventId = 1, TimeUtc = start, Type = "ProcessCreate" });
        Assert.Equal("Confirmed", buffer.Match(net, process)!.Confidence);
        Assert.True(buffer.Match(net with { ProcessGuid = "other" }, process) is null);
    }
}
