using TrackBackZero.Core.Events;

namespace TrackBackZero.Tests;

public class Event4663ParserTests
{
    // Field layout follows Microsoft's documented 4663 event. Values are made up.
    private const string Sample = """
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <EventID>4663</EventID>
            <TimeCreated SystemTime="2026-12-26T10:13:54.770429700Z" />
            <EventRecordID>273866</EventRecordID>
          </System>
          <EventData>
            <Data Name="ObjectType">File</Data>
            <Data Name="ObjectName">C:\Users\test\Account Backup\accounts-backup.txt</Data>
            <Data Name="AccessList">%%4416</Data>
            <Data Name="AccessMask">0x1</Data>
            <Data Name="ProcessId">0x458</Data>
            <Data Name="ProcessName">C:\Windows\System32\notepad.exe</Data>
          </EventData>
        </Event>
        """;

    [Fact]
    public void Parses_path_process_and_access()
    {
        Assert.True(Event4663Parser.TryParse(Sample, out var e));
        Assert.Equal(273866L, e!.RecordId);
        Assert.Equal(@"C:\Users\test\Account Backup\accounts-backup.txt", e.ObjectName);
        Assert.Equal(1112UL, e.ProcessId);
        Assert.True(e.IncludesReadData);
        Assert.Equal("2026-12-26T10:13:54.770429700Z", e.SourceTime);
    }

    [Fact]
    public void Rejects_bad_records_without_throwing()
    {
        foreach (var bad in new[]
        {
            "", "not xml", "<Event/>",
            Sample.Replace("<EventID>4663</EventID>", "<EventID>4656</EventID>"),
            Sample.Replace("0x458", "abc"),
            "<!DOCTYPE Event [<!ENTITY a \"b\">]>" + Sample,
            new string('x', Event4663Parser.MaxXmlLength + 1),
        })
        {
            Assert.False(Event4663Parser.TryParse(bad, out _));
        }
    }
}
