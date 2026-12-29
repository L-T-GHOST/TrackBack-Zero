using TrackBackZero.Core.Events;

namespace TrackBackZero.Tests;

public class CollectorTests
{
    private const string Decoy = @"C:\Users\test\Account Backup\accounts-backup.txt";
    private const string Own = @"C:\Program Files\TrackBackZero\";

    private static string Xml(string path = Decoy, string process = @"C:\Windows\notepad.exe", string mask = "0x1") => $"""
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System><EventID>4663</EventID><TimeCreated SystemTime="2026-12-26T10:00:00Z" /><EventRecordID>1</EventRecordID></System>
          <EventData>
            <Data Name="ObjectName">{path}</Data><Data Name="AccessMask">{mask}</Data>
            <Data Name="ProcessId">0x10</Data><Data Name="ProcessName">{process}</Data>
          </EventData>
        </Event>
        """;

    [Fact]
    public void Queues_only_reads_of_registered_decoys()
    {
        var pipeline = new CollectorPipeline(Own);
        pipeline.SetDecoyPaths([Decoy]);
        Assert.True(pipeline.Offer(Xml(path: Decoy.ToUpperInvariant()), "mark"));
        Assert.False(pipeline.Offer(Xml(path: @"C:\Users\test\other.txt")));
        Assert.False(pipeline.Offer(Xml(mask: "0x2")));
        Assert.False(pipeline.Offer(Xml(process: Own + "TrackBackZero.Service.exe")));
        Assert.False(pipeline.Offer("garbage"));
        Assert.Equal(1L, pipeline.Accepted);
        Assert.Equal(1L, pipeline.Unparsed);
        Assert.True(pipeline.Events.TryRead(out var item));
        Assert.Equal("mark", item!.Bookmark);
    }

    [Fact]
    public void A_full_queue_counts_losses_and_recovers()
    {
        var pipeline = new CollectorPipeline(Own, capacity: 2);
        pipeline.SetDecoyPaths([Decoy]);
        for (var i = 0; i < 5; i++) pipeline.Offer(Xml());
        Assert.Equal(2L, pipeline.Accepted);
        Assert.Equal(3L, pipeline.Dropped);
        pipeline.Events.TryRead(out _);
        Assert.True(pipeline.Offer(Xml()));
    }
}
