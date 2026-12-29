using TrackBackZero.Core.Events;
using TrackBackZero.Core.Ipc;

namespace TrackBackZero.Tests;

public class OriginTests
{
    [Fact]
    public void Origin_is_parsed_without_tokens_and_never_invented()
    {
        Assert.True(FileOrigin.IsFromInternet("[ZoneTransfer]\r\nZoneId=3\r\n"));
        Assert.False(FileOrigin.IsFromInternet("[ZoneTransfer]\r\nZoneId=1\r\n"));
        Assert.False(FileOrigin.IsFromInternet(null));
        Assert.Equal("https://example.com/a.exe", FileOrigin.SafeUrl("https://u:p@example.com/a.exe?token=1#x"));
        Assert.True(FileOrigin.SafeUrl("about:internet") is null);
        Assert.Equal("Unknown", FileOrigin.Describe(null)[0].Label);
        Assert.Equal("Unavailable", FileOrigin.Describe(Path.Combine(Path.GetTempPath(), "none-" + Guid.NewGuid()))[0].Label);
    }

    [Fact]
    public void Timeline_and_tree_separate_observed_from_uncertain()
    {
        Assert.True(Display.Link("ExactProcess", "Confirmed").StartsWith("Observed"));
        Assert.True(Display.Link("TimeOnly", "Unknown").Contains("time only"));
        var e = new EventView("x", "DecoyRead", "SecurityLog", null, 16, @"C:\a.exe", null, 4, null, null, null, "ExactProcess", "Confirmed");
        var tree = Display.Tree(new AlertDetail(new AlertSummary("a", "x", 20, "Low", "Open", null, null), [], [e], []));
        Assert.True(tree.Contains("Parent: PID 4") && tree.Contains("a.exe (PID 16)"));
    }
}
