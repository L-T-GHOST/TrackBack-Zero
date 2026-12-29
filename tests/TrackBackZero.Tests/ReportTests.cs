using TrackBackZero.Core.Events;
using TrackBackZero.Core.Ipc;

namespace TrackBackZero.Tests;

public class ReportTests
{
    [Fact]
    public void Export_hides_user_names_paths_and_url_details()
    {
        var path = @"C:\Users\Asha Rao\Downloads\x.exe";
        var e = new EventView("t", "DecoyRead", "SecurityLog", @"C:\Users\Asha Rao\Project Config\.env", 1, path,
            null, null, null, null, "ExactProcess", "Confirmed");
        var report = ReportBuilder.Build(new AlertDetail(
            new AlertSummary("a", "t", 50, "High", "Open", path, e.Decoy), [], [e],
            [new OriginFact("Program file", path, "Observed"),
             new OriginFact("Download address", "https://files.example.com/u/asharao/x.exe", "Observed")]), "asharao");
        Assert.False(report.Contains("Asha Rao"));
        Assert.False(report.Contains("asharao"));
        Assert.True(report.Contains(@"C:\Users\<user>\Downloads\x.exe"));
        Assert.True(report.Contains("https://files.example.com/<removed>"));
    }
}
