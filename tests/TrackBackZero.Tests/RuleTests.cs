using TrackBackZero.Core.Events;
using TrackBackZero.Core.Rules;

namespace TrackBackZero.Tests;

public class RuleTests
{
    [Fact]
    public void Scores_follow_the_ruleset()
    {
        Assert.Equal(20, RuleEngine.Assess(new(true, @"C:\Windows\notepad.exe", SignerStatus.Valid)).Score);
        var bad = RuleEngine.Assess(new(true, @"C:\Users\a\Downloads\x.exe", SignerStatus.Unsigned, null, true, 3, true));
        Assert.Equal(100, bad.Score);
        Assert.Equal("CriticalReview", bad.Tier);
        Assert.Equal(5, RuleEngine.Assess(new(true, @"C:\Windows\System32\SearchProtocolHost.exe",
            SignerStatus.Valid, "Microsoft Windows")).Score);
        // The same name outside a protected folder gets no reduction.
        Assert.Equal(60, RuleEngine.Assess(new(true, @"C:\Users\a\SearchProtocolHost.exe", SignerStatus.Unsigned)).Score);
        Assert.Equal(30, RuleEngine.Assess(new(false, null, SignerStatus.Unavailable)).Score);
    }

    [Fact]
    public void Resolver_never_joins_on_pid_alone()
    {
        var boot = DateTimeOffset.Parse("2026-12-26T00:00:00Z");
        var resolver = new ProcessResolver(() => boot);
        string Created(string image, string time) => $"""
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System><EventID>4688</EventID><TimeCreated SystemTime="{time}" /></System>
              <EventData><Data Name="NewProcessId">0x10</Data><Data Name="NewProcessName">{image}</Data>
              <Data Name="ProcessId">0x4</Data></EventData></Event>
            """;
        var read = new FileAccessEvent(1, "", boot.AddHours(2), "f", 16, @"C:\a.exe", 1, null);

        Assert.True(resolver.Observe(Created(@"C:\a.exe", "2026-12-26T01:00:00Z")));
        Assert.Equal(4UL, resolver.Resolve(read)!.ParentPid!.Value);
        resolver.Observe(Created(@"C:\b.exe", "2026-12-26T01:30:00Z"));     // PID reused
        Assert.True(resolver.Resolve(read) is null);
        Assert.True(resolver.Resolve(read with { ProcessId = 17 }) is null);
    }
}
