using System.Text;
using System.Text.Json;
using TrackBackZero.Core.Ipc;

namespace TrackBackZero.Tests;

public class IpcTests
{
    private static DateTimeOffset _now = DateTimeOffset.Parse("2026-12-27T00:00:00Z");

    private static IpcRouter Router() => new(new Dictionary<string, Func<JsonElement, object>>
    {
        ["Ping"] = _ => new { answer = 1 },
        ["Boom"] = _ => throw new InvalidOperationException("secret detail"),
    }, () => _now);

    private static string Send(IpcRouter router, string command, int version = 1, string? id = null,
        string payload = "{}", string extra = "")
    {
        var json = $$"""{"protocolVersion":{{version}},"requestId":"{{id ?? Guid.NewGuid().ToString()}}","command":"{{command}}","payload":{{payload}}{{extra}}}""";
        using var reply = JsonDocument.Parse(router.Handle(Encoding.UTF8.GetBytes(json)));
        Assert.False(reply.RootElement.GetRawText().Contains("secret detail"));
        return reply.RootElement.GetProperty("errorCode").GetString() ?? "ok";
    }

    [Fact]
    public void Only_valid_allowlisted_requests_run()
    {
        var router = Router();
        Assert.Equal("ok", Send(router, "Ping"));
        Assert.Equal("ERR_UNKNOWN_COMMAND", Send(router, "DeleteFile"));
        Assert.Equal("ERR_UNSUPPORTED_PROTOCOL", Send(router, "Ping", version: 2));
        Assert.Equal("ERR_INVALID_PAYLOAD", Send(router, "Ping", payload: "[]"));
        Assert.Equal("ERR_INVALID_PAYLOAD", Send(router, "Ping", extra: ",\"approved\":true"));
        Assert.Equal("ERR_INVALID_PAYLOAD", Send(router, "Ping", id: "not-a-guid"));
        Assert.Equal("ERR_INTERNAL", Send(router, "Boom"));
        var id = Guid.NewGuid().ToString();
        Assert.Equal("ok", Send(router, "Ping", id: id));
        Assert.Equal("ERR_REQUEST_REPLAYED", Send(router, "Ping", id: id));
        Assert.True(Encoding.UTF8.GetString(router.Handle(new byte[IpcLimits.MaxRequest + 1])).Contains("too large"));
    }

    [Fact]
    public void Requests_are_rate_limited()
    {
        var router = Router();
        for (var i = 0; i < IpcLimits.RequestsPerSecond; i++) Assert.Equal("ok", Send(router, "Ping"));
        Assert.Equal("ERR_INVALID_PAYLOAD", Send(router, "Ping"));
        _now = _now.AddSeconds(2);
        Assert.Equal("ok", Send(router, "Ping"));
    }

    [Fact]
    public void Frames_round_trip_and_oversize_is_refused()
    {
        var stream = new MemoryStream();
        IpcFrame.WriteAsync(stream, [1, 2, 3]).Wait();
        stream.Position = 0;
        Assert.Equal(3, IpcFrame.ReadAsync(stream, 10).Result!.Length);
        stream.Position = 0;
        Assert.True(IpcFrame.ReadAsync(stream, 2).Result is null);
    }
}

public class DisplayTests
{
    [Fact]
    public void Wording_never_overstates()
    {
        Assert.True(Display.Monitoring(null).Contains("unavailable"));
        Assert.True(Display.Monitoring(new HealthView([])).Contains("unavailable"));
        var degraded = new SourceHealth("SecurityLog", "Degraded", null, "gap", "x");
        Assert.True(Display.Monitoring(new HealthView([degraded])).Contains("degraded: gap"));
        var detail = new AlertDetail(new AlertSummary("a", "x", 30, "Medium", "Open", null, @"C:\u\.env"), [], [], []);
        Assert.True(Display.WhatHappened(detail).StartsWith("An unidentified program"));
        Assert.True(Display.Identity(detail).Contains("unknown"));
    }
}
