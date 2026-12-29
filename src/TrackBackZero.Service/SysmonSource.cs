using System.Diagnostics.Eventing.Reader;
using TrackBackZero.Core.Diagnostics;
using TrackBackZero.Core.Events;

namespace TrackBackZero.Service;

/// <summary>Optional. Reads new Sysmon records only; the Security log stays the source of alerts.</summary>
internal sealed class SysmonSource(Action<SysmonEvent> received, StructuredLog log) : IDisposable
{
    private EventLogWatcher? _watcher;
    private volatile string? _failure;
    public string? Failure => _failure;

    public void Start()
    {
        Dispose();
        _failure = null;
        try
        {
            var watcher = new EventLogWatcher(new EventLogQuery("Microsoft-Windows-Sysmon/Operational", PathType.LogName,
                "*[System[(EventID=1 or EventID=3 or EventID=11 or EventID=13 or EventID=22)]]"));
            watcher.EventRecordWritten += OnRecord;
            _watcher = watcher;
            watcher.Enabled = true;
        }
        catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException)
        {
            _failure = ex.GetType().Name;
            Dispose();
        }
    }

    private void OnRecord(object? sender, EventRecordWrittenEventArgs args)
    {
        try
        {
            if (args.EventException is not null) { _failure = args.EventException.GetType().Name; return; }
            using var record = args.EventRecord;
            if (record is not null && SysmonParser.Parse(record.ToXml()) is { } parsed) received(parsed);
        }
        catch (Exception ex)    // nothing may escape an event log thread
        {
            log.Write(LogLevel.Warning, "SYSMON", $"A record was skipped ({ex.GetType().Name}).");
        }
    }

    public void Dispose()
    {
        _watcher?.Dispose();
        _watcher = null;
    }
}
