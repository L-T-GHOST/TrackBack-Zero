using System.Diagnostics.Eventing.Reader;
using TrackBackZero.Core.Diagnostics;
using TrackBackZero.Core.Events;

namespace TrackBackZero.Service;

/// <summary>Subscribes to Security event 4663 and resumes from a saved bookmark after a restart.</summary>
internal sealed class SecurityLogSource(CollectorPipeline pipeline, ProcessResolver resolver, string bookmarkFile, StructuredLog log) : IDisposable
{
    private EventLogWatcher? _watcher;
    private volatile string? _failure;

    /// <summary>True once a restart or a cleared log may have lost events.</summary>
    public bool HadGap { get; private set; }

    /// <summary>Null while the subscription is healthy.</summary>
    public string? Failure => _failure;

    public void Start()
    {
        Stop();
        _failure = null;
        var bookmark = LoadBookmark();
        if (bookmark is null) HadGap = true;
        if (bookmark is null)
            log.Write(LogLevel.Warning, "GAP", "No saved position: reads made while the service was stopped are not collected.");
        try
        {
            Subscribe(bookmark);
        }
        catch (Exception ex) when (bookmark is not null && ex is EventLogException or ArgumentException)
        {
            // The log was probably cleared or rolled over: events in between cannot be recovered.
            log.Write(LogLevel.Warning, "GAP", "Saved position is no longer valid. Some events may be missing.");
            File.Delete(bookmarkFile);
            HadGap = true;
            TrySubscribe();
        }
        catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException)
        {
            Fail(ex);
        }
    }

    /// <summary>Stops collecting. Nothing that happens while paused is read later.</summary>
    public void Pause()
    {
        Stop();
        _failure = null;
    }

    public void Resume()
    {
        File.Delete(bookmarkFile);      // no backfill of the paused period
        Start();
    }

    public void SaveBookmark(string xml)
    {
        var temp = bookmarkFile + ".tmp";
        File.WriteAllText(temp, xml);
        File.Move(temp, bookmarkFile, overwrite: true);
    }

    public void Dispose() => Stop();

    private void TrySubscribe()
    {
        try { Subscribe(null); }
        catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException) { Fail(ex); }
    }

    private void Subscribe(EventBookmark? bookmark)
    {
        var query = new EventLogQuery("Security", PathType.LogName, "*[System[(EventID=4663 or EventID=4688)]]");
        var watcher = new EventLogWatcher(query, bookmark, readExistingEvents: bookmark is not null);
        watcher.EventRecordWritten += OnRecord;
        try { watcher.Enabled = true; }
        catch
        {
            watcher.Dispose();
            throw;
        }
        _watcher = watcher;
        log.Write(LogLevel.Info, "SOURCE", "Security log subscription started.");
    }

    private void OnRecord(object? sender, EventRecordWrittenEventArgs args)
    {
        // Runs on an event log thread: nothing may escape.
        try
        {
            if (args.EventException is not null) { Fail(args.EventException); return; }
            using var record = args.EventRecord;
            if (record is null) return;
            if (record.Id == 4688) resolver.Observe(record.ToXml());     // memory only, never stored by itself
            else pipeline.Offer(record.ToXml(), record.Bookmark?.BookmarkXml);
        }
        catch (Exception ex)
        {
            log.Write(LogLevel.Warning, "SOURCE", $"A record was skipped ({ex.GetType().Name}).");
        }
    }

    private EventBookmark? LoadBookmark()
    {
        try
        {
            if (!File.Exists(bookmarkFile) || new FileInfo(bookmarkFile).Length > 16 * 1024) return null;
            var xml = File.ReadAllText(bookmarkFile);
            return string.IsNullOrWhiteSpace(xml) ? null : new EventBookmark(xml);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    private void Fail(Exception ex)
    {
        _failure = ex.GetType().Name;
        log.Write(LogLevel.Error, "SOURCE", $"Security log unavailable ({_failure}).");
    }

    private void Stop()
    {
        if (_watcher is null) return;
        try { _watcher.Enabled = false; }
        catch (EventLogException) { }
        _watcher.Dispose();
        _watcher = null;
    }
}
