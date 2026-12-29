using Microsoft.Extensions.Hosting;
using TrackBackZero.Core.Configuration;
using TrackBackZero.Core.Decoys;
using TrackBackZero.Core.Diagnostics;
using TrackBackZero.Core.Events;
using TrackBackZero.Data;

namespace TrackBackZero.Service;

/// <summary>Collects decoy reads, identifies the program, stores evidence and reports health.</summary>
internal sealed class MonitorWorker : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var root = new AppConfig().DataDirectory;
        var (config, configError) = AppConfig.Load(Path.Combine(root, "config.json"));
        var log = new StructuredLog(Path.Combine(config.DataDirectory, "logs"));
        if (configError is not null) log.Write(LogLevel.Warning, "CONFIG", configError);

        try
        {
            var data = Path.Combine(config.DataDirectory, "data");
            using var db = EvidenceDatabase.Open(Path.Combine(data, "evidence.db"),
                message => log.Write(LogLevel.Info, "DATABASE", message));
            var decoys = new DecoyManager(new DecoyRegistry(db), "");
            var store = new EvidenceStore(db);
            var gate = new Lock();      // one SQLite connection: all access is serialised
            var pipeline = new CollectorPipeline(AppContext.BaseDirectory);
            var resolver = new ProcessResolver(() => DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64));
            using var source = new SecurityLogSource(pipeline, resolver, Path.Combine(data, "security.bookmark"), log);

            Check(decoys, pipeline, log);      // paths must be known before the first event
            var control = new MonitoringControl(source, Path.Combine(data, "paused"));
            if (!control.Paused) source.Start();
            Report(store, source, pipeline, control);
            var retention = new Retention(db);
            retention.Purge(DateTimeOffset.UtcNow, config.EventRetentionDays, config.AlertRetentionDays);
            // Optional Sysmon enrichment: off unless enabled in config.json.
            var buffer = new SysmonBuffer();
            var enrichment = new Enrichment(db);
            using var sysmon = !config.SysmonEnabled ? null : new SysmonSource(e =>
            {
                lock (gate)
                {
                    if (control.Paused) return;
                    buffer.Add(e);
                    foreach (var p in enrichment.AlertedProcesses())
                        if (buffer.Match(e, p) is { } match) enrichment.Attach(p, [match]);
                }
            }, log);
            sysmon?.Start();
            var pipe = new PipeServer(store, new EvidenceQueries(db), gate, log, new QuarantineRecords(db), new AllowlistRecords(db), control, retention, config);
            // The first failure ends the worker; it must not be hidden by the other loop still running.
            await await Task.WhenAny(
                ConsumeAsync(pipeline, resolver, store, gate, source, buffer, enrichment, log, stoppingToken),
                SysmonHealthAsync(sysmon, store, gate, stoppingToken),
                MaintainAsync(decoys, store, gate, pipeline, source, control, retention, config, log, stoppingToken),
                pipe.RunAsync(stoppingToken));
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            log.Write(LogLevel.Error, "SERVICE", $"Stopping after {ex.GetType().Name}.");
            throw;
        }
        log.Write(LogLevel.Info, "SERVICE", "Stopped.");
    }

    private static async Task ConsumeAsync(CollectorPipeline pipeline, ProcessResolver resolver, EvidenceStore store,
        Lock gate, SecurityLogSource source, SysmonBuffer buffer, Enrichment enrichment, StructuredLog log,
        CancellationToken stop)
    {
        await foreach (var item in pipeline.Events.ReadAllAsync(stop))
        {
            var process = resolver.Resolve(item.Event);
            var facts = ImageInspector.Inspect(process?.ImagePath);
            string? alert;
            lock (gate)
            {
                alert = store.Record(item.Event, process, facts);    // a failure here stops the service
                if (alert is not null && process is not null) enrichment.Attach(process, buffer.For(process));
            }
            if (alert is not null)
                log.Write(LogLevel.Info, "DECOY_READ", $"Record {item.Event.RecordId} stored in alert {alert}.");
            if (item.Bookmark is null) continue;
            try { source.SaveBookmark(item.Bookmark); }        // only after the evidence is committed
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                log.Write(LogLevel.Warning, "SOURCE", "Position could not be saved.");
            }
        }
    }

    private static async Task SysmonHealthAsync(SysmonSource? sysmon, EvidenceStore store, Lock gate,
        CancellationToken stop)
    {
        if (sysmon is null)
        {
            lock (gate) store.RemoveHealth("Sysmon");
            await Task.Delay(Timeout.Infinite, stop);
            return;
        }
        while (true)
        {
            lock (gate)
                store.SetHealth("Sysmon", sysmon.Failure is null ? "Active" : "Unavailable", sysmon.Failure, null,
                    DateTimeOffset.UtcNow);
            await Task.Delay(TimeSpan.FromSeconds(30), stop);
            if (sysmon.Failure is not null) sysmon.Start();
        }
    }

    private static async Task MaintainAsync(DecoyManager decoys, EvidenceStore store, Lock gate,
        CollectorPipeline pipeline, SecurityLogSource source, MonitoringControl control, Retention retention, AppConfig config,
        StructuredLog log, CancellationToken stop)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        var ticks = 0;
        while (await timer.WaitForNextTickAsync(stop))
        {
            lock (gate)
            {
                if (!control.Paused && source.Failure is not null) source.Start();
                Report(store, source, pipeline, control);
                if (++ticks % 10 != 0) continue;       // decoys and logs every 5 minutes
                Check(decoys, pipeline, log);
                retention.Purge(DateTimeOffset.UtcNow, config.EventRetentionDays, config.AlertRetentionDays);
            }
            log.Purge(config.DiagnosticsRetentionDays);
        }
    }

    private static void Report(EvidenceStore store, SecurityLogSource source, CollectorPipeline pipeline,
        MonitoringControl control)
    {
        var (status, info) = control.Paused ? ("Paused", "Paused by you. Reads are not being collected.")
            : source.Failure is { } failure ? ("Unavailable", failure)
            : pipeline.Dropped > 0 ? ("Degraded", $"{pipeline.Dropped} events lost since start: queue was full.")
            : source.HadGap ? ("Degraded", "Events may be missing from before this start.")
            : ("Active", (string?)null);
        store.SetHealth("SecurityLog", status, info, null, DateTimeOffset.UtcNow);
    }

    private static void Check(DecoyManager decoys, CollectorPipeline pipeline, StructuredLog log)
    {
        var checks = decoys.Verify();
        // Missing and modified decoys stay watched: the path is still registered.
        pipeline.SetDecoyPaths(checks.Select(c => c.Decoy.Path));
        var changed = checks.Count(c => c.Status != DecoyStatus.Active);
        log.Write(changed == 0 ? LogLevel.Info : LogLevel.Warning, "DECOYS",
            $"{checks.Count} checked, {changed} missing or modified.");
    }
}
