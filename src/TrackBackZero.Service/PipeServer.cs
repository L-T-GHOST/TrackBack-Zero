using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using TrackBackZero.Core.Configuration;
using TrackBackZero.Core.Diagnostics;
using TrackBackZero.Core.Events;
using TrackBackZero.Core.Ipc;
using TrackBackZero.Core.Response;
using TrackBackZero.Data;

namespace TrackBackZero.Service;

/// <summary>Local named pipe for the one user who installed monitoring. No network clients.</summary>
internal sealed class PipeServer(EvidenceStore store, EvidenceQueries queries, Lock gate, StructuredLog log,
    QuarantineRecords records, AllowlistRecords allow, MonitoringControl control,
    Retention retention, AppConfig config)
{
    private readonly AsyncLocal<NamedPipeServerStream?> _caller = new();
    private readonly QuarantineRecords _records = records;
    private readonly AllowlistRecords _allow = allow;
    private readonly MonitoringControl _control = control;
    private QuarantineService? _quarantine;

    public async Task RunAsync(CancellationToken stop)
    {
        var allowedUserSid = config.AllowedUserSid;
        if (string.IsNullOrWhiteSpace(allowedUserSid))
        {
            log.Write(LogLevel.Warning, "IPC", "No allowed user is configured: the interface cannot connect.");
            await Task.Delay(Timeout.Infinite, stop);
            return;
        }
        var allowed = new SecurityIdentifier(allowedUserSid);
        _quarantine = new QuarantineService(_records, Path.Combine(config.DataDirectory, "data", "quarantine"),
            config.UserProfileDirectory,
            [AppContext.BaseDirectory, config.DataDirectory], OnLocalNtfs,
            work => _caller.Value!.RunAsClient(() => work()), () => DateTimeOffset.UtcNow);
        lock (gate)
        {
            var settled = _quarantine.Recover();
            if (settled > 0) log.Write(LogLevel.Warning, "RESPONSE",
                $"{settled} interrupted quarantine action(s) settled. Check the Quarantine tab and for *.tbz-* files.");
        }
        var router = new IpcRouter(Commands(), () => DateTimeOffset.UtcNow,
            message => log.Write(LogLevel.Warning, "IPC", message));

        // All instances are created once and reused, so the pipe name is never released while running.
        var pipes = new List<NamedPipeServerStream>();
        try
        {
            for (var i = 0; i < IpcLimits.MaxClients; i++) pipes.Add(Create(allowed, first: i == 0));
            await Task.WhenAll(pipes.Select(p => ServeAsync(p, router, allowed, stop)));
        }
        finally
        {
            foreach (var pipe in pipes) pipe.Dispose();
        }
    }

    private Dictionary<string, Func<JsonElement, object>> Commands() => new(StringComparer.Ordinal)
    {
        ["GetHealth"] = p => Locked(p, () => new HealthView(store.Health()
            .Select(h => new SourceHealth(h.Source, h.Status, h.LastEventUtc, h.Info, h.UpdatedUtc)).ToList())),
        ["GetDashboard"] = p => Locked(p, queries.Dashboard),
        ["GetDecoys"] = p => Locked(p, queries.Decoys),
        ["GetAlert"] = p =>
        {
            if (!p.TryGetProperty("alertId", out var v) || v.ValueKind != JsonValueKind.String
                || !Guid.TryParseExact(v.GetString(), "N", out _) || p.EnumerateObject().Count() != 1)
                throw new IpcException("ERR_INVALID_PAYLOAD", "An alert ID is required.");
            AlertDetail detail;
            lock (gate)
                detail = queries.Alert(v.GetString()!)
                    ?? throw new IpcException("ERR_INVALID_PAYLOAD", "That alert does not exist.");
            return detail with { Origin = FileOrigin.Describe(detail.Alert.Program) };
        },
        ["GetSettings"] = p => Locked(p, () => new SettingsView(_control.Paused, config.CommandLineCaptureEnabled,
            config.SysmonEnabled, config.EventRetentionDays, config.AlertRetentionDays, config.DiagnosticsRetentionDays,
            config.QuarantineEnabled)),
        ["SetMonitoringState"] = p =>
        {
            if (!p.TryGetProperty("paused", out var v) || v.ValueKind is not (JsonValueKind.True or JsonValueKind.False)
                || p.EnumerateObject().Count() != 1)
                throw new IpcException("ERR_INVALID_PAYLOAD", "The request is incomplete.");
            var paused = v.ValueKind == JsonValueKind.True;
            lock (gate)
            {
                _control.Set(paused);
                _allow.Record(paused ? "Pause" : "Resume", null, config.AllowedUserSid!, DateTimeOffset.UtcNow);
                store.SetHealth("SecurityLog", paused ? "Paused" : "Degraded",
                    paused ? "Paused by you. Reads are not being collected." : "Resumed. Reads made while paused are missing.",
                    null, DateTimeOffset.UtcNow);
            }
            log.Write(LogLevel.Warning, "GAP", paused ? "Monitoring paused by the user." : "Monitoring resumed by the user.");
            return new ActionDone("");
        },
        ["DeleteAlert"] = p => Feedback(p, "alertId", 1, id => retention.Delete(id, DateTimeOffset.UtcNow)),
        ["ClearHistory"] = p => Locked(p, () =>
        {
            retention.Clear(DateTimeOffset.UtcNow);
            log.Write(LogLevel.Warning, "RETENTION", "The user deleted the alert history.");
            return new ActionDone("");
        }),
        ["RecordExport"] = p => Feedback(p, "alertId", 1,
            id => _allow.Record("Export", id, config.AllowedUserSid!, DateTimeOffset.UtcNow)),
        ["GetAllowlist"] = p => Locked(p, _allow.List),
        ["MarkAlertBenign"] = p =>
        {
            var remember = p.TryGetProperty("remember", out var r) && r.ValueKind == JsonValueKind.True;
            var known = p.TryGetProperty("remember", out r) && r.ValueKind is JsonValueKind.True or JsonValueKind.False;
            return Feedback(p, "alertId", known ? 2 : -1,
                id => _allow.MarkBenign(id, remember, config.AllowedUserSid!, DateTimeOffset.UtcNow));
        },
        ["UndoBenign"] = p => Feedback(p, "alertId", 1, id => _allow.Undo(id, config.AllowedUserSid!, DateTimeOffset.UtcNow)),
        ["RevokeAllow"] = p => Feedback(p, "entryId", 1, id => _allow.Revoke(id, config.AllowedUserSid!, DateTimeOffset.UtcNow)),
        ["GetQuarantineItems"] = p => Locked(p, _records.List),
        ["PrepareQuarantine"] = p => Act(p, "alertId", id => _quarantine!.PrepareQuarantine(id)),
        ["ConfirmQuarantine"] = p => Act(p, "token", t => new ActionDone(_quarantine!.ConfirmQuarantine(t, config.AllowedUserSid!))),
        ["PrepareRestore"] = p => Act(p, "itemId", id => _quarantine!.PrepareRestore(id, newName: false)),
        ["PrepareRestoreAsCopy"] = p => Act(p, "itemId", id => _quarantine!.PrepareRestore(id, newName: true)),
        ["ConfirmRestore"] = p => Act(p, "token", t => { _quarantine!.ConfirmRestore(t, config.AllowedUserSid!); return new ActionDone(""); }),
    };

    private object Feedback(JsonElement payload, string name, int properties, Action<string> change)
    {
        if (!payload.TryGetProperty(name, out var v) || v.ValueKind != JsonValueKind.String
            || !Guid.TryParseExact(v.GetString(), "N", out _) || payload.EnumerateObject().Count() != properties)
            throw new IpcException("ERR_INVALID_PAYLOAD", "The request is incomplete.");
        lock (gate) change(v.GetString()!);
        log.Write(LogLevel.Info, "FEEDBACK", "A decision about an alert was recorded.");
        return new ActionDone(v.GetString()!);
    }

    /// <summary>Response actions take exactly one hexadecimal value: never a path.</summary>
    private object Act(JsonElement payload, string name, Func<string, object> action)
    {
        if (!config.QuarantineEnabled)
            throw new IpcException("ERR_FILE_NOT_ELIGIBLE", "Quarantine is turned off until its security review is done.");
        if (!payload.TryGetProperty(name, out var v) || v.ValueKind != JsonValueKind.String
            || v.GetString() is not { Length: 32 or 64 } value || !value.All(char.IsAsciiHexDigit)
            || payload.EnumerateObject().Count() != 1)
            throw new IpcException("ERR_INVALID_PAYLOAD", "The request is incomplete.");
        lock (gate)
        {
            var result = action(value);
            log.Write(LogLevel.Info, "RESPONSE", $"{name} action completed.");
            return result;
        }
    }

    private static bool OnLocalNtfs(string path)
    {
        var drive = new DriveInfo(Path.GetPathRoot(path)!);
        return drive.DriveType == DriveType.Fixed && drive.DriveFormat == "NTFS";
    }

    private object Locked(JsonElement payload, Func<object> read)
    {
        if (payload.EnumerateObject().Any())
            throw new IpcException("ERR_INVALID_PAYLOAD", "This command takes no values.");
        lock (gate) return read();
    }

    private static NamedPipeServerStream Create(SecurityIdentifier allowed, bool first)
    {
        var security = new PipeSecurity();
        security.SetOwner(WindowsIdentity.GetCurrent().User!);      // the app checks this before sending
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(allowed,
            PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User!,
            PipeAccessRights.FullControl, AccessControlType.Allow));
        var options = PipeOptions.Asynchronous | (first ? PipeOptions.FirstPipeInstance : PipeOptions.None);
        return NamedPipeServerStreamAcl.Create(IpcLimits.PipeName, PipeDirection.InOut, IpcLimits.MaxClients,
            PipeTransmissionMode.Byte, options, 0, 0, security);
    }

    private async Task ServeAsync(NamedPipeServerStream pipe, IpcRouter router, SecurityIdentifier allowed,
        CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            try
            {
                await pipe.WaitForConnectionAsync(stop);
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(stop);
                limit.CancelAfter(TimeSpan.FromSeconds(10));    // an idle client cannot hold a slot
                var request = await IpcFrame.ReadAsync(pipe, IpcLimits.MaxRequest, limit.Token);

                // Identity comes from Windows, never from the message. Valid only after the first read.
                SecurityIdentifier? caller = null;
                pipe.RunAsClient(() => caller = WindowsIdentity.GetCurrent().User);
                byte[] reply;
                if (caller != allowed)
                {
                    log.Write(LogLevel.Warning, "IPC", "A caller that is not permitted was refused.");
                    reply = IpcRouter.Error(null, "ERR_UNAUTHORISED_CLIENT", "This account may not use TrackBack Zero.");
                }
                else
                {
                    _caller.Value = pipe;
                    reply = router.Handle(request);
                }

                await IpcFrame.WriteAsync(pipe, reply, limit.Token);
                // Wait for the client to close, so the reply is not discarded by Disconnect.
                _ = await pipe.ReadAsync(new byte[1], limit.Token);
            }
            catch (OperationCanceledException) when (!stop.IsCancellationRequested) { }
            catch (Exception ex) when (ex is not OperationCanceledException)    // never stop monitoring
            {
                log.Write(LogLevel.Warning, "IPC", $"Connection dropped ({ex.GetType().Name}).");
            }
            finally
            {
                if (pipe.IsConnected || !stop.IsCancellationRequested)
                    try { pipe.Disconnect(); }
                    catch (InvalidOperationException) { }
            }
        }
    }
}
