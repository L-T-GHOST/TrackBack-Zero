using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;

namespace TrackBackZero.Core.Ipc;

/// <summary>One connection per request.</summary>
public sealed class IpcClient
{
    public async Task<T> SendAsync<T>(string command, object? payload = null)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        // Impersonation lets the service move or restore a file with this user's own rights, never more.
        await using var pipe = new NamedPipeClientStream(".", IpcLimits.PipeName, PipeDirection.InOut,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation);
        await pipe.ConnectAsync(timeout.Token);
        RequireService(pipe);          // before anything is sent: the server cannot act as us until it reads
        var requestId = Guid.NewGuid().ToString();
        await IpcFrame.WriteAsync(pipe, JsonSerializer.SerializeToUtf8Bytes(
            new { protocolVersion = IpcLimits.Version, requestId, command, payload = payload ?? new { } },
            IpcLimits.Json), timeout.Token);
        var body = await IpcFrame.ReadAsync(pipe, IpcLimits.MaxResponse, timeout.Token)
            ?? throw new IpcException("ERR_INTERNAL", "The service sent an unreadable reply.");

        using var reply = JsonDocument.Parse(body);
        var root = reply.RootElement;
        if (root.GetProperty("status").GetString() != "ok")
            throw new IpcException(root.GetProperty("errorCode").GetString() ?? "ERR_INTERNAL",
                root.GetProperty("message").GetString() ?? "The request failed.");
        if (root.GetProperty("requestId").GetString() != requestId)
            throw new IpcException("ERR_INTERNAL", "The reply does not match the request.");
        return root.GetProperty("payload").Deserialize<T>(IpcLimits.Json)
            ?? throw new IpcException("ERR_INTERNAL", "The reply was empty.");
    }

    /// <summary>
    /// Refuses a pipe that the service did not create. A program that takes the name while the service is
    /// stopped owns its pipe as itself and cannot give it the service's identity.
    /// </summary>
    private static void RequireService(NamedPipeClientStream pipe)
    {
        if (!OperatingSystem.IsWindows()) return;          // the pipe and the service exist only on Windows
        var trusted = false;
        try
        {
            var service = new NTAccount("NT SERVICE", IpcLimits.ServiceName).Translate(typeof(SecurityIdentifier));
            trusted = service.Equals(pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)));
        }
        catch (IdentityNotMappedException) { }             // the service is not installed
        if (!trusted) throw new IpcException("ERR_UNTRUSTED_SERVICE",
            "The program answering is not the TrackBack Zero service. Nothing was sent to it.");
    }
}
