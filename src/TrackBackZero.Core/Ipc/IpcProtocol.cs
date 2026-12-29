using System.Buffers.Binary;
using System.Data.Common;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace TrackBackZero.Core.Ipc;

/// <summary>Request and response limits.</summary>
public static class IpcLimits
{
    public const string PipeName = "TrackBackZero";
    public const string ServiceName = "TrackBackZero";      // the Windows service (scripts/Common.ps1)
    public const int Version = 1;
    public const int MaxRequest = 64 * 1024;
    public const int MaxResponse = 1024 * 1024;
    public const int MaxClients = 4;
    public const int RequestsPerSecond = 20;
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record IpcRequest(int ProtocolVersion, string? RequestId, string? Command, JsonElement Payload);

public sealed record IpcResponse(
    int ProtocolVersion, string? RequestId, string Status, string? ErrorCode, object? Payload, string? Message = null);

/// <summary>Thrown by a command handler to return a catalogued error.</summary>
public sealed class IpcException(string code, string message) : Exception(message)
{
    public string Code { get; } = code;
}

/// <summary>A 4-byte little-endian length, then UTF-8 JSON.</summary>
public static class IpcFrame
{
    public static async Task<byte[]?> ReadAsync(Stream stream, int max, CancellationToken stop = default)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, stop);
        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > max) return null;       // refused before any allocation
        var body = new byte[length];
        await stream.ReadExactlyAsync(body, stop);
        return body;
    }

    public static async Task WriteAsync(Stream stream, byte[] body, CancellationToken stop = default)
    {
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, body.Length);
        await stream.WriteAsync(header, stop);
        await stream.WriteAsync(body, stop);
        await stream.FlushAsync(stop);
    }
}

/// <summary>Validates a request and runs one allowlisted command. The caller's identity is checked by the pipe server.</summary>
public sealed class IpcRouter(
    IReadOnlyDictionary<string, Func<JsonElement, object>> commands, Func<DateTimeOffset> clock,
    Action<string>? logFailure = null)
{
    private const int Remembered = 10_000;
    private readonly HashSet<Guid> _seen = [];
    private readonly Queue<Guid> _order = new();
    private readonly Queue<DateTimeOffset> _window = new();
    private readonly Lock _gate = new();

    public static byte[] Error(string? requestId, string code, string message) => Encode(
        new IpcResponse(IpcLimits.Version, requestId, "error", code, null, message));

    public byte[] Handle(byte[]? request)
    {
        if (request is null || request.Length == 0 || request.Length > IpcLimits.MaxRequest)
            return Error(null, "ERR_INVALID_PAYLOAD", "The message is empty or too large.");
        IpcRequest? r;
        try { r = JsonSerializer.Deserialize<IpcRequest>(request, IpcLimits.Json); }
        catch (JsonException) { return Error(null, "ERR_INVALID_PAYLOAD", "The message is not valid."); }
        if (r is null || !Guid.TryParse(r.RequestId, out var id))
            return Error(null, "ERR_INVALID_PAYLOAD", "A request ID is required.");
        var requestId = r.RequestId;
        if (r.ProtocolVersion != IpcLimits.Version)
            return Error(requestId, "ERR_UNSUPPORTED_PROTOCOL", "Update and restart TrackBack Zero.");

        lock (_gate)
        {
            var now = clock();
            while (_window.Count > 0 && now - _window.Peek() >= TimeSpan.FromSeconds(1)) _window.Dequeue();
            // The catalog has no rate-limit code, so an excess request is refused as invalid.
            if (_window.Count >= IpcLimits.RequestsPerSecond)
                return Error(requestId, "ERR_INVALID_PAYLOAD", "Too many requests. Try again shortly.");
            _window.Enqueue(now);
            if (!_seen.Add(id)) return Error(requestId, "ERR_REQUEST_REPLAYED", "This request was already received.");
            _order.Enqueue(id);
            if (_order.Count > Remembered) _seen.Remove(_order.Dequeue());
        }

        if (r.Command is null || !commands.TryGetValue(r.Command, out var handler))
            return Error(requestId, "ERR_UNKNOWN_COMMAND", "This command is not supported.");
        if (r.Payload.ValueKind != JsonValueKind.Object)
            return Error(requestId, "ERR_INVALID_PAYLOAD", "The payload must be an object.");

        try
        {
            var body = Encode(new IpcResponse(IpcLimits.Version, requestId, "ok", null, handler(r.Payload)));
            return body.Length <= IpcLimits.MaxResponse ? body
                : Error(requestId, "ERR_INTERNAL", "The result is too large to send.");
        }
        catch (IpcException ex) { return Error(requestId, ex.Code, ex.Message); }
        catch (DbException) { return Error(requestId, "ERR_DATABASE_UNAVAILABLE", "The evidence database is unavailable."); }
        catch (Exception ex)
        {
            logFailure?.Invoke($"{r.Command} failed ({ex.GetType().Name}), request {requestId}.");
            return Error(requestId, "ERR_INTERNAL", $"Unexpected failure. Reference {requestId}.");
        }
    }

    private static byte[] Encode(IpcResponse response) =>
        JsonSerializer.SerializeToUtf8Bytes(response, IpcLimits.Json);
}
