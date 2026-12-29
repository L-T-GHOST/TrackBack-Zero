using System.Security.Cryptography;

namespace TrackBackZero.Core.Response;

/// <summary>What the user saw in the preview. The confirmation can only do exactly this.</summary>
public sealed record PendingAction(string Action, string SubjectId, string Source, string Destination, string Sha256);

/// <summary>One use, two minutes.</summary>
public sealed class ConfirmTokens(Func<DateTimeOffset> clock)
{
    private readonly Dictionary<string, (PendingAction Action, DateTimeOffset Expires)> _open = [];
    private readonly Lock _gate = new();

    public string Issue(PendingAction action)
    {
        var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        lock (_gate)
        {
            foreach (var old in _open.Where(x => x.Value.Expires <= clock()).Select(x => x.Key).ToList()) _open.Remove(old);
            if (_open.Count >= 20) _open.Clear();
            _open[token] = (action, clock().AddMinutes(2));
        }
        return token;
    }

    public PendingAction? Take(string token, string action)
    {
        lock (_gate)
        {
            if (!_open.Remove(token, out var entry)) return null;
            return entry.Expires > clock() && entry.Action.Action == action ? entry.Action : null;
        }
    }
}
