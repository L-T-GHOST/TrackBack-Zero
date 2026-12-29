using System.Threading.Channels;

namespace TrackBackZero.Core.Events;

public sealed record CollectedEvent(FileAccessEvent Event, string? Bookmark);

/// <summary>
/// Filters raw 4663 records down to reads of registered decoys and queues them.
/// The queue is bounded: when it is full the event is counted as lost so the gap can be shown.
/// </summary>
public sealed class CollectorPipeline
{
    private readonly Channel<CollectedEvent> _queue;
    private readonly string _ownPrefix;
    private volatile HashSet<string> _decoys = new(StringComparer.OrdinalIgnoreCase);
    private long _accepted, _dropped, _unparsed;

    /// <param name="ownDirectory">The admin-only install folder. Reads by our own programs are ignored.</param>
    public CollectorPipeline(string ownDirectory, int capacity = 1000)
    {
        _ownPrefix = ownDirectory.TrimEnd('\\', '/') + "\\";
        _queue = Channel.CreateBounded<CollectedEvent>(capacity);
    }

    public ChannelReader<CollectedEvent> Events => _queue.Reader;
    public long Accepted => Interlocked.Read(ref _accepted);
    public long Dropped => Interlocked.Read(ref _dropped);
    public long Unparsed => Interlocked.Read(ref _unparsed);

    public void SetDecoyPaths(IEnumerable<string> paths) =>
        _decoys = new HashSet<string>(paths, StringComparer.OrdinalIgnoreCase);

    public bool Offer(string? xml, string? bookmark = null)
    {
        if (!Event4663Parser.TryParse(xml, out var e))
        {
            Interlocked.Increment(ref _unparsed);
            return false;
        }
        if (!e!.IncludesReadData || !_decoys.Contains(e.ObjectName)) return false;
        if (e.ProcessName?.StartsWith(_ownPrefix, StringComparison.OrdinalIgnoreCase) == true) return false;

        if (!_queue.Writer.TryWrite(new CollectedEvent(e, bookmark)))
        {
            Interlocked.Increment(ref _dropped);
            return false;
        }
        Interlocked.Increment(ref _accepted);
        return true;
    }
}
