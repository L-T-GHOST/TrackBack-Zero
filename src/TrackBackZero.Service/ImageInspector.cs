using System.Security.Cryptography;
using TrackBackZero.Core.Events;
using TrackBackZero.Core.Rules;
using TrackBackZero.Data;

namespace TrackBackZero.Service;

/// <summary>Hash, signature and Mark-of-the-Web of the reader. Anything unreadable stays "Unavailable".</summary>
internal static class ImageInspector
{
    private const long MaxBytes = 512L * 1024 * 1024;

    public static ImageFacts Inspect(string? path)
    {
        if (!FileOrigin.IsLocal(path)) return new ImageFacts(null, SignerStatus.Unavailable);
        try
        {
            // Shared for reading only, so the content cannot change between hashing and checking.
            using var file = new FileStream(path!, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (file.Length > MaxBytes) return new ImageFacts(null, SignerStatus.Unavailable);
            var hash = Convert.ToHexString(SHA256.HashData(file)).ToLowerInvariant();
            var (status, publisher) = Authenticode.Check(file);
            return new ImageFacts(hash, status, publisher, FileOrigin.IsFromInternet(FileOrigin.ReadZone(path!)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new ImageFacts(null, SignerStatus.Unavailable);
        }
    }
}
