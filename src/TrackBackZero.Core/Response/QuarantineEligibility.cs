namespace TrackBackZero.Core.Response;

/// <summary>Which files may be moved. Everything else is refused.</summary>
public static class QuarantineEligibility
{
    /// <returns>Null when eligible, otherwise the reason shown to the user.</returns>
    public static string? Refusal(string? path, string? userProfile, IReadOnlyList<string> excluded,
        Func<string, bool> onLocalNtfsDisk)
    {
        if (string.IsNullOrEmpty(userProfile)) return "No user folder is configured.";
        if (string.IsNullOrEmpty(path) || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal))
            return "Only a file on this computer can be quarantined.";
        // Rejects "..", trailing dots and other spellings that would dodge the folder checks.
        if (!string.Equals(Path.GetFullPath(path), path, StringComparison.Ordinal) || path.LastIndexOf(':') > 1)
            return "The file path is not in its plain form.";
        if (!path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return "Only .exe files can be quarantined.";
        if (!Inside(path, userProfile)) return "Only programs inside your own user folder can be quarantined.";
        if (excluded.Any(e => Inside(path, e))) return "TrackBack Zero and system folders are protected.";
        if (!onLocalNtfsDisk(path)) return "The disk is not a local NTFS disk.";

        var file = new FileInfo(path);
        if (!file.Exists) return "The file is no longer there.";
        // A link anywhere on the way could point somewhere else.
        for (FileSystemInfo? item = file; item is not null && Inside(item.FullName, userProfile);
             item = item is FileInfo f ? f.Directory : ((DirectoryInfo)item).Parent)
            if ((item.Attributes & FileAttributes.ReparsePoint) != 0) return "Links and redirected folders are refused.";
        return null;
    }

    private static bool Inside(string path, string folder) => folder.Length > 0 && path.StartsWith(
        Path.TrimEndingDirectorySeparator(folder) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
}
