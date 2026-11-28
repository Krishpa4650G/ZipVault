using ZipVault.Core.Exceptions;
using ZipVault.Core.ZipFormat;

namespace ZipVault.Core.Security;

/// <summary>
/// Validates and resolves ZIP entry paths against Windows/filesystem traversal and device-name attacks.
/// </summary>
public static class PathSanitizer
{
    private static readonly HashSet<string> ReservedDeviceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    private static readonly HashSet<char> InvalidSegmentChars =
        [.. Path.GetInvalidFileNameChars()];

    public static bool IsSymlink(uint externalAttributes)
    {
        uint unixMode = (externalAttributes >> 16) & 0xF000U;
        bool isUnixSymlink = unixMode == 0xA000U;
        bool isWindowsReparsePoint = (externalAttributes & 0x0400U) != 0;
        return isUnixSymlink || isWindowsReparsePoint;
    }

    public static string SanitizeAndResolve(string destinationRoot, ZipEntryInfo entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (IsSymlink(entry.ExternalAttributes))
        {
            throw new ZipSecurityException(
                "Symbolic links / reparse points are blocked for security.",
                entry.RawFileName,
                "SYMLINK_BLOCKED");
        }

        return SanitizeAndResolve(destinationRoot, entry.RawFileName, entry.IsDirectory);
    }

    public static string SanitizeAndResolve(string destinationRoot, string rawEntryPath, bool isDirectory = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationRoot);

        if (string.IsNullOrWhiteSpace(rawEntryPath))
        {
            throw new ZipSecurityException("Entry path cannot be empty.", rawEntryPath, "EMPTY_ENTRY_PATH");
        }

        if (rawEntryPath.StartsWith('/') || rawEntryPath.StartsWith('\\') || rawEntryPath.Contains(':'))
        {
            throw new ZipSecurityException(
                "Rooted paths, drive prefixes, UNC paths, and NTFS Alternate Data Streams (':') are blocked.",
                rawEntryPath,
                "ZIP_SLIP");
        }

        foreach (char ch in rawEntryPath)
        {
            if (ch < 0x20)
            {
                throw new ZipSecurityException(
                    "Entry path contains invalid control or null characters.",
                    rawEntryPath,
                    "INVALID_PATH_CHAR");
            }
        }

        string trimmed = isDirectory ? rawEntryPath.TrimEnd('/', '\\') : rawEntryPath;
        if (trimmed.Length == 0)
        {
            throw new ZipSecurityException("Directory entry resolves to destination root.", rawEntryPath, "ZIP_SLIP");
        }

        string[] segments = trimmed.Split(['/', '\\'], StringSplitOptions.None);
        for (int i = 0; i < segments.Length; i++)
        {
            string seg = segments[i];
            if (seg.Length == 0 || seg is "." or "..")
            {
                throw new ZipSecurityException(
                    $"Invalid or traversing path segment '{seg}'.",
                    rawEntryPath,
                    "ZIP_SLIP");
            }

            if (seg.EndsWith('.') || seg.EndsWith(' '))
            {
                throw new ZipSecurityException(
                    $"Path segment '{seg}' ends with a trailing dot or space.",
                    rawEntryPath,
                    "INVALID_PATH_SEGMENT");
            }

            foreach (char ch in seg)
            {
                if (InvalidSegmentChars.Contains(ch))
                {
                    throw new ZipSecurityException(
                        $"Path segment '{seg}' contains invalid character '{ch}'.",
                        rawEntryPath,
                        "INVALID_PATH_CHAR");
                }
            }

            int dotIdx = seg.IndexOf('.');
            string baseName = dotIdx >= 0 ? seg[..dotIdx] : seg;
            if (ReservedDeviceNames.Contains(baseName))
            {
                throw new ZipSecurityException(
                    $"Path segment '{seg}' uses a reserved Windows device name.",
                    rawEntryPath,
                    "RESERVED_DEVICE_NAME");
            }
        }

        string normalizedRoot = Path.GetFullPath(destinationRoot)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            + Path.DirectorySeparatorChar;

        string relative = string.Join(Path.DirectorySeparatorChar, segments);
        string resolved = Path.GetFullPath(Path.Combine(normalizedRoot, relative));

        if (!resolved.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase))
        {
            throw new ZipSecurityException(
                "Resolved path escapes the destination directory.",
                rawEntryPath,
                "ZIP_SLIP");
        }

        return ApplyLongPathPrefix(resolved);
    }

    public static string ApplyLongPathPrefix(string fullPath)
    {
        if (!OperatingSystem.IsWindows() || fullPath.Length < 240 || fullPath.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return fullPath;
        }

        return fullPath.StartsWith(@"\\", StringComparison.Ordinal)
            ? string.Concat(@"\\?\UNC\", fullPath.AsSpan(2))
            : string.Concat(@"\\?\", fullPath);
    }

    /// <summary>
    /// Verifies no existing ancestor directory between <paramref name="destinationRoot"/> and
    /// <paramref name="resolvedTargetPath"/> is an NTFS junction or symlink reparse point.
    /// </summary>
    public static void EnsureNoReparsePointAncestors(string destinationRoot, string resolvedTargetPath)
    {
        string normalizedRoot = Path.GetFullPath(destinationRoot)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        string cleanTarget = resolvedTargetPath.StartsWith(@"\\?\UNC\", StringComparison.Ordinal)
            ? @"\\" + resolvedTargetPath[8..]
            : resolvedTargetPath.StartsWith(@"\\?\", StringComparison.Ordinal)
                ? resolvedTargetPath[4..]
                : resolvedTargetPath;

        string? current = Path.GetDirectoryName(cleanTarget);
        while (!string.IsNullOrEmpty(current) && current.Length >= normalizedRoot.Length)
        {
            if (Directory.Exists(current))
            {
                FileAttributes attrs = File.GetAttributes(current);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    throw new ZipSecurityException(
                        $"Existing directory '{current}' is a symlink or junction reparse point.",
                        resolvedTargetPath,
                        "REPARSE_ESCAPE_BLOCKED");
                }
            }

            if (string.Equals(current.TrimEnd(Path.DirectorySeparatorChar), normalizedRoot, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            current = Path.GetDirectoryName(current);
        }
    }
}
