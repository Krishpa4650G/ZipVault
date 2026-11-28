using ZipVault.Core.Exceptions;
using ZipVault.Core.Security;
using ZipVault.Core.ZipFormat;

namespace ZipVault.Core.Engine;

/// <summary>
/// A pre-validated entry ordered by <see cref="ZipEntryInfo.LocalHeaderOffset"/> with its
/// sanitized destination path and exact compressed payload byte span.
/// </summary>
public sealed record PlannedEntry(
    ZipEntryInfo Entry,
    string ResolvedTargetPath,
    ulong DataOffset,
    ulong PayloadEndOffset);

/// <summary>
/// Result of scanning and validating an archive before any in-place truncation begins.
/// </summary>
public sealed record PreflightReport(
    string ArchivePath,
    string DestinationRoot,
    ulong ArchiveSizeBytes,
    ulong TotalUncompressedBytes,
    ulong LargestEntryUncompressedBytes,
    ulong SafetyReserveBytes,
    ulong ZipVaultRequiredHeadroomBytes,
    ulong StandardUnzipRequiredBytes,
    ulong EstimatedSpaceSavedBytes,
    ulong AvailableDriveBytes,
    string DriveFormat,
    bool HasEnoughSpace,
    IReadOnlyList<PlannedEntry> OrderedEntries);

/// <summary>
/// Performs pre-flight security, format, filesystem, and disk-space analysis without modifying the archive.
/// </summary>
public static class PreflightAnalyzer
{
    public const ulong DefaultSafetyReserveBytes = 256UL * 1024UL * 1024UL; // 256 MiB
    private const ulong Fat32MaxFileSizeBytes = 4_294_967_295UL;

    public static PreflightReport Analyze(
        string archivePath,
        string destinationRoot,
        ulong safetyReserveBytes = DefaultSafetyReserveBytes,
        bool throwIfInsufficientSpace = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(archivePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationRoot);

        (ulong availableBytes, string driveFormat) = QueryDestinationDrive(destinationRoot);

        using var stream = new FileStream(
            archivePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 65536);

        return Analyze(
            stream,
            archivePath,
            destinationRoot,
            safetyReserveBytes,
            availableBytes,
            driveFormat,
            throwIfInsufficientSpace);
    }

    internal static PreflightReport Analyze(
        Stream archiveStream,
        string archivePath,
        string destinationRoot,
        ulong safetyReserveBytes,
        ulong availableDriveBytes,
        string driveFormat,
        bool throwIfInsufficientSpace = true)
    {
        ArgumentNullException.ThrowIfNull(archiveStream);

        ZipArchiveMetadata metadata = Zip64Parser.Parse(archiveStream);
        bool isFat32 = driveFormat.Equals("FAT32", StringComparison.OrdinalIgnoreCase);

        var sorted = metadata.Entries
            .OrderBy(static e => e.LocalHeaderOffset)
            .ToArray();

        var planned = new List<PlannedEntry>(sorted.Length);
        ulong totalUncompressed = 0;
        ulong largestEntry = 0;
        ulong prevPayloadEnd = 0;

        for (int i = 0; i < sorted.Length; i++)
        {
            ZipEntryInfo entry = sorted[i];

            if (entry.IsEncrypted)
            {
                throw new ZipFormatException(
                    "Encrypted ZIP entries are not supported.",
                    entry.RawFileName,
                    "ENCRYPTION_UNSUPPORTED");
            }

            if (entry.CompressionMethod is not (0 or 8))
            {
                throw new ZipFormatException(
                    $"Compression method {entry.CompressionMethod} is not supported (only Store/0 and Deflate/8).",
                    entry.RawFileName,
                    "COMPRESSION_UNSUPPORTED");
            }

            string resolvedPath = PathSanitizer.SanitizeAndResolve(destinationRoot, entry);

            if (isFat32 && !entry.IsDirectory && entry.UncompressedSize > Fat32MaxFileSizeBytes)
            {
                throw new ZipFormatException(
                    $"FAT32 destination cannot store file larger than 4 GB ({entry.UncompressedSize:N0} bytes).",
                    entry.RawFileName,
                    "FAT32_FILE_TOO_LARGE");
            }

            ulong dataOffset = Zip64Parser.ReadLocalDataOffset(archiveStream, entry);
            ulong payloadEnd = dataOffset + entry.CompressedSize;

            if (i > 0 && entry.LocalHeaderOffset < prevPayloadEnd)
            {
                throw new ZipSecurityException(
                    $"Entry byte range overlaps previous entry (previous end {prevPayloadEnd} > local header {entry.LocalHeaderOffset}).",
                    entry.RawFileName,
                    "OVERLAPPING_ENTRIES");
            }

            if (payloadEnd > metadata.CentralDirectoryOffset)
            {
                throw new ZipSecurityException(
                    $"Entry payload end ({payloadEnd}) overlaps Central Directory offset ({metadata.CentralDirectoryOffset}).",
                    entry.RawFileName,
                    "OVERLAPPING_ENTRIES");
            }

            prevPayloadEnd = payloadEnd;
            planned.Add(new PlannedEntry(entry, resolvedPath, dataOffset, payloadEnd));

            if (!entry.IsDirectory)
            {
                totalUncompressed = SaturatingAdd(totalUncompressed, entry.UncompressedSize);
                if (entry.UncompressedSize > largestEntry)
                {
                    largestEntry = entry.UncompressedSize;
                }
            }
        }

        ulong archiveSize = (ulong)Math.Max(0L, metadata.ArchiveSizeBytes);
        ulong requiredHeadroom = SaturatingAdd(largestEntry, safetyReserveBytes);
        ulong standardRequired = SaturatingAdd(archiveSize, totalUncompressed);
        ulong estimatedSaved = standardRequired > requiredHeadroom
            ? standardRequired - requiredHeadroom
            : 0UL;
        bool hasEnoughSpace = availableDriveBytes >= requiredHeadroom;

        if (throwIfInsufficientSpace && !hasEnoughSpace)
        {
            throw new InsufficientSpaceException(
                requiredHeadroom,
                availableDriveBytes,
                Path.GetPathRoot(Path.GetFullPath(destinationRoot)));
        }

        return new PreflightReport(
            ArchivePath: archivePath,
            DestinationRoot: Path.GetFullPath(destinationRoot),
            ArchiveSizeBytes: archiveSize,
            TotalUncompressedBytes: totalUncompressed,
            LargestEntryUncompressedBytes: largestEntry,
            SafetyReserveBytes: safetyReserveBytes,
            ZipVaultRequiredHeadroomBytes: requiredHeadroom,
            StandardUnzipRequiredBytes: standardRequired,
            EstimatedSpaceSavedBytes: estimatedSaved,
            AvailableDriveBytes: availableDriveBytes,
            DriveFormat: driveFormat,
            HasEnoughSpace: hasEnoughSpace,
            OrderedEntries: planned);
    }

    internal static (ulong AvailableBytes, string DriveFormat) QueryDestinationDrive(string destinationRoot)
    {
        string? root = Path.GetPathRoot(Path.GetFullPath(destinationRoot));
        if (string.IsNullOrWhiteSpace(root) || root.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return (ulong.MaxValue, "Unknown");
        }

        try
        {
            var drive = new DriveInfo(root);
            return ((ulong)Math.Max(0L, drive.AvailableFreeSpace), drive.DriveFormat);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            return (ulong.MaxValue, "Unknown");
        }
    }

    internal static ulong SaturatingAdd(ulong a, ulong b) =>
        ulong.MaxValue - a < b ? ulong.MaxValue : a + b;
}
