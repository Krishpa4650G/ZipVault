using ZipVault.Core.Exceptions;
using ZipVault.Core.Security;

namespace ZipVault.Core.Engine;

/// <summary>
/// Live progress snapshot emitted after chunks and after each archive truncation boundary.
/// </summary>
public sealed record ExtractionProgress(
    int CompletedEntries,
    int TotalEntries,
    string CurrentEntryPath,
    ulong ExtractedBytes,
    ulong TotalUncompressedBytes,
    ulong OriginalArchiveBytes,
    ulong CurrentArchiveBytes,
    ulong SpaceReclaimedBytes);

/// <summary>
/// Summary returned upon successful in-place extraction and source archive deletion.
/// </summary>
public sealed record ExtractionResult(
    int ExtractedEntries,
    ulong ExtractedBytes,
    ulong OriginalArchiveBytes,
    ulong PeakConcurrentFootprintBytes);

/// <summary>
/// Extracts a pre-validated archive in reverse entry offset order, verifying CRC-32,
/// physically truncating the source archive after every entry, and persisting a crash-safe resume journal.
/// </summary>
public static class ReverseTruncateExtractor
{
    public static Task<ExtractionResult> ExtractAsync(
        string archivePath,
        string destinationRoot,
        ulong safetyReserveBytes = PreflightAnalyzer.DefaultSafetyReserveBytes,
        IProgress<ExtractionProgress>? progress = null,
        Action<int, long>? onEntryTruncated = null,
        ExtractionPauseGate? pauseGate = null,
        FileConflictPolicy conflictPolicy = FileConflictPolicy.Overwrite,
        Func<string, ValueTask<ConflictResolution>>? onConflict = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(archivePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationRoot);

        PreflightReport report = PreflightAnalyzer.Analyze(
            archivePath,
            destinationRoot,
            safetyReserveBytes,
            throwIfInsufficientSpace: true);

        return ExtractFromReportAsync(
            report,
            startIndex: report.OrderedEntries.Count - 1,
            alreadyExtractedBytes: 0UL,
            progress: progress,
            onEntryTruncated: onEntryTruncated,
            pauseGate: pauseGate,
            conflictPolicy: conflictPolicy,
            onConflict: onConflict,
            getAvailableFreeBytes: null,
            cancellationToken: cancellationToken);
    }

    public static async Task<ExtractionResult> ExtractWithJournalAsync(
        string archivePath,
        string destinationRoot,
        ulong safetyReserveBytes = PreflightAnalyzer.DefaultSafetyReserveBytes,
        string? journalDirectory = null,
        IProgress<ExtractionProgress>? progress = null,
        Action<int, long>? onEntryTruncated = null,
        ExtractionPauseGate? pauseGate = null,
        FileConflictPolicy conflictPolicy = FileConflictPolicy.Overwrite,
        Func<string, ValueTask<ConflictResolution>>? onConflict = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(archivePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationRoot);

        PreflightReport report = PreflightAnalyzer.Analyze(
            archivePath,
            destinationRoot,
            safetyReserveBytes,
            throwIfInsufficientSpace: true);

        JournalRecord record = ResumeJournal.CreateFromReport(report);
        string journalPath = ResumeJournal.SaveAtomic(record, journalDirectory);

        ExtractionResult result = await ExtractFromReportAsync(
            report,
            startIndex: report.OrderedEntries.Count - 1,
            alreadyExtractedBytes: 0UL,
            progress: progress,
            onEntryTruncated: onEntryTruncated,
            pauseGate: pauseGate,
            conflictPolicy: conflictPolicy,
            onConflict: onConflict,
            getAvailableFreeBytes: null,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        ResumeJournal.Delete(journalPath);
        return result;
    }

    public static async Task<ExtractionResult> ResumeAsync(
        string journalPath,
        IProgress<ExtractionProgress>? progress = null,
        Action<int, long>? onEntryTruncated = null,
        ExtractionPauseGate? pauseGate = null,
        FileConflictPolicy conflictPolicy = FileConflictPolicy.Overwrite,
        Func<string, ValueTask<ConflictResolution>>? onConflict = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);

        JournalRecord record = ResumeJournal.LoadAndValidate(journalPath);
        if (!File.Exists(record.ArchivePath))
        {
            throw new FileNotFoundException("Remaining source archive for resume job was not found.", record.ArchivePath);
        }

        long currentLength = new FileInfo(record.ArchivePath).Length;
        int startIndex = ResumeJournal.ReconcileStartIndex(record, currentLength);

        ulong alreadyExtracted = 0;
        for (int i = record.OrderedEntries.Count - 1; i > startIndex; i--)
        {
            PlannedEntry done = record.OrderedEntries[i];
            if (!done.Entry.IsDirectory)
            {
                alreadyExtracted = PreflightAnalyzer.SaturatingAdd(alreadyExtracted, done.Entry.UncompressedSize);
            }
        }

        (ulong availableBytes, string driveFormat) = PreflightAnalyzer.QueryDestinationDrive(record.DestinationRoot);
        ulong nextRequired = startIndex >= 0 && !record.OrderedEntries[startIndex].Entry.IsDirectory
            ? PreflightAnalyzer.SaturatingAdd(record.OrderedEntries[startIndex].Entry.UncompressedSize, record.SafetyReserveBytes)
            : record.SafetyReserveBytes;

        var report = new PreflightReport(
            ArchivePath: record.ArchivePath,
            DestinationRoot: record.DestinationRoot,
            ArchiveSizeBytes: record.OriginalArchiveSizeBytes,
            TotalUncompressedBytes: record.TotalUncompressedBytes,
            LargestEntryUncompressedBytes: record.LargestEntryUncompressedBytes,
            SafetyReserveBytes: record.SafetyReserveBytes,
            ZipVaultRequiredHeadroomBytes: PreflightAnalyzer.SaturatingAdd(record.LargestEntryUncompressedBytes, record.SafetyReserveBytes),
            StandardUnzipRequiredBytes: PreflightAnalyzer.SaturatingAdd(record.OriginalArchiveSizeBytes, record.TotalUncompressedBytes),
            EstimatedSpaceSavedBytes: 0UL,
            AvailableDriveBytes: availableBytes,
            DriveFormat: driveFormat,
            HasEnoughSpace: availableBytes >= nextRequired,
            OrderedEntries: record.OrderedEntries);

        ExtractionResult result = await ExtractFromReportAsync(
            report,
            startIndex: startIndex,
            alreadyExtractedBytes: alreadyExtracted,
            progress: progress,
            onEntryTruncated: onEntryTruncated,
            pauseGate: pauseGate,
            conflictPolicy: conflictPolicy,
            onConflict: onConflict,
            getAvailableFreeBytes: null,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        ResumeJournal.Delete(journalPath);
        return result;
    }

    internal static async Task<ExtractionResult> ExtractFromReportAsync(
        PreflightReport report,
        int startIndex,
        ulong alreadyExtractedBytes = 0UL,
        IProgress<ExtractionProgress>? progress = null,
        Action<int, long>? onEntryTruncated = null,
        ExtractionPauseGate? pauseGate = null,
        FileConflictPolicy conflictPolicy = FileConflictPolicy.Overwrite,
        Func<string, ValueTask<ConflictResolution>>? onConflict = null,
        Func<ulong>? getAvailableFreeBytes = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(report);

        IReadOnlyList<PlannedEntry> entries = report.OrderedEntries;
        Directory.CreateDirectory(report.DestinationRoot);

        ulong extractedBytes = alreadyExtractedBytes;
        ulong currentArchiveBytes = report.ArchiveSizeBytes;
        ulong peakFootprint = report.ArchiveSizeBytes;
        int completedCount = Math.Max(0, entries.Count - 1 - startIndex);

        if (entries.Count == 0 || startIndex < 0)
        {
            File.Delete(report.ArchivePath);
            ReportProgress(progress, completedCount, entries.Count, string.Empty, extractedBytes, report.TotalUncompressedBytes, report.ArchiveSizeBytes, 0UL);
            return new ExtractionResult(completedCount, extractedBytes, report.ArchiveSizeBytes, peakFootprint);
        }

        // Hold exclusive write lock while truncating so external tools cannot mutate mid-run.
        await using (var zipStream = new FileStream(
            report.ArchivePath,
            FileMode.Open,
            FileAccess.ReadWrite,
            FileShare.None,
            bufferSize: 65536,
            FileOptions.Asynchronous | FileOptions.RandomAccess))
        {
            currentArchiveBytes = (ulong)Math.Max(0L, zipStream.Length);
            peakFootprint = Math.Max(peakFootprint, currentArchiveBytes + extractedBytes);

            for (int i = startIndex; i >= 0; i--)
            {
                if (pauseGate is not null)
                {
                    await pauseGate.WaitIfPausedAsync(cancellationToken).ConfigureAwait(false);
                }

                cancellationToken.ThrowIfCancellationRequested();

                PlannedEntry planned = entries[i];
                PathSanitizer.EnsureNoReparsePointAncestors(report.DestinationRoot, planned.ResolvedTargetPath);
                ulong entryNeed = planned.Entry.IsDirectory
                    ? report.SafetyReserveBytes
                    : PreflightAnalyzer.SaturatingAdd(planned.Entry.UncompressedSize, report.SafetyReserveBytes);

                ulong availableBytes = getAvailableFreeBytes is not null
                    ? getAvailableFreeBytes()
                    : PreflightAnalyzer.QueryDestinationDrive(report.DestinationRoot).AvailableBytes;

                if (availableBytes < entryNeed)
                {
                    throw new InsufficientSpaceException(
                        entryNeed,
                        availableBytes,
                        Path.GetPathRoot(report.DestinationRoot),
                        $"Free disk space dropped below safety threshold before '{planned.Entry.RawFileName}': need {entryNeed:N0} bytes, available {availableBytes:N0} bytes. Remaining archive preserved.");
                }

                ulong entryBytesReported = 0;
                bool written = await EntryExtractor.ExtractEntryAsync(
                    zipStream,
                    planned,
                    delta =>
                    {
                        entryBytesReported += (ulong)delta;
                        ReportProgress(
                            progress,
                            completedCount,
                            entries.Count,
                            planned.Entry.RawFileName,
                            extractedBytes + entryBytesReported,
                            report.TotalUncompressedBytes,
                            report.ArchiveSizeBytes,
                            currentArchiveBytes);
                    },
                    pauseGate,
                    conflictPolicy,
                    onConflict,
                    cancellationToken).ConfigureAwait(false);

                if (written && !planned.Entry.IsDirectory)
                {
                    extractedBytes += planned.Entry.UncompressedSize;
                }

                peakFootprint = Math.Max(peakFootprint, currentArchiveBytes + extractedBytes);

                long newLength = (long)planned.Entry.LocalHeaderOffset;
                zipStream.SetLength(newLength);

                currentArchiveBytes = (ulong)newLength;
                completedCount++;
                onEntryTruncated?.Invoke(i, newLength);

                ReportProgress(
                    progress,
                    completedCount,
                    entries.Count,
                    planned.Entry.RawFileName,
                    extractedBytes,
                    report.TotalUncompressedBytes,
                    report.ArchiveSizeBytes,
                    currentArchiveBytes);
            }
        }

        File.Delete(report.ArchivePath);
        ReportProgress(
            progress,
            completedCount,
            entries.Count,
            string.Empty,
            extractedBytes,
            report.TotalUncompressedBytes,
            report.ArchiveSizeBytes,
            0UL);

        return new ExtractionResult(completedCount, extractedBytes, report.ArchiveSizeBytes, peakFootprint);
    }

    private static void ReportProgress(
        IProgress<ExtractionProgress>? progress,
        int completed,
        int total,
        string currentPath,
        ulong extractedBytes,
        ulong totalUncompressed,
        ulong originalArchiveBytes,
        ulong currentArchiveBytes)
    {
        if (progress is null)
        {
            return;
        }

        ulong reclaimed = originalArchiveBytes > currentArchiveBytes
            ? originalArchiveBytes - currentArchiveBytes
            : 0UL;

        progress.Report(new ExtractionProgress(
            completed,
            total,
            currentPath,
            extractedBytes,
            totalUncompressed,
            originalArchiveBytes,
            currentArchiveBytes,
            reclaimed));
    }
}
