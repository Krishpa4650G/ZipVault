using System.Security.Cryptography;
using System.Text.Json;
using ZipVault.Core.Exceptions;
using ZipVault.Core.Security;
using ZipVault.Core.ZipFormat;

namespace ZipVault.Core.Engine;

/// <summary>
/// Persistent crash/cancel recovery manifest stored in %LocalAppData%\ZipVault\Journals
/// so zero extra bytes are consumed on tight target drives.
/// </summary>
public sealed record JournalRecord(
    int SchemaVersion,
    string JobId,
    string ArchivePath,
    string DestinationRoot,
    ulong OriginalArchiveSizeBytes,
    ulong TotalUncompressedBytes,
    ulong LargestEntryUncompressedBytes,
    ulong SafetyReserveBytes,
    string HeaderFingerprintSha256,
    int FingerprintByteLength,
    DateTimeOffset CreatedUtc,
    IReadOnlyList<PlannedEntry> OrderedEntries);

public sealed record ResumableJobSummary(
    string JournalPath,
    JournalRecord Record,
    long CurrentArchiveLength,
    int RemainingEntries,
    int TotalEntries);

public static class ResumeJournal
{
    public const int CurrentSchemaVersion = 1;
    private const int MaxFingerprintBytes = 4096;

    public static string DefaultDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "ZipVault",
        "Journals");

    public static JournalRecord CreateFromReport(PreflightReport report)
    {
        ArgumentNullException.ThrowIfNull(report);

        int fingerprintLen = ComputePrefixLength(report);
        string fingerprint = ComputeHeaderFingerprint(report.ArchivePath, fingerprintLen);

        return new JournalRecord(
            SchemaVersion: CurrentSchemaVersion,
            JobId: Guid.NewGuid().ToString("N"),
            ArchivePath: Path.GetFullPath(report.ArchivePath),
            DestinationRoot: report.DestinationRoot,
            OriginalArchiveSizeBytes: report.ArchiveSizeBytes,
            TotalUncompressedBytes: report.TotalUncompressedBytes,
            LargestEntryUncompressedBytes: report.LargestEntryUncompressedBytes,
            SafetyReserveBytes: report.SafetyReserveBytes,
            HeaderFingerprintSha256: fingerprint,
            FingerprintByteLength: fingerprintLen,
            CreatedUtc: DateTimeOffset.UtcNow,
            OrderedEntries: report.OrderedEntries);
    }

    public static string SaveAtomic(JournalRecord record, string? journalDirectory = null)
    {
        ArgumentNullException.ThrowIfNull(record);
        string dir = journalDirectory ?? DefaultDirectory;
        Directory.CreateDirectory(dir);

        string finalPath = Path.Combine(dir, $"{record.JobId}.json");
        string tempPath = finalPath + ".tmp";

        byte[] jsonBytes = JsonSerializer.SerializeToUtf8Bytes(record);
        using (var fs = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            fs.Write(jsonBytes);
            fs.Flush(flushToDisk: true);
        }

        File.Move(tempPath, finalPath, overwrite: true);
        return finalPath;
    }

    public static JournalRecord LoadAndValidate(string journalPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);

        JournalRecord? record;
        try
        {
            byte[] jsonBytes = File.ReadAllBytes(journalPath);
            record = JsonSerializer.Deserialize<JournalRecord>(jsonBytes);
        }
        catch (JsonException ex)
        {
            throw new ZipFormatException("Resume journal is corrupted or unreadable.", journalPath, "INVALID_JOURNAL", ex);
        }

        if (record is null
            || record.SchemaVersion != CurrentSchemaVersion
            || string.IsNullOrWhiteSpace(record.JobId)
            || string.IsNullOrWhiteSpace(record.ArchivePath)
            || string.IsNullOrWhiteSpace(record.DestinationRoot)
            || record.OrderedEntries is null
            || record.FingerprintByteLength < 0)
        {
            throw new ZipFormatException("Resume journal has missing or unsupported fields.", journalPath, "INVALID_JOURNAL");
        }

        // Re-validate every entry path against PathSanitizer so a modified journal cannot bypass ZIP-Slip guards.
        foreach (PlannedEntry planned in record.OrderedEntries)
        {
            string expectedSafePath = PathSanitizer.SanitizeAndResolve(record.DestinationRoot, planned.Entry);
            if (!string.Equals(expectedSafePath, planned.ResolvedTargetPath, StringComparison.OrdinalIgnoreCase))
            {
                throw new ZipSecurityException(
                    "Resume journal target path failed canonical path validation.",
                    planned.Entry.RawFileName,
                    "JOURNAL_PATH_TAMPERED");
            }
        }

        return record;
    }

    public static int ReconcileStartIndex(JournalRecord record, long currentArchiveLength)
    {
        ArgumentNullException.ThrowIfNull(record);

        if (currentArchiveLength < 0 || (ulong)currentArchiveLength > record.OriginalArchiveSizeBytes)
        {
            throw new ZipSecurityException(
                $"Archive length ({currentArchiveLength}) exceeds original journal size ({record.OriginalArchiveSizeBytes}).",
                record.ArchivePath,
                "JOURNAL_SIZE_MISMATCH");
        }

        if (currentArchiveLength == 0 || record.OrderedEntries.Count == 0)
        {
            return -1;
        }

        if (currentArchiveLength < record.FingerprintByteLength)
        {
            throw new ZipSecurityException(
                "Archive is shorter than recorded header fingerprint prefix.",
                record.ArchivePath,
                "JOURNAL_FINGERPRINT_MISMATCH");
        }

        string actualFingerprint = ComputeHeaderFingerprint(record.ArchivePath, record.FingerprintByteLength);
        if (!string.Equals(actualFingerprint, record.HeaderFingerprintSha256, StringComparison.Ordinal))
        {
            throw new ZipSecurityException(
                "Archive header fingerprint does not match the resume journal (wrong or modified file).",
                record.ArchivePath,
                "JOURNAL_FINGERPRINT_MISMATCH");
        }

        ulong len = (ulong)currentArchiveLength;
        for (int i = record.OrderedEntries.Count - 1; i >= 0; i--)
        {
            if (record.OrderedEntries[i].Entry.LocalHeaderOffset < len)
            {
                return i;
            }
        }

        return -1;
    }

    public static IReadOnlyList<ResumableJobSummary> ListResumableJobs(string? journalDirectory = null)
    {
        string dir = journalDirectory ?? DefaultDirectory;
        if (!Directory.Exists(dir))
        {
            return [];
        }

        var results = new List<ResumableJobSummary>();
        foreach (string path in Directory.EnumerateFiles(dir, "*.json"))
        {
            try
            {
                JournalRecord record = LoadAndValidate(path);
                if (!File.Exists(record.ArchivePath))
                {
                    continue;
                }

                long currentLen = new FileInfo(record.ArchivePath).Length;
                int startIndex = ReconcileStartIndex(record, currentLen);
                int remaining = startIndex + 1;
                results.Add(new ResumableJobSummary(path, record, currentLen, remaining, record.OrderedEntries.Count));
            }
            catch (ZipVaultException) { }
            catch (IOException) { }
        }

        return results;
    }

    public static void Delete(string journalPath)
    {
        try
        {
            File.Delete(journalPath);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private static int ComputePrefixLength(PreflightReport report)
    {
        if (report.OrderedEntries.Count == 0)
        {
            return (int)Math.Min(report.ArchiveSizeBytes, MaxFingerprintBytes);
        }

        // Hash only bytes at/before the first entry's payload end so prefix stays invariant across all truncations down to entry 0.
        ulong invariantSpan = report.OrderedEntries[0].PayloadEndOffset;
        return (int)Math.Min(Math.Min(invariantSpan, report.ArchiveSizeBytes), MaxFingerprintBytes);
    }

    private static string ComputeHeaderFingerprint(string archivePath, int byteCount)
    {
        if (byteCount == 0)
        {
            return Convert.ToHexString(SHA256.HashData([]));
        }

        byte[] buf = new byte[byteCount];
        using var fs = new FileStream(archivePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        fs.ReadExactly(buf);
        return Convert.ToHexString(SHA256.HashData(buf));
    }
}
