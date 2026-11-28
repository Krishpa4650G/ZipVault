using System.IO.Compression;
using System.Security.Cryptography;
using ZipVault.Core.Engine;
using ZipVault.Core.Exceptions;

namespace ZipVault.Core.Tests;

public sealed class Day15To17Tests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "ZipVault_Day15To17_" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task ExtractWithJournal_CancelMidRun_ThenResume_CompletesWithFullSha256ParityAndCleansJournal()
    {
        Directory.CreateDirectory(_tempDir);
        string zipPath = Path.Combine(_tempDir, "resumable.zip");
        string outDir = Path.Combine(_tempDir, "out");
        string journalDir = Path.Combine(_tempDir, "journals");

        var expected = new Dictionary<string, byte[]>();
        var rng = new Random(2026);
        for (int i = 0; i < 6; i++)
        {
            byte[] data = new byte[80_000 + i * 10_000];
            rng.NextBytes(data);
            expected[$"seg/item_{i}.bin"] = data;
        }

        using (var fs = File.Create(zipPath))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            foreach ((string name, byte[] data) in expected)
            {
                using var s = archive.CreateEntry(name, CompressionLevel.Optimal).Open();
                s.Write(data);
            }
        }

        long origLen = new FileInfo(zipPath).Length;
        using var cts = new CancellationTokenSource();
        int truncatedCount = 0;

        // Cancel right after 2 entries have been verified and truncated.
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            ReverseTruncateExtractor.ExtractWithJournalAsync(
                zipPath,
                outDir,
                safetyReserveBytes: 1024,
                journalDirectory: journalDir,
                onEntryTruncated: (_, _) =>
                {
                    if (++truncatedCount == 2)
                    {
                        cts.Cancel();
                    }
                },
                cancellationToken: cts.Token));

        Assert.True(File.Exists(zipPath));
        long partialLen = new FileInfo(zipPath).Length;
        Assert.True(partialLen > 0 && partialLen < origLen);

        IReadOnlyList<ResumableJobSummary> jobs = ResumeJournal.ListResumableJobs(journalDir);
        ResumableJobSummary summary = Assert.Single(jobs);
        Assert.Equal(6, summary.TotalEntries);
        Assert.Equal(4, summary.RemainingEntries);

        // Resume and verify completion + accurate progress tracking + cleanup.
        var lastProgress = new List<ExtractionProgress>();
        var syncProgress = new SynchronousProgress<ExtractionProgress>(lastProgress.Add);
        ExtractionResult resumed = await ReverseTruncateExtractor.ResumeAsync(
            summary.JournalPath,
            progress: syncProgress);

        Assert.Equal(6, resumed.ExtractedEntries);
        Assert.False(File.Exists(zipPath));
        Assert.Empty(ResumeJournal.ListResumableJobs(journalDir));
        Assert.Equal(0UL, lastProgress[^1].CurrentArchiveBytes);

        foreach ((string name, byte[] expectedBytes) in expected)
        {
            string actualPath = Path.Combine(outDir, name.Replace('/', Path.DirectorySeparatorChar));
            Assert.True(File.Exists(actualPath));
            Assert.Equal(SHA256.HashData(expectedBytes), SHA256.HashData(File.ReadAllBytes(actualPath)));
        }
    }

    [Fact]
    public void ResumeJournal_ReconcileStartIndex_HandlesPowerLossBeforeAndAfterSetLength()
    {
        Directory.CreateDirectory(_tempDir);
        string zipPath = Path.Combine(_tempDir, "powerloss.zip");
        string outDir = Path.Combine(_tempDir, "out");

        using (var fs = File.Create(zipPath))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            for (int i = 0; i < 4; i++)
            {
                using var s = archive.CreateEntry($"f{i}.bin", CompressionLevel.NoCompression).Open();
                s.Write(new byte[20_000]);
            }
        }

        PreflightReport report = PreflightAnalyzer.Analyze(zipPath, outDir, safetyReserveBytes: 0);
        JournalRecord record = ResumeJournal.CreateFromReport(report);

        // Crash right AFTER truncating entry[2]: length == entry[2].LocalHeaderOffset -> next is index 1.
        long exactAfterEntry2 = (long)report.OrderedEntries[2].Entry.LocalHeaderOffset;
        Assert.Equal(1, ResumeJournal.ReconcileStartIndex(record, exactAfterEntry2));

        // Crash right BEFORE truncating entry[2]: length is 50 bytes past entry[2].LocalHeaderOffset -> re-extracts index 2.
        Assert.Equal(2, ResumeJournal.ReconcileStartIndex(record, exactAfterEntry2 + 50));

        // Crash at 0 bytes -> all entries done, only deletion remains (-1).
        Assert.Equal(-1, ResumeJournal.ReconcileStartIndex(record, 0));
    }

    [Fact]
    public void ResumeJournal_WrongArchiveSwapOrTamperedPath_ThrowsZipSecurityException()
    {
        Directory.CreateDirectory(_tempDir);
        string zipPath = Path.Combine(_tempDir, "real.zip");
        string outDir = Path.Combine(_tempDir, "out");
        string journalDir = Path.Combine(_tempDir, "journals");

        using (var fs = File.Create(zipPath))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            using var s = archive.CreateEntry("good.txt").Open();
            s.Write("original secret bytes"u8);
        }

        PreflightReport report = PreflightAnalyzer.Analyze(zipPath, outDir, safetyReserveBytes: 0);
        JournalRecord record = ResumeJournal.CreateFromReport(report);
        string journalPath = ResumeJournal.SaveAtomic(record, journalDir);

        // 1. Swap archive with a different file of the same name and <= length.
        using (var fs = File.Create(zipPath))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            using var s = archive.CreateEntry("evil.txt").Open();
            s.Write("other bytes"u8);
        }

        var fpEx = Assert.Throws<ZipSecurityException>(() =>
            ResumeJournal.ReconcileStartIndex(record, new FileInfo(zipPath).Length));
        Assert.Equal("JOURNAL_FINGERPRINT_MISMATCH", fpEx.ErrorCode);

        // 2. Tamper journal JSON to redirect output path outside destination root.
        string rawJson = File.ReadAllText(journalPath);
        string tamperedJson = rawJson.Replace("good.txt", "..\\\\escaped.txt");
        File.WriteAllText(journalPath, tamperedJson);

        Assert.Throws<ZipSecurityException>(() => ResumeJournal.LoadAndValidate(journalPath));
    }

    [Fact]
    public async Task ExtractionPauseGate_PausesCleanlyMidRunAndResumesToCompletion()
    {
        Directory.CreateDirectory(_tempDir);
        string zipPath = Path.Combine(_tempDir, "pause.zip");
        string outDir = Path.Combine(_tempDir, "out");
        string journalDir = Path.Combine(_tempDir, "journals");

        byte[] data0 = new byte[512 * 1024];
        byte[] data1 = new byte[512 * 1024];
        new Random(3).NextBytes(data0);
        new Random(4).NextBytes(data1);

        using (var fs = File.Create(zipPath))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            using (var s = archive.CreateEntry("first.bin", CompressionLevel.NoCompression).Open())
            {
                s.Write(data0);
            }

            using (var s = archive.CreateEntry("second.bin", CompressionLevel.NoCompression).Open())
            {
                s.Write(data1);
            }
        }

        var pauseGate = new ExtractionPauseGate();
        var pausedAtFirstEntry = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        Task<ExtractionResult> runTask = ReverseTruncateExtractor.ExtractWithJournalAsync(
            zipPath,
            outDir,
            safetyReserveBytes: 0,
            journalDirectory: journalDir,
            onEntryTruncated: (idx, _) =>
            {
                if (idx == 1)
                {
                    pauseGate.Pause();
                    pausedAtFirstEntry.TrySetResult();
                }
            },
            pauseGate: pauseGate);

        await pausedAtFirstEntry.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await Task.Delay(50);
        Assert.False(runTask.IsCompleted);
        Assert.True(pauseGate.IsPaused);

        pauseGate.Resume();
        ExtractionResult result = await runTask.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(2, result.ExtractedEntries);
        Assert.False(File.Exists(zipPath));
        Assert.Equal(data0, File.ReadAllBytes(Path.Combine(outDir, "first.bin")));
        Assert.Equal(data1, File.ReadAllBytes(Path.Combine(outDir, "second.bin")));
    }

    private sealed class SynchronousProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }
}
