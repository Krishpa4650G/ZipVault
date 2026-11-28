using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using ZipVault.Core.Engine;
using ZipVault.Core.ZipFormat;

namespace ZipVault.Core.Tests;

public sealed class Day18To21Tests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "ZipVault_Day18To21_" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task ConflictPolicies_SkipOverwriteRenameAndPrompt_BehaveAccurately()
    {
        Directory.CreateDirectory(_tempDir);

        // 1. SkipExisting preserves pre-existing file while still truncating & deleting archive.
        string skipZip = CreateZip("skip.zip", ("doc.txt", "new-data"u8.ToArray()));
        string skipOut = Path.Combine(_tempDir, "skipOut");
        Directory.CreateDirectory(skipOut);
        string skipTarget = Path.Combine(skipOut, "doc.txt");
        File.WriteAllText(skipTarget, "keep-old");

        await ReverseTruncateExtractor.ExtractAsync(
            skipZip,
            skipOut,
            safetyReserveBytes: 0,
            conflictPolicy: FileConflictPolicy.SkipExisting);

        Assert.False(File.Exists(skipZip));
        Assert.Equal("keep-old", File.ReadAllText(skipTarget));

        // 2. KeepBothRename finds next unused numbered suffix: doc (2).txt when doc (1).txt exists.
        string renameZip = CreateZip("rename.zip", ("doc.txt", "fresh-copy"u8.ToArray()));
        string renameOut = Path.Combine(_tempDir, "renameOut");
        Directory.CreateDirectory(renameOut);
        File.WriteAllText(Path.Combine(renameOut, "doc.txt"), "orig");
        File.WriteAllText(Path.Combine(renameOut, "doc (1).txt"), "existing-1");

        await ReverseTruncateExtractor.ExtractAsync(
            renameZip,
            renameOut,
            safetyReserveBytes: 0,
            conflictPolicy: FileConflictPolicy.KeepBothRename);

        Assert.Equal("orig", File.ReadAllText(Path.Combine(renameOut, "doc.txt")));
        Assert.Equal("existing-1", File.ReadAllText(Path.Combine(renameOut, "doc (1).txt")));
        Assert.Equal("fresh-copy", File.ReadAllText(Path.Combine(renameOut, "doc (2).txt")));

        // 3. PromptUser routes per-file decision via callback.
        string promptZip = CreateZip(
            "prompt.zip",
            ("a.txt", "new-a"u8.ToArray()),
            ("b.txt", "new-b"u8.ToArray()));
        string promptOut = Path.Combine(_tempDir, "promptOut");
        Directory.CreateDirectory(promptOut);
        File.WriteAllText(Path.Combine(promptOut, "a.txt"), "old-a");
        File.WriteAllText(Path.Combine(promptOut, "b.txt"), "old-b");

        await ReverseTruncateExtractor.ExtractAsync(
            promptZip,
            promptOut,
            safetyReserveBytes: 0,
            conflictPolicy: FileConflictPolicy.PromptUser,
            onConflict: path => ValueTask.FromResult(
                path.EndsWith("a.txt", StringComparison.OrdinalIgnoreCase)
                    ? ConflictResolution.Overwrite
                    : ConflictResolution.Skip));

        Assert.Equal("new-a", File.ReadAllText(Path.Combine(promptOut, "a.txt")));
        Assert.Equal("old-b", File.ReadAllText(Path.Combine(promptOut, "b.txt")));
    }

    [Fact]
    public async Task Compatibility_LongPathsOver290Chars_AndReadOnlyArchive_WorkSafely()
    {
        Directory.CreateDirectory(_tempDir);

        // 1. Nested path exceeding 290 chars on Windows
        string deepDir = $"{new string('x', 85)}/{new string('y', 85)}/{new string('z', 85)}";
        string entryPath = $"{deepDir}/long_payload.txt";
        byte[] content = "Long path extraction verified!"u8.ToArray();

        string longZip = CreateZip("long.zip", (entryPath, content));
        string longOut = Path.Combine(_tempDir, "longOut");

        ExtractionResult result = await ReverseTruncateExtractor.ExtractAsync(longZip, longOut, safetyReserveBytes: 0);
        Assert.Equal(1, result.ExtractedEntries);
        Assert.False(File.Exists(longZip));

        string expectedLongPath = @"\\?\" + Path.GetFullPath(Path.Combine(longOut, entryPath.Replace('/', Path.DirectorySeparatorChar)));
        Assert.True(expectedLongPath.Length > 290);
        Assert.Equal(content, File.ReadAllBytes(expectedLongPath));

        // 2. Read-only source archive fails cleanly without creating temp files
        string roZip = CreateZip("readonly.zip", ("a.txt", "hello"u8.ToArray()));
        string roOut = Path.Combine(_tempDir, "roOut");
        File.SetAttributes(roZip, FileAttributes.ReadOnly);

        try
        {
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
                ReverseTruncateExtractor.ExtractAsync(roZip, roOut, safetyReserveBytes: 0));
            Assert.True(File.Exists(roZip));
            Assert.False(File.Exists(Path.Combine(roOut, "a.txt.zipvault-part")));
        }
        finally
        {
            File.SetAttributes(roZip, FileAttributes.Normal);
        }
    }

    [Fact]
    public async Task ChaosStress_FiveConsecutiveInterruptionsAndResumes_Achieves100PercentSha256Parity()
    {
        Directory.CreateDirectory(_tempDir);
        string outDir = Path.Combine(_tempDir, "chaosOut");
        string journalDir = Path.Combine(_tempDir, "chaosJournals");

        var expected = new Dictionary<string, byte[]>();
        var rng = new Random(9001);
        var items = new List<(string Name, byte[] Data)>();
        for (int i = 0; i < 25; i++)
        {
            byte[] data = new byte[40_000 + i * 3_500];
            rng.NextBytes(data);
            string name = $"bucket_{i % 4}/file_{i:D2}.bin";
            expected[name] = data;
            items.Add((name, data));
        }

        string zipPath = CreateZip("chaos.zip", [.. items]);
        long prevLen = new FileInfo(zipPath).Length;

        // Interrupt 5 times in a row (cancelling after 3 or 4 entries each round).
        for (int round = 0; round < 5; round++)
        {
            using var cts = new CancellationTokenSource();
            int countThisRound = 0;
            int cancelAfter = round % 2 == 0 ? 3 : 4;

            if (round == 0)
            {
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                    ReverseTruncateExtractor.ExtractWithJournalAsync(
                        zipPath,
                        outDir,
                        safetyReserveBytes: 0,
                        journalDirectory: journalDir,
                        onEntryTruncated: (_, _) =>
                        {
                            if (++countThisRound >= cancelAfter)
                            {
                                cts.Cancel();
                            }
                        },
                        cancellationToken: cts.Token));
            }
            else
            {
                ResumableJobSummary job = Assert.Single(ResumeJournal.ListResumableJobs(journalDir));
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                    ReverseTruncateExtractor.ResumeAsync(
                        job.JournalPath,
                        onEntryTruncated: (_, _) =>
                        {
                            if (++countThisRound >= cancelAfter)
                            {
                                cts.Cancel();
                            }
                        },
                        cancellationToken: cts.Token));
            }

            long currentLen = new FileInfo(zipPath).Length;
            Assert.True(currentLen > 0 && currentLen < prevLen, $"Round {round} must strictly shrink archive.");
            prevLen = currentLen;
        }

        // Final resume completes remaining entries.
        ResumableJobSummary finalJob = Assert.Single(ResumeJournal.ListResumableJobs(journalDir));
        ExtractionResult finalResult = await ReverseTruncateExtractor.ResumeAsync(finalJob.JournalPath);

        Assert.Equal(25, finalResult.ExtractedEntries);
        Assert.False(File.Exists(zipPath));
        Assert.Empty(ResumeJournal.ListResumableJobs(journalDir));

        foreach ((string name, byte[] bytes) in expected)
        {
            string target = Path.Combine(outDir, name.Replace('/', Path.DirectorySeparatorChar));
            Assert.True(File.Exists(target));
            Assert.Equal(SHA256.HashData(bytes), SHA256.HashData(File.ReadAllBytes(target)));
        }
    }

    [Fact]
    public void ScaleAndReliability_5000EntryManifest_ParsesPreflightsAndJournalsFastWithoutHandleLeaks()
    {
        Directory.CreateDirectory(_tempDir);
        string zipPath = Path.Combine(_tempDir, "scale5000.zip");
        string outDir = Path.Combine(_tempDir, "scaleOut");
        string journalDir = Path.Combine(_tempDir, "scaleJournals");

        using (var fs = File.Create(zipPath))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            byte[] payload = "entry-body"u8.ToArray();
            for (int i = 0; i < 5000; i++)
            {
                using var s = archive.CreateEntry($"d{i % 20}/f_{i:D4}.txt", CompressionLevel.NoCompression).Open();
                s.Write(payload);
            }
        }

        var sw = Stopwatch.StartNew();
        PreflightReport report = PreflightAnalyzer.Analyze(zipPath, outDir, safetyReserveBytes: 0);
        JournalRecord record = ResumeJournal.CreateFromReport(report);
        string journalPath = ResumeJournal.SaveAtomic(record, journalDir);
        JournalRecord loaded = ResumeJournal.LoadAndValidate(journalPath);
        int startIndex = ResumeJournal.ReconcileStartIndex(loaded, new FileInfo(zipPath).Length);
        sw.Stop();

        Assert.Equal(5000, loaded.OrderedEntries.Count);
        Assert.Equal(4999, startIndex);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), $"5000-entry manifest pipeline took {sw.Elapsed}");

        // Verify zero open handles remain on zipPath or journalPath.
        File.Delete(zipPath);
        ResumeJournal.Delete(journalPath);
        Assert.False(File.Exists(zipPath));
        Assert.False(File.Exists(journalPath));
    }

    private string CreateZip(string fileName, params (string Name, byte[] Data)[] entries)
    {
        string path = Path.Combine(_tempDir, fileName);
        using var fs = File.Create(path);
        using var archive = new ZipArchive(fs, ZipArchiveMode.Create);
        foreach ((string name, byte[] data) in entries)
        {
            using var s = archive.CreateEntry(name, CompressionLevel.Optimal).Open();
            s.Write(data);
        }
        return path;
    }
}
