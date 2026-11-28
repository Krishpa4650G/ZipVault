using System.IO.Compression;
using System.Security.Cryptography;
using ZipVault.Core.Engine;
using ZipVault.Core.Exceptions;

namespace ZipVault.Core.Tests;

public sealed class Day11To14Tests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "ZipVault_Day11To14_" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task ExtractAsync_ShrinksArchiveMonotonicallyAndDeletesOnCompletion()
    {
        Directory.CreateDirectory(_tempDir);
        string zipPath = Path.Combine(_tempDir, "shrink.zip");
        string outDir = Path.Combine(_tempDir, "out");

        var expected = new Dictionary<string, byte[]>();
        var rng = new Random(12345);
        for (int i = 0; i < 6; i++)
        {
            byte[] data = new byte[120_000 + i * 25_000];
            rng.NextBytes(data);
            expected[$"dir{i % 2}/file_{i}.bin"] = data;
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

        long initialZipLen = new FileInfo(zipPath).Length;
        var observedLengths = new List<long>();

        ExtractionResult result = await ReverseTruncateExtractor.ExtractAsync(
            zipPath,
            outDir,
            safetyReserveBytes: 1024,
            onEntryTruncated: (_, newLen) => observedLengths.Add(newLen));

        Assert.False(File.Exists(zipPath));
        Assert.Equal(expected.Count, result.ExtractedEntries);
        Assert.Equal((ulong)initialZipLen, result.OriginalArchiveBytes);
        Assert.Equal(expected.Count, observedLengths.Count);

        for (int i = 1; i < observedLengths.Count; i++)
        {
            Assert.True(observedLengths[i] < observedLengths[i - 1], "Archive length must strictly shrink on each file.");
        }
        Assert.Equal(0L, observedLengths[^1]);

        foreach ((string name, byte[] expectedBytes) in expected)
        {
            string actualPath = Path.Combine(outDir, name.Replace('/', Path.DirectorySeparatorChar));
            Assert.True(File.Exists(actualPath));
            Assert.Equal(SHA256.HashData(expectedBytes), SHA256.HashData(File.ReadAllBytes(actualPath)));
        }
    }

    [Fact]
    public async Task ExtractAsync_SpaceBenchmark_PeakFootprintAvoidsDoubleSpaceSpike()
    {
        Directory.CreateDirectory(_tempDir);
        string zipPath = Path.Combine(_tempDir, "benchmark.zip");
        string outDir = Path.Combine(_tempDir, "out");

        // 10 entries x 2 MB = 20 MB uncompressed (Stored so archive ~ 20 MB too; standard unzip needs ~40 MB)
        const int entryCount = 10;
        const int perEntrySize = 2 * 1024 * 1024;
        var rng = new Random(777);

        using (var fs = File.Create(zipPath))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            byte[] buf = new byte[perEntrySize];
            for (int i = 0; i < entryCount; i++)
            {
                rng.NextBytes(buf);
                using var s = archive.CreateEntry($"part_{i:D2}.dat", CompressionLevel.NoCompression).Open();
                s.Write(buf);
            }
        }

        PreflightReport report = PreflightAnalyzer.Analyze(zipPath, outDir, safetyReserveBytes: 1024);
        ExtractionResult result = await ReverseTruncateExtractor.ExtractFromReportAsync(
            report,
            report.OrderedEntries.Count - 1);

        ulong standardUnzipNeeded = report.ArchiveSizeBytes + report.TotalUncompressedBytes;
        ulong maxExpectedPeak = report.TotalUncompressedBytes + report.LargestEntryUncompressedBytes + 65_536UL;

        Assert.True(
            result.PeakConcurrentFootprintBytes < standardUnzipNeeded,
            $"Expected ZipVault peak ({result.PeakConcurrentFootprintBytes}) < standard ({standardUnzipNeeded}).");
        Assert.True(
            result.PeakConcurrentFootprintBytes <= maxExpectedPeak,
            $"Expected peak ({result.PeakConcurrentFootprintBytes}) <= {maxExpectedPeak}.");
    }

    [Fact]
    public async Task ExtractFromReportAsync_FreeSpaceDropsMidRun_PreservesRemainingArchiveAtLastVerifiedBoundary()
    {
        Directory.CreateDirectory(_tempDir);
        string zipPath = Path.Combine(_tempDir, "lowspace.zip");
        string outDir = Path.Combine(_tempDir, "out");

        using (var fs = File.Create(zipPath))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            for (int i = 0; i < 4; i++)
            {
                using var s = archive.CreateEntry($"f{i}.bin", CompressionLevel.NoCompression).Open();
                s.Write(new byte[50_000]);
            }
        }

        PreflightReport report = PreflightAnalyzer.Analyze(zipPath, outDir, safetyReserveBytes: 10_000);
        int callCount = 0;

        // Allow first 2 entries (indices 3 and 2), then simulate disk space dropping below threshold before entry 1.
        var ex = await Assert.ThrowsAsync<InsufficientSpaceException>(() =>
            ReverseTruncateExtractor.ExtractFromReportAsync(
                report,
                report.OrderedEntries.Count - 1,
                getAvailableFreeBytes: () => ++callCount <= 2 ? 1_000_000UL : 5_000UL));

        Assert.Contains("Remaining archive preserved", ex.Message);
        Assert.True(File.Exists(zipPath));

        // Exactly entries 3 and 2 were extracted; zip was truncated to entry[2].LocalHeaderOffset
        Assert.Equal((long)report.OrderedEntries[2].Entry.LocalHeaderOffset, new FileInfo(zipPath).Length);
        Assert.True(File.Exists(Path.Combine(outDir, "f3.bin")));
        Assert.True(File.Exists(Path.Combine(outDir, "f2.bin")));
        Assert.False(File.Exists(Path.Combine(outDir, "f1.bin")));
        Assert.False(File.Exists(Path.Combine(outDir, "f1.bin.zipvault-part")));
    }

    [Fact]
    public async Task ExtractAsync_EdgeCases_EmptyFilesEmptyDirsEmptyArchiveManyTinyFilesAndLockedZip()
    {
        Directory.CreateDirectory(_tempDir);

        // 1. Empty archive (0 entries)
        string emptyZip = Path.Combine(_tempDir, "empty.zip");
        using (var fs = File.Create(emptyZip))
        using (new ZipArchive(fs, ZipArchiveMode.Create)) { }

        ExtractionResult emptyResult = await ReverseTruncateExtractor.ExtractAsync(
            emptyZip,
            Path.Combine(_tempDir, "emptyOut"),
            safetyReserveBytes: 0);
        Assert.Equal(0, emptyResult.ExtractedEntries);
        Assert.False(File.Exists(emptyZip));

        // 2. Empty file + empty nested dir + 1,500 tiny files + pre-existing read-only target overwrite
        string manyZip = Path.Combine(_tempDir, "many.zip");
        string manyOut = Path.Combine(_tempDir, "manyOut");
        Directory.CreateDirectory(manyOut);
        string preExisting = Path.Combine(manyOut, "zero.txt");
        File.WriteAllText(preExisting, "old");

        using (var fs = File.Create(manyZip))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            archive.CreateEntry("empty_dir/nested/");
            archive.CreateEntry("zero.txt", CompressionLevel.NoCompression).Open().Dispose();

            for (int i = 0; i < 1500; i++)
            {
                using var s = archive.CreateEntry($"tiny/f_{i:D4}.txt", CompressionLevel.Optimal).Open();
                s.Write(System.Text.Encoding.UTF8.GetBytes($"item-{i}"));
            }
        }

        ExtractionResult manyResult = await ReverseTruncateExtractor.ExtractAsync(manyZip, manyOut, safetyReserveBytes: 0);
        Assert.Equal(1502, manyResult.ExtractedEntries);
        Assert.False(File.Exists(manyZip));
        Assert.True(Directory.Exists(Path.Combine(manyOut, "empty_dir", "nested")));
        Assert.Empty(File.ReadAllBytes(preExisting));
        Assert.Equal("item-1499", File.ReadAllText(Path.Combine(manyOut, "tiny", "f_1499.txt")));

        // 3. Locked archive fails cleanly due to FileShare.None
        string lockedZip = Path.Combine(_tempDir, "locked.zip");
        using (var fs = File.Create(lockedZip))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            using var s = archive.CreateEntry("a.txt").Open();
            s.Write("abc"u8);
        }

        using (var holder = new FileStream(lockedZip, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            await Assert.ThrowsAsync<IOException>(() =>
                ReverseTruncateExtractor.ExtractAsync(lockedZip, Path.Combine(_tempDir, "lockedOut"), safetyReserveBytes: 0));
        }
    }
}
