using System.IO.Compression;
using System.Security.Cryptography;
using ZipVault.Core.Engine;

namespace ZipVault.Core.Tests;

public sealed class Day28TightSpaceStressTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "ZipVault_Day28_" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task TightSpaceVolumeSimulation_64MbArchiveSucceedsInside72MbQuotaWhereStandardUnzipNeeds128Mb()
    {
        Directory.CreateDirectory(_tempDir);
        string zipPath = Path.Combine(_tempDir, "tight64.zip");
        string outDir = Path.Combine(_tempDir, "out");

        // 16 x 4 MB uncompressed stored entries = 64 MB archive + 64 MB extracted (~128 MB needed by standard unzip).
        const int fileCount = 16;
        const int fileSize = 4 * 1024 * 1024;
        var expectedHashes = new Dictionary<string, byte[]>();
        var rng = new Random(20261128);

        using (var fs = File.Create(zipPath))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            byte[] buf = new byte[fileSize];
            for (int i = 0; i < fileCount; i++)
            {
                rng.NextBytes(buf);
                string entryName = $"vol/chunk_{i:D2}.bin";
                expectedHashes[entryName] = SHA256.HashData(buf);
                using var s = archive.CreateEntry(entryName, CompressionLevel.NoCompression).Open();
                s.Write(buf);
            }
        }

        // Simulate a tight 72 MB total volume budget (far below standard ~128 MB requirement!).
        const ulong simulatedVolumeCapacityBytes = 72UL * 1024UL * 1024UL;
        const ulong safetyReserveBytes = 1024UL * 1024UL; // 1 MB reserve

        PreflightReport report = PreflightAnalyzer.Analyze(
            zipPath,
            outDir,
            safetyReserveBytes,
            throwIfInsufficientSpace: false);

        Assert.True(report.StandardUnzipRequiredBytes > simulatedVolumeCapacityBytes);
        Assert.True(report.ZipVaultRequiredHeadroomBytes < simulatedVolumeCapacityBytes - report.ArchiveSizeBytes);

        ulong extractedSoFar = 0;
        ulong simulatedFree()
        {
            ulong currentZipLen = File.Exists(zipPath) ? (ulong)new FileInfo(zipPath).Length : 0UL;
            ulong used = currentZipLen + extractedSoFar;
            return simulatedVolumeCapacityBytes > used ? simulatedVolumeCapacityBytes - used : 0UL;
        }

        ExtractionResult result = await ReverseTruncateExtractor.ExtractFromReportAsync(
            report,
            report.OrderedEntries.Count - 1,
            alreadyExtractedBytes: 0UL,
            progress: null,
            onEntryTruncated: (idx, _) =>
            {
                extractedSoFar += report.OrderedEntries[idx].Entry.UncompressedSize;
            },
            getAvailableFreeBytes: simulatedFree);

        Assert.Equal(fileCount, result.ExtractedEntries);
        Assert.False(File.Exists(zipPath));
        Assert.True(
            result.PeakConcurrentFootprintBytes <= simulatedVolumeCapacityBytes,
            $"Peak footprint ({result.PeakConcurrentFootprintBytes:N0}) exceeded tight 72 MB volume ({simulatedVolumeCapacityBytes:N0}).");

        foreach ((string entryName, byte[] expectedSha) in expectedHashes)
        {
            string actualPath = Path.Combine(outDir, entryName.Replace('/', Path.DirectorySeparatorChar));
            Assert.Equal(expectedSha, SHA256.HashData(File.ReadAllBytes(actualPath)));
        }
    }
}
