using System.IO.Compression;
using ZipVault.Core.Engine;
using ZipVault.Core.Exceptions;

namespace ZipVault.Core.Tests;

public sealed class Day8To10Tests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "ZipVault_Day8To10_" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public void Crc32Calculator_StandardVectorsAndEmptyBuffer_MatchIeee8023()
    {
        Assert.Equal(0x00000000U, Crc32Calculator.Compute([]));
        Assert.Equal(0xCBF43926U, Crc32Calculator.Compute("123456789"u8));
    }

    [Fact]
    public void Crc32Calculator_ChunkedMisalignedUpdates_MatchSinglePass()
    {
        byte[] data = new byte[1_500_003];
        new Random(42).NextBytes(data);

        uint singlePass = Crc32Calculator.Compute(data);

        int[] chunkSizes = [1, 3, 7, 13, 63, 4097, 65536];
        var streaming = new Crc32Calculator();
        int offset = 0;
        int step = 0;
        while (offset < data.Length)
        {
            int len = Math.Min(chunkSizes[step % chunkSizes.Length], data.Length - offset);
            streaming.Update(data.AsSpan(offset, len));
            offset += len;
            step++;
        }

        Assert.Equal(singlePass, streaming.FinalizeHash());
    }

    [Fact]
    public async Task EntryExtractor_StoreAndDeflate_ExtractsBytesAndRestoresTimestamp()
    {
        Directory.CreateDirectory(_tempDir);
        string zipPath = Path.Combine(_tempDir, "bundle.zip");
        string outDir = Path.Combine(_tempDir, "out");

        byte[] storeData = "Stored file content"u8.ToArray();
        byte[] deflateData = new byte[1_024 * 1024];
        new Random(99).NextBytes(deflateData);
        var expectedTimestamp = new DateTimeOffset(2026, 4, 12, 10, 20, 30, TimeSpan.Zero);

        using (var fs = File.Create(zipPath))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            archive.CreateEntry("sub/");

            var e1 = archive.CreateEntry("sub/plain.txt", CompressionLevel.NoCompression);
            e1.LastWriteTime = expectedTimestamp;
            using (var s = e1.Open())
            {
                s.Write(storeData);
            }

            var e2 = archive.CreateEntry("sub/big.bin", CompressionLevel.Optimal);
            e2.LastWriteTime = expectedTimestamp;
            using (var s = e2.Open())
            {
                s.Write(deflateData);
            }
        }

        PreflightReport report = PreflightAnalyzer.Analyze(zipPath, outDir);
        long reportedBytes = 0;

        using var readStream = File.OpenRead(zipPath);
        foreach (PlannedEntry planned in report.OrderedEntries)
        {
            await EntryExtractor.ExtractEntryAsync(readStream, planned, n => reportedBytes += n);
        }

        Assert.Equal((long)(storeData.Length + deflateData.Length), reportedBytes);
        Assert.True(Directory.Exists(Path.Combine(outDir, "sub")));
        Assert.Equal(storeData, File.ReadAllBytes(Path.Combine(outDir, "sub", "plain.txt")));
        Assert.Equal(deflateData, File.ReadAllBytes(Path.Combine(outDir, "sub", "big.bin")));
        Assert.False(File.Exists(Path.Combine(outDir, "sub", "big.bin.zipvault-part")));
        Assert.Equal(expectedTimestamp.UtcDateTime, File.GetLastWriteTimeUtc(Path.Combine(outDir, "sub", "plain.txt")));
    }

    [Fact]
    public async Task EntryExtractor_RatioZipBomb_AbortsImmediatelyAndDeletesTempPart()
    {
        Directory.CreateDirectory(_tempDir);
        string zipPath = Path.Combine(_tempDir, "bomb.zip");
        string outDir = Path.Combine(_tempDir, "out");

        using (var fs = File.Create(zipPath))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            var e = archive.CreateEntry("zeros.bin", CompressionLevel.Optimal);
            using var s = e.Open();
            s.Write(new byte[2 * 1024 * 1024]);
        }

        PreflightReport report = PreflightAnalyzer.Analyze(zipPath, outDir);
        PlannedEntry real = Assert.Single(report.OrderedEntries);
        PlannedEntry forged = real with { Entry = real.Entry with { UncompressedSize = 1024UL } };

        long bytesWrittenBeforeAbort = 0;
        using var readStream = File.OpenRead(zipPath);
        var ex = await Assert.ThrowsAsync<ZipSecurityException>(() =>
            EntryExtractor.ExtractEntryAsync(readStream, forged, n => bytesWrittenBeforeAbort += n));

        Assert.Equal("ZIP_BOMB_SIZE_MISMATCH", ex.ErrorCode);
        Assert.True(bytesWrittenBeforeAbort < 2 * 1024 * 1024);
        Assert.False(File.Exists(forged.ResolvedTargetPath));
        Assert.False(File.Exists(forged.ResolvedTargetPath + ".zipvault-part"));
    }

    [Fact]
    public async Task EntryExtractor_CrcMismatch_ThrowsAndLeavesTargetAndZipUntouched()
    {
        Directory.CreateDirectory(_tempDir);
        string zipPath = Path.Combine(_tempDir, "crc.zip");
        string outDir = Path.Combine(_tempDir, "out");

        using (var fs = File.Create(zipPath))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            using var s = archive.CreateEntry("data.txt").Open();
            s.Write("verified payload"u8);
        }

        long origZipLen = new FileInfo(zipPath).Length;
        PreflightReport report = PreflightAnalyzer.Analyze(zipPath, outDir);
        PlannedEntry real = Assert.Single(report.OrderedEntries);
        PlannedEntry badCrc = real with
        {
            Entry = real.Entry with { ExpectedCrc32 = real.Entry.ExpectedCrc32 ^ 0xFFFFFFFFU }
        };

        using (var readStream = File.OpenRead(zipPath))
        {
            var ex = await Assert.ThrowsAsync<CrcMismatchException>(() =>
                EntryExtractor.ExtractEntryAsync(readStream, badCrc));
            Assert.Equal(badCrc.Entry.ExpectedCrc32, ex.ExpectedCrc32);
            Assert.Equal(real.Entry.ExpectedCrc32, ex.ActualCrc32);
        }

        Assert.False(File.Exists(badCrc.ResolvedTargetPath));
        Assert.False(File.Exists(badCrc.ResolvedTargetPath + ".zipvault-part"));
        Assert.Equal(origZipLen, new FileInfo(zipPath).Length);
    }

    [Fact]
    public async Task EntryExtractor_PrematureEof_ThrowsAndDeletesTempPart()
    {
        Directory.CreateDirectory(_tempDir);
        string zipPath = Path.Combine(_tempDir, "short.zip");
        string outDir = Path.Combine(_tempDir, "out");

        using (var fs = File.Create(zipPath))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            using var s = archive.CreateEntry("short.txt").Open();
            s.Write("short"u8);
        }

        PreflightReport report = PreflightAnalyzer.Analyze(zipPath, outDir);
        PlannedEntry real = Assert.Single(report.OrderedEntries);
        PlannedEntry inflatedExpected = real with
        {
            Entry = real.Entry with { UncompressedSize = real.Entry.UncompressedSize + 50 }
        };

        using var readStream = File.OpenRead(zipPath);
        var ex = await Assert.ThrowsAsync<ZipFormatException>(() =>
            EntryExtractor.ExtractEntryAsync(readStream, inflatedExpected));

        Assert.Equal("PREMATURE_EOF", ex.ErrorCode);
        Assert.False(File.Exists(inflatedExpected.ResolvedTargetPath));
        Assert.False(File.Exists(inflatedExpected.ResolvedTargetPath + ".zipvault-part"));
    }

    [Fact]
    public async Task EntryExtractor_CancelledMidFile_CleansUpTempPart()
    {
        Directory.CreateDirectory(_tempDir);
        string zipPath = Path.Combine(_tempDir, "cancel.zip");
        string outDir = Path.Combine(_tempDir, "out");

        byte[] payload = new byte[1_024 * 1024];
        new Random(7).NextBytes(payload);

        using (var fs = File.Create(zipPath))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            using var s = archive.CreateEntry("big.bin", CompressionLevel.NoCompression).Open();
            s.Write(payload);
        }

        PreflightReport report = PreflightAnalyzer.Analyze(zipPath, outDir);
        PlannedEntry planned = Assert.Single(report.OrderedEntries);

        using var cts = new CancellationTokenSource();
        using var readStream = File.OpenRead(zipPath);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            EntryExtractor.ExtractEntryAsync(readStream, planned, _ => cts.Cancel(), cancellationToken: cts.Token));

        Assert.False(File.Exists(planned.ResolvedTargetPath));
        Assert.False(File.Exists(planned.ResolvedTargetPath + ".zipvault-part"));
    }
}
