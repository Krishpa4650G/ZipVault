using System.Buffers.Binary;
using System.IO.Compression;
using ZipVault.Core.Engine;
using ZipVault.Core.Exceptions;
using ZipVault.Core.ZipFormat;

namespace ZipVault.Core.Tests;

public sealed class Day6And7Tests
{
    [Fact]
    public void Analyze_ValidArchive_ComputesExactPeakHeadroomAndSpaceSaved()
    {
        using var ms = CreateZipStream(
            ("small.txt", new byte[1_000], CompressionLevel.Optimal),
            ("largest.bin", new byte[200_000], CompressionLevel.NoCompression),
            ("medium.bin", new byte[50_000], CompressionLevel.Optimal));

        const ulong reserve = 4_096UL;
        PreflightReport report = PreflightAnalyzer.Analyze(
            ms,
            "test.zip",
            Path.Combine(Path.GetTempPath(), "ZipVaultPreflightOut"),
            reserve,
            availableDriveBytes: 1_000_000UL,
            driveFormat: "NTFS");

        Assert.True(report.HasEnoughSpace);
        Assert.Equal(3, report.OrderedEntries.Count);
        Assert.Equal(251_000UL, report.TotalUncompressedBytes);
        Assert.Equal(200_000UL, report.LargestEntryUncompressedBytes);
        Assert.Equal(204_096UL, report.ZipVaultRequiredHeadroomBytes);
        Assert.Equal((ulong)ms.Length + 251_000UL, report.StandardUnzipRequiredBytes);
        Assert.True(report.EstimatedSpaceSavedBytes > 0);
        Assert.True(report.OrderedEntries[0].Entry.LocalHeaderOffset < report.OrderedEntries[1].Entry.LocalHeaderOffset);
    }

    [Fact]
    public void Analyze_InsufficientPeakHeadroom_ThrowsInsufficientSpaceExceptionOrFlagsReport()
    {
        using var ms = CreateZipStream(("big.bin", new byte[100_000], CompressionLevel.NoCompression));
        string dest = Path.Combine(Path.GetTempPath(), "ZipVaultSpaceTest");

        var ex = Assert.Throws<InsufficientSpaceException>(() =>
            PreflightAnalyzer.Analyze(ms, "test.zip", dest, safetyReserveBytes: 50_000UL, availableDriveBytes: 120_000UL, driveFormat: "NTFS"));

        Assert.Equal(150_000UL, ex.RequiredBytes);
        Assert.Equal(120_000UL, ex.AvailableBytes);

        PreflightReport nonThrowing = PreflightAnalyzer.Analyze(
            ms,
            "test.zip",
            dest,
            safetyReserveBytes: 50_000UL,
            availableDriveBytes: 120_000UL,
            driveFormat: "NTFS",
            throwIfInsufficientSpace: false);

        Assert.False(nonThrowing.HasEnoughSpace);
    }

    [Fact]
    public void Analyze_EncryptedOrUnsupportedCompression_ThrowsZipFormatException()
    {
        byte[] zipBytes = CreateZipBytes(("secret.txt", "data"u8.ToArray(), CompressionLevel.NoCompression));

        // Set encryption bit (flag bit 0) in Central Directory header
        int cdSigIdx = FindSignature(zipBytes, 0x02014B50U);
        ushort origFlag = BinaryPrimitives.ReadUInt16LittleEndian(zipBytes.AsSpan(cdSigIdx + 8, 2));
        BinaryPrimitives.WriteUInt16LittleEndian(zipBytes.AsSpan(cdSigIdx + 8, 2), (ushort)(origFlag | 0x0001));

        using (var encStream = new MemoryStream(zipBytes))
        {
            var ex = Assert.Throws<ZipFormatException>(() =>
                PreflightAnalyzer.Analyze(encStream, "enc.zip", Path.GetTempPath(), 0, ulong.MaxValue, "NTFS"));
            Assert.Equal("ENCRYPTION_UNSUPPORTED", ex.ErrorCode);
        }

        // Restore flag and set unsupported compression method 9 (Deflate64)
        BinaryPrimitives.WriteUInt16LittleEndian(zipBytes.AsSpan(cdSigIdx + 8, 2), origFlag);
        BinaryPrimitives.WriteUInt16LittleEndian(zipBytes.AsSpan(cdSigIdx + 10, 2), 9);

        using var methodStream = new MemoryStream(zipBytes);
        var methodEx = Assert.Throws<ZipFormatException>(() =>
            PreflightAnalyzer.Analyze(methodStream, "d64.zip", Path.GetTempPath(), 0, ulong.MaxValue, "NTFS"));
        Assert.Equal("COMPRESSION_UNSUPPORTED", methodEx.ErrorCode);
    }

    [Fact]
    public void Analyze_OverlappingEntriesZipBomb_ThrowsOverlappingEntries()
    {
        byte[] zipBytes = CreateZipBytes(
            ("a.bin", new byte[100], CompressionLevel.NoCompression),
            ("b.bin", new byte[100], CompressionLevel.NoCompression));

        int firstCd = FindSignature(zipBytes, 0x02014B50U, 0);
        int secondCd = FindSignature(zipBytes, 0x02014B50U, firstCd + 4);

        // Forge second entry LocalHeaderOffset to overlap first entry's payload (offset 10 instead of >130)
        BinaryPrimitives.WriteUInt32LittleEndian(zipBytes.AsSpan(secondCd + 42, 4), 0U);
        BinaryPrimitives.WriteUInt32LittleEndian(zipBytes.AsSpan(firstCd + 20, 4), 100U);

        // Two entries at offset 0 with 100-byte payload overlap!
        using var ms = new MemoryStream(zipBytes);
        var ex = Assert.Throws<ZipSecurityException>(() =>
            PreflightAnalyzer.Analyze(ms, "overlap.zip", Path.GetTempPath(), 0, ulong.MaxValue, "NTFS"));
        Assert.Equal("OVERLAPPING_ENTRIES", ex.ErrorCode);
    }

    [Fact]
    public void Analyze_Fat32DestinationWithOver4GbEntry_ThrowsFat32FileTooLarge()
    {
        byte[] nameBytes = "huge.iso"u8.ToArray();
        byte[] localHeader = new byte[30 + nameBytes.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(localHeader.AsSpan(0, 4), 0x04034B50U);
        BinaryPrimitives.WriteUInt16LittleEndian(localHeader.AsSpan(26, 2), (ushort)nameBytes.Length);
        nameBytes.CopyTo(localHeader, 30);

        byte[] zip64Extra = new byte[4 + 16];
        BinaryPrimitives.WriteUInt16LittleEndian(zip64Extra.AsSpan(0, 2), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(zip64Extra.AsSpan(2, 2), 16);
        BinaryPrimitives.WriteUInt64LittleEndian(zip64Extra.AsSpan(4, 8), 5_000_000_000UL);
        BinaryPrimitives.WriteUInt64LittleEndian(zip64Extra.AsSpan(12, 8), 10UL);

        byte[] cd = new byte[46 + nameBytes.Length + zip64Extra.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(cd.AsSpan(0, 4), 0x02014B50U);
        BinaryPrimitives.WriteUInt32LittleEndian(cd.AsSpan(20, 4), 0xFFFFFFFFU);
        BinaryPrimitives.WriteUInt32LittleEndian(cd.AsSpan(24, 4), 0xFFFFFFFFU);
        BinaryPrimitives.WriteUInt16LittleEndian(cd.AsSpan(28, 2), (ushort)nameBytes.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(cd.AsSpan(30, 2), (ushort)zip64Extra.Length);
        nameBytes.CopyTo(cd, 46);
        zip64Extra.CopyTo(cd, 46 + nameBytes.Length);

        ulong cdOffset = (ulong)(localHeader.Length + 10);
        byte[] z64Eocd = new byte[56];
        BinaryPrimitives.WriteUInt32LittleEndian(z64Eocd.AsSpan(0, 4), 0x06064B50U);
        BinaryPrimitives.WriteUInt64LittleEndian(z64Eocd.AsSpan(4, 8), 44);
        BinaryPrimitives.WriteUInt64LittleEndian(z64Eocd.AsSpan(24, 8), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(z64Eocd.AsSpan(32, 8), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(z64Eocd.AsSpan(40, 8), (ulong)cd.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(z64Eocd.AsSpan(48, 8), cdOffset);

        byte[] locator = new byte[20];
        BinaryPrimitives.WriteUInt32LittleEndian(locator.AsSpan(0, 4), 0x07064B50U);
        BinaryPrimitives.WriteUInt64LittleEndian(locator.AsSpan(8, 8), cdOffset + (ulong)cd.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(locator.AsSpan(16, 4), 1);

        byte[] eocd = new byte[22];
        BinaryPrimitives.WriteUInt32LittleEndian(eocd.AsSpan(0, 4), 0x06054B50U);
        BinaryPrimitives.WriteUInt16LittleEndian(eocd.AsSpan(8, 2), 0xFFFF);
        BinaryPrimitives.WriteUInt16LittleEndian(eocd.AsSpan(10, 2), 0xFFFF);
        BinaryPrimitives.WriteUInt32LittleEndian(eocd.AsSpan(12, 4), 0xFFFFFFFFU);
        BinaryPrimitives.WriteUInt32LittleEndian(eocd.AsSpan(16, 4), 0xFFFFFFFFU);

        using var ms = new MemoryStream();
        ms.Write(localHeader);
        ms.Write(new byte[10]);
        ms.Write(cd);
        ms.Write(z64Eocd);
        ms.Write(locator);
        ms.Write(eocd);
        ms.Position = 0;

        var ex = Assert.Throws<ZipFormatException>(() =>
            PreflightAnalyzer.Analyze(ms, "fat32.zip", Path.GetTempPath(), 0, ulong.MaxValue, "FAT32"));
        Assert.Equal("FAT32_FILE_TOO_LARGE", ex.ErrorCode);
    }

    [Fact]
    public void Fuzz_MutatedAndTruncatedArchives_NeverThrowUnhandledExceptions()
    {
        byte[] valid = CreateZipBytes(
            ("dir/", [], CompressionLevel.NoCompression),
            ("dir/hello.txt", "hello world payload"u8.ToArray(), CompressionLevel.Optimal),
            ("num.bin", new byte[512], CompressionLevel.NoCompression));

        var rng = new Random(20261128);
        string dest = Path.Combine(Path.GetTempPath(), "ZipVaultFuzzOut");

        for (int iter = 0; iter < 250; iter++)
        {
            byte[] mutated = (byte[])valid.Clone();

            int mode = iter % 3;
            if (mode == 0)
            {
                // Truncate at random length
                int newLen = rng.Next(0, mutated.Length);
                Array.Resize(ref mutated, newLen);
            }
            else if (mode == 1)
            {
                // Flip 1..6 random bytes
                int flips = rng.Next(1, 7);
                for (int f = 0; f < flips; f++)
                {
                    mutated[rng.Next(mutated.Length)] = (byte)rng.Next(256);
                }
            }
            else
            {
                // Corrupt header/offset fields specifically around CD and EOCD
                int start = Math.Max(0, mutated.Length - 160);
                for (int f = 0; f < 4; f++)
                {
                    mutated[rng.Next(start, mutated.Length)] = (byte)(rng.Next(2) == 0 ? 0xFF : rng.Next(256));
                }
            }

            using var ms = new MemoryStream(mutated);
            try
            {
                PreflightAnalyzer.Analyze(ms, "fuzz.zip", dest, 0, ulong.MaxValue, "NTFS");
            }
            catch (ZipVaultException)
            {
                // Expected domain rejection for corrupted/insecure archives.
            }
        }
    }

    private static MemoryStream CreateZipStream(params (string Name, byte[] Data, CompressionLevel Level)[] items) =>
        new(CreateZipBytes(items));

    private static byte[] CreateZipBytes(params (string Name, byte[] Data, CompressionLevel Level)[] items)
    {
        using var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach ((string name, byte[] data, CompressionLevel level) in items)
            {
                var entry = archive.CreateEntry(name, level);
                if (!name.EndsWith('/'))
                {
                    using var s = entry.Open();
                    s.Write(data);
                }
            }
        }
        return ms.ToArray();
    }

    private static int FindSignature(byte[] data, uint signature, int startIndex = 0)
    {
        for (int i = startIndex; i <= data.Length - 4; i++)
        {
            if (BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(i, 4)) == signature)
            {
                return i;
            }
        }
        throw new InvalidOperationException($"Signature 0x{signature:X8} not found.");
    }
}
