using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using ZipVault.Core.Exceptions;
using ZipVault.Core.ZipFormat;

namespace ZipVault.Core.Tests;

public sealed class Zip64ParserTests
{
    [Fact]
    public void Parse_StandardZipArchive_ReadsEntriesAndDirectoryFlags()
    {
        using var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var dir = archive.CreateEntry("docs/");
            Assert.NotNull(dir);

            var stored = archive.CreateEntry("docs/readme.txt", CompressionLevel.NoCompression);
            using (var s = stored.Open())
            {
                s.Write("Hello ZipVault"u8);
            }

            var deflated = archive.CreateEntry("data/payload.bin", CompressionLevel.Optimal);
            using (var s = deflated.Open())
            {
                s.Write(new byte[4096]);
            }
        }

        ms.Position = 0;
        ZipArchiveMetadata meta = Zip64Parser.Parse(ms);

        Assert.Equal(3UL, meta.ExpectedEntryCount);
        Assert.Equal(3, meta.Entries.Count);

        ZipEntryInfo dirEntry = meta.Entries[0];
        Assert.Equal("docs/", dirEntry.RawFileName);
        Assert.True(dirEntry.IsDirectory);

        ZipEntryInfo storedEntry = meta.Entries[1];
        Assert.Equal("docs/readme.txt", storedEntry.RawFileName);
        Assert.False(storedEntry.IsDirectory);
        Assert.Equal((ushort)0, storedEntry.CompressionMethod);
        Assert.Equal(14UL, storedEntry.UncompressedSize);
        Assert.Equal(14UL, storedEntry.CompressedSize);

        ZipEntryInfo deflatedEntry = meta.Entries[2];
        Assert.Equal("data/payload.bin", deflatedEntry.RawFileName);
        Assert.Equal((ushort)8, deflatedEntry.CompressionMethod);
        Assert.Equal(4096UL, deflatedEntry.UncompressedSize);
        Assert.True(deflatedEntry.CompressedSize < 4096UL);
        Assert.True(deflatedEntry.LocalHeaderOffset > storedEntry.LocalHeaderOffset);
    }

    [Fact]
    public void Parse_MaxCommentWithFakeEocdSignature_FindsRealEocd()
    {
        byte[] baseZip = CreateSingleEntryZip("hello.txt", "world"u8);

        // Build 65535-byte comment containing a decoy EOCD signature (0x06054B50) with wrong comment len.
        byte[] comment = new byte[65535];
        comment.AsSpan().Fill((byte)'A');
        BinaryPrimitives.WriteUInt32LittleEndian(comment.AsSpan(1000, 4), 0x06054B50U);
        BinaryPrimitives.WriteUInt16LittleEndian(comment.AsSpan(1020, 2), 0);

        // Patch EOCD comment length (last 2 bytes of baseZip) and append comment.
        byte[] withComment = new byte[baseZip.Length + comment.Length];
        baseZip.CopyTo(withComment, 0);
        BinaryPrimitives.WriteUInt16LittleEndian(withComment.AsSpan(baseZip.Length - 2, 2), (ushort)comment.Length);
        comment.CopyTo(withComment, baseZip.Length);

        using var ms = new MemoryStream(withComment);
        ZipArchiveMetadata meta = Zip64Parser.Parse(ms);

        Assert.Equal(1UL, meta.ExpectedEntryCount);
        Assert.Equal("hello.txt", meta.Entries[0].RawFileName);
        Assert.Equal(65535, meta.ArchiveComment.Length);
    }

    [Fact]
    public void Parse_FileTooSmallOrMissingEocd_ThrowsZipFormatException()
    {
        using var tiny = new MemoryStream(new byte[10]);
        Assert.Throws<ZipFormatException>(() => Zip64Parser.Parse(tiny));

        using var garbage = new MemoryStream(new byte[128]);
        var ex = Assert.Throws<ZipFormatException>(() => Zip64Parser.Parse(garbage));
        Assert.Equal("EOCD_NOT_FOUND", ex.ErrorCode);
    }

    [Fact]
    public void Parse_MultiDiskEocd_ThrowsMultiDiskUnsupported()
    {
        byte[] zip = CreateSingleEntryZip("a.txt", "abc"u8);
        int eocdOffset = zip.Length - 22;
        BinaryPrimitives.WriteUInt16LittleEndian(zip.AsSpan(eocdOffset + 4, 2), 1); // diskNumber = 1

        using var ms = new MemoryStream(zip);
        var ex = Assert.Throws<ZipFormatException>(() => Zip64Parser.Parse(ms));
        Assert.Equal("MULTIDISK_UNSUPPORTED", ex.ErrorCode);
    }

    [Fact]
    public void Parse_SentinelWithoutZip64Locator_ThrowsZip64LocatorMissing()
    {
        byte[] zip = CreateSingleEntryZip("a.txt", "abc"u8);
        int eocdOffset = zip.Length - 22;
        BinaryPrimitives.WriteUInt32LittleEndian(zip.AsSpan(eocdOffset + 12, 4), 0xFFFFFFFFU);

        using var ms = new MemoryStream(zip);
        var ex = Assert.Throws<ZipFormatException>(() => Zip64Parser.Parse(ms));
        Assert.Equal("ZIP64_LOCATOR_MISSING", ex.ErrorCode);
    }

    [Fact]
    public void Parse_ForgedTotalEntriesOomBomb_ThrowsInvalidEntryCount()
    {
        byte[] zip = CreateSingleEntryZip("a.txt", "abc"u8);
        int eocdOffset = zip.Length - 22;
        BinaryPrimitives.WriteUInt16LittleEndian(zip.AsSpan(eocdOffset + 8, 2), 50000);
        BinaryPrimitives.WriteUInt16LittleEndian(zip.AsSpan(eocdOffset + 10, 2), 50000);

        using var ms = new MemoryStream(zip);
        var ex = Assert.Throws<ZipFormatException>(() => Zip64Parser.Parse(ms));
        Assert.Equal("INVALID_ENTRY_COUNT", ex.ErrorCode);
    }

    [Fact]
    public void Parse_Zip64ArchiveOver4GbOffsetAndSizes_Parses64BitValues()
    {
        const ulong entryOffset = 5_000_000_123UL;
        const ulong uncompSize = 6_000_000_000UL;
        const ulong compSize = 4_500_000_000UL;

        byte[] nameBytes = "big_movie.mkv"u8.ToArray();
        byte[] zip64Extra = new byte[4 + 24];
        BinaryPrimitives.WriteUInt16LittleEndian(zip64Extra.AsSpan(0, 2), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(zip64Extra.AsSpan(2, 2), 24);
        BinaryPrimitives.WriteUInt64LittleEndian(zip64Extra.AsSpan(4, 8), uncompSize);
        BinaryPrimitives.WriteUInt64LittleEndian(zip64Extra.AsSpan(12, 8), compSize);
        BinaryPrimitives.WriteUInt64LittleEndian(zip64Extra.AsSpan(20, 8), entryOffset);

        byte[] cdHeader = BuildCentralDirHeader(
            nameBytes,
            zip64Extra,
            flag: 0x0800,
            method: 8,
            crc32: 0x11223344U,
            compSize32: 0xFFFFFFFFU,
            uncompSize32: 0xFFFFFFFFU,
            localOffset32: 0xFFFFFFFFU,
            dosDate: 0x5821,
            dosTime: 0x6000);

        long cdOffset = 9_600_000_000L;
        long zip64EocdOffset = cdOffset + cdHeader.Length;
        long locatorOffset = zip64EocdOffset + 56;
        long eocdOffset = locatorOffset + 20;
        long totalLen = eocdOffset + 22;

        byte[] zip64Eocd = new byte[56];
        BinaryPrimitives.WriteUInt32LittleEndian(zip64Eocd.AsSpan(0, 4), 0x06064B50U);
        BinaryPrimitives.WriteUInt64LittleEndian(zip64Eocd.AsSpan(4, 8), 44);
        BinaryPrimitives.WriteUInt64LittleEndian(zip64Eocd.AsSpan(24, 8), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(zip64Eocd.AsSpan(32, 8), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(zip64Eocd.AsSpan(40, 8), (ulong)cdHeader.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(zip64Eocd.AsSpan(48, 8), (ulong)cdOffset);

        byte[] locator = new byte[20];
        BinaryPrimitives.WriteUInt32LittleEndian(locator.AsSpan(0, 4), 0x07064B50U);
        BinaryPrimitives.WriteUInt32LittleEndian(locator.AsSpan(4, 4), 0);
        BinaryPrimitives.WriteUInt64LittleEndian(locator.AsSpan(8, 8), (ulong)zip64EocdOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(locator.AsSpan(16, 4), 1);

        byte[] eocd = new byte[22];
        BinaryPrimitives.WriteUInt32LittleEndian(eocd.AsSpan(0, 4), 0x06054B50U);
        BinaryPrimitives.WriteUInt16LittleEndian(eocd.AsSpan(8, 2), 0xFFFF);
        BinaryPrimitives.WriteUInt16LittleEndian(eocd.AsSpan(10, 2), 0xFFFF);
        BinaryPrimitives.WriteUInt32LittleEndian(eocd.AsSpan(12, 4), 0xFFFFFFFFU);
        BinaryPrimitives.WriteUInt32LittleEndian(eocd.AsSpan(16, 4), 0xFFFFFFFFU);

        using var sparseStream = new SparseVirtualStream(
            totalLen,
            (cdOffset, cdHeader),
            (zip64EocdOffset, zip64Eocd),
            (locatorOffset, locator),
            (eocdOffset, eocd));

        ZipArchiveMetadata meta = Zip64Parser.Parse(sparseStream);

        Assert.True(meta.IsZip64);
        Assert.Equal(1UL, meta.ExpectedEntryCount);
        ZipEntryInfo entry = Assert.Single(meta.Entries);
        Assert.Equal("big_movie.mkv", entry.RawFileName);
        Assert.Equal(entryOffset, entry.LocalHeaderOffset);
        Assert.Equal(compSize, entry.CompressedSize);
        Assert.Equal(uncompSize, entry.UncompressedSize);
    }

    [Fact]
    public void Parse_ExtraFields_UnicodePathAndNtfsTimestampAndCp437()
    {
        // Legacy CP437 bytes ("caf" + 0x82 = "café") without UTF-8 flag.
        byte[] cp437Name = [(byte)'c', (byte)'a', (byte)'f', 0x82];
        uint cp437Crc = ComputeCrc32(cp437Name);

        // Info-ZIP Unicode Path (0x7075) overriding with valid CRC.
        byte[] utf8Override = "café-🚀.txt"u8.ToArray();
        byte[] unicodeExtra = new byte[4 + 5 + utf8Override.Length];
        BinaryPrimitives.WriteUInt16LittleEndian(unicodeExtra.AsSpan(0, 2), 0x7075);
        BinaryPrimitives.WriteUInt16LittleEndian(unicodeExtra.AsSpan(2, 2), (ushort)(5 + utf8Override.Length));
        unicodeExtra[4] = 1;
        BinaryPrimitives.WriteUInt32LittleEndian(unicodeExtra.AsSpan(5, 4), cp437Crc);
        utf8Override.CopyTo(unicodeExtra, 9);

        // NTFS Extra Field (0x000A) with exact FILETIME timestamp.
        var expectedUtc = new DateTimeOffset(2026, 5, 10, 14, 30, 45, TimeSpan.Zero);
        byte[] ntfsExtra = new byte[4 + 4 + 4 + 24];
        BinaryPrimitives.WriteUInt16LittleEndian(ntfsExtra.AsSpan(0, 2), 0x000A);
        BinaryPrimitives.WriteUInt16LittleEndian(ntfsExtra.AsSpan(2, 2), 32);
        BinaryPrimitives.WriteUInt16LittleEndian(ntfsExtra.AsSpan(8, 2), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(ntfsExtra.AsSpan(10, 2), 24);
        BinaryPrimitives.WriteInt64LittleEndian(ntfsExtra.AsSpan(12, 8), expectedUtc.ToFileTime());

        byte[] combinedExtra = [.. unicodeExtra, .. ntfsExtra];
        byte[] cdHeader = BuildCentralDirHeader(
            cp437Name,
            combinedExtra,
            flag: 0,
            method: 0,
            crc32: 0,
            compSize32: 0,
            uncompSize32: 0,
            localOffset32: 0,
            dosDate: 0, // invalid DOS date should fall back cleanly
            dosTime: 0);

        byte[] eocd = BuildStandardEocd(1, (uint)cdHeader.Length, 0);

        using var ms = new MemoryStream();
        ms.Write(cdHeader);
        ms.Write(eocd);
        ms.Position = 0;

        ZipArchiveMetadata meta = Zip64Parser.Parse(ms);
        ZipEntryInfo entry = Assert.Single(meta.Entries);
        Assert.Equal("café-🚀.txt", entry.RawFileName);
        Assert.Equal(expectedUtc, entry.LastModifiedUtc);

        // Now corrupt Unicode Path CRC -> should fall back to CP437 ("café").
        BinaryPrimitives.WriteUInt32LittleEndian(cdHeader.AsSpan(46 + cp437Name.Length + 5, 4), cp437Crc ^ 1U);
        ms.Position = 0;
        ms.Write(cdHeader);
        ms.Position = 0;

        ZipEntryInfo fallbackEntry = Assert.Single(Zip64Parser.Parse(ms).Entries);
        Assert.Equal("café", fallbackEntry.RawFileName);
    }

    [Fact]
    public void Parse_EntryWithSentinelMissingZip64ExtraField_ThrowsZip64ExtraMissing()
    {
        byte[] cdHeader = BuildCentralDirHeader(
            "bad.bin"u8.ToArray(),
            [],
            flag: 0,
            method: 0,
            crc32: 0,
            compSize32: 0xFFFFFFFFU,
            uncompSize32: 10,
            localOffset32: 0,
            dosDate: 0x5821,
            dosTime: 0);

        byte[] eocd = BuildStandardEocd(1, (uint)cdHeader.Length, 0);

        using var ms = new MemoryStream();
        ms.Write(cdHeader);
        ms.Write(eocd);
        ms.Position = 0;

        var ex = Assert.Throws<ZipFormatException>(() => Zip64Parser.Parse(ms));
        Assert.Equal("ZIP64_EXTRA_MISSING", ex.ErrorCode);
    }

    private static byte[] CreateSingleEntryZip(string entryName, ReadOnlySpan<byte> content)
    {
        using var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var entry = archive.CreateEntry(entryName, CompressionLevel.NoCompression);
            using var s = entry.Open();
            s.Write(content);
        }
        return ms.ToArray();
    }

    private static byte[] BuildCentralDirHeader(
        byte[] fileNameBytes,
        byte[] extraBytes,
        ushort flag,
        ushort method,
        uint crc32,
        uint compSize32,
        uint uncompSize32,
        uint localOffset32,
        ushort dosDate,
        ushort dosTime)
    {
        byte[] buf = new byte[46 + fileNameBytes.Length + extraBytes.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0, 4), 0x02014B50U);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(8, 2), flag);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(10, 2), method);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(12, 2), dosTime);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(14, 2), dosDate);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(16, 4), crc32);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(20, 4), compSize32);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(24, 4), uncompSize32);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(28, 2), (ushort)fileNameBytes.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(30, 2), (ushort)extraBytes.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(42, 4), localOffset32);
        fileNameBytes.CopyTo(buf, 46);
        extraBytes.CopyTo(buf, 46 + fileNameBytes.Length);
        return buf;
    }

    private static byte[] BuildStandardEocd(ushort entryCount, uint cdSize, uint cdOffset)
    {
        byte[] eocd = new byte[22];
        BinaryPrimitives.WriteUInt32LittleEndian(eocd.AsSpan(0, 4), 0x06054B50U);
        BinaryPrimitives.WriteUInt16LittleEndian(eocd.AsSpan(8, 2), entryCount);
        BinaryPrimitives.WriteUInt16LittleEndian(eocd.AsSpan(10, 2), entryCount);
        BinaryPrimitives.WriteUInt32LittleEndian(eocd.AsSpan(12, 4), cdSize);
        BinaryPrimitives.WriteUInt32LittleEndian(eocd.AsSpan(16, 4), cdOffset);
        return eocd;
    }

    private static uint ComputeCrc32(ReadOnlySpan<byte> data)
    {
        uint crc = 0xFFFFFFFFU;
        foreach (byte b in data)
        {
            crc ^= b;
            for (int i = 0; i < 8; i++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320U : crc >> 1;
            }
        }
        return ~crc;
    }

    private sealed class SparseVirtualStream(long length, params (long Offset, byte[] Data)[] segments) : Stream
    {
        private long _position;

        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => length;
        public override long Position
        {
            get => _position;
            set => _position = value;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_position >= length)
            {
                return 0;
            }

            int toRead = (int)Math.Min(count, length - _position);
            buffer.AsSpan(offset, toRead).Clear();

            long readEnd = _position + toRead;
            foreach ((long segStart, byte[] segData) in segments)
            {
                long segEnd = segStart + segData.Length;
                long overlapStart = Math.Max(_position, segStart);
                long overlapEnd = Math.Min(readEnd, segEnd);
                if (overlapStart < overlapEnd)
                {
                    int len = (int)(overlapEnd - overlapStart);
                    segData.AsSpan((int)(overlapStart - segStart), len)
                        .CopyTo(buffer.AsSpan(offset + (int)(overlapStart - _position), len));
                }
            }

            _position += toRead;
            return toRead;
        }

        public override long Seek(long offset, SeekOrigin origin)
        {
            _position = origin switch
            {
                SeekOrigin.Begin => offset,
                SeekOrigin.Current => _position + offset,
                SeekOrigin.End => length + offset,
                _ => throw new ArgumentOutOfRangeException(nameof(origin))
            };
            return _position;
        }

        public override void Flush() { }
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
