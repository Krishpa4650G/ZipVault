using System.Buffers.Binary;
using System.Text;
using ZipVault.Core.Engine;
using ZipVault.Core.Exceptions;

namespace ZipVault.Core.ZipFormat;

/// <summary>
/// Parses ZIP and ZIP64 End of Central Directory records, ZIP64 Locators,
/// Central Directory headers, and extra fields (0x0001, 0x7075, 0x000A).
/// </summary>
public static class Zip64Parser
{
    private const uint EocdSignature = 0x06054B50;
    private const uint Zip64LocatorSignature = 0x07064B50;
    private const uint Zip64EocdSignature = 0x06064B50;
    private const uint CentralDirHeaderSignature = 0x02014B50;
    private const uint LocalFileHeaderSignature = 0x04034B50;

    private const int EocdMinSize = 22;
    private const int Zip64LocatorSize = 20;
    private const int Zip64EocdMinSize = 56;
    private const int CentralDirFixedHeaderSize = 46;
    private const int LocalFileHeaderFixedSize = 30;
    private const int MaxZipCommentLength = 65535;

    private const ushort ExtraIdZip64 = 0x0001;
    private const ushort ExtraIdNtfs = 0x000A;
    private const ushort ExtraIdUnicodePath = 0x7075;

    private static readonly Encoding LegacyCp437 =
        CodePagesEncodingProvider.Instance.GetEncoding(437) ?? Encoding.Latin1;

    public static ZipArchiveMetadata Parse(string archivePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(archivePath);

        using var stream = new FileStream(
            archivePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 65536);

        return Parse(stream);
    }

    public static ZipArchiveMetadata Parse(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanSeek || !stream.CanRead)
        {
            throw new ArgumentException("Archive stream must support seeking and reading.", nameof(stream));
        }

        long archiveLength = stream.Length;
        if (archiveLength < EocdMinSize)
        {
            throw new ZipFormatException("File is too small to be a valid ZIP archive.");
        }

        long eocdOffset = FindEocdOffset(stream, archiveLength);
        var eocd = ReadEocd(stream, eocdOffset, archiveLength);

        bool isZip64 = false;
        ulong cdOffset = eocd.CdOffset32;
        ulong cdSize = eocd.CdSize32;
        ulong entryCount = eocd.TotalEntries16;
        ulong cdUpperBound = (ulong)eocdOffset;

        bool hasSentinel = eocd.DiskNumber == 0xFFFF
            || eocd.CdStartDisk == 0xFFFF
            || eocd.EntriesOnDisk16 == 0xFFFF
            || eocd.TotalEntries16 == 0xFFFF
            || eocd.CdSize32 == 0xFFFFFFFF
            || eocd.CdOffset32 == 0xFFFFFFFF;

        if (TryReadZip64Locator(stream, eocdOffset, out ulong zip64EocdOffset))
        {
            isZip64 = true;
            var z64 = ReadZip64Eocd(stream, zip64EocdOffset, eocdOffset);

            cdOffset = z64.CdOffset;
            cdSize = z64.CdSize;
            entryCount = z64.TotalEntries;
            cdUpperBound = Math.Min(cdUpperBound, zip64EocdOffset);
        }
        else if (hasSentinel)
        {
            throw new ZipFormatException(
                "Archive uses ZIP64 sentinel values without a ZIP64 End of Central Directory Locator.",
                errorCode: "ZIP64_LOCATOR_MISSING");
        }

        // Validate Central Directory bounds without integer overflow.
        if (cdOffset > cdUpperBound || cdSize > cdUpperBound - cdOffset)
        {
            throw new ZipFormatException(
                $"Central Directory bounds (offset={cdOffset}, size={cdSize}) exceed valid archive region ({cdUpperBound}).",
                errorCode: "INVALID_CD_BOUNDS");
        }

        // Guard against forged entry counts attempting massive allocations.
        if (entryCount > cdSize / CentralDirFixedHeaderSize)
        {
            throw new ZipFormatException(
                $"Declared entry count ({entryCount}) cannot fit inside Central Directory size ({cdSize} bytes).",
                errorCode: "INVALID_ENTRY_COUNT");
        }

        var entries = ReadCentralDirectoryEntries(stream, cdOffset, cdSize, entryCount);

        return new ZipArchiveMetadata(
            ArchiveSizeBytes: archiveLength,
            CentralDirectoryOffset: cdOffset,
            CentralDirectorySizeBytes: cdSize,
            ExpectedEntryCount: entryCount,
            IsZip64: isZip64,
            ArchiveComment: eocd.Comment,
            Entries: entries);
    }

    /// <summary>
    /// Reads the Local File Header (0x04034B50) for <paramref name="entry"/> and returns
    /// the exact byte offset where its compressed payload begins, validating stream bounds.
    /// </summary>
    public static ulong ReadLocalDataOffset(Stream stream, ZipEntryInfo entry)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(entry);

        ulong archiveLen = (ulong)stream.Length;
        if (entry.LocalHeaderOffset > archiveLen || LocalFileHeaderFixedSize > archiveLen - entry.LocalHeaderOffset)
        {
            throw new ZipFormatException(
                "Local File Header offset exceeds archive bounds.",
                entry.RawFileName,
                "INVALID_LOCAL_HEADER");
        }

        Span<byte> header = stackalloc byte[LocalFileHeaderFixedSize];
        stream.Position = (long)entry.LocalHeaderOffset;
        stream.ReadExactly(header);

        uint signature = BinaryPrimitives.ReadUInt32LittleEndian(header[..4]);
        if (signature != LocalFileHeaderSignature)
        {
            throw new ZipFormatException(
                $"Invalid Local File Header signature 0x{signature:X8}.",
                entry.RawFileName,
                "INVALID_LOCAL_HEADER");
        }

        ushort lfhMethod = BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(8, 2));
        if (lfhMethod != entry.CompressionMethod)
        {
            throw new ZipFormatException(
                $"Local File Header compression method ({lfhMethod}) mismatches Central Directory ({entry.CompressionMethod}).",
                entry.RawFileName,
                "INVALID_LOCAL_HEADER");
        }

        ushort fileNameLen = BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(26, 2));
        ushort extraLen = BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(28, 2));

        ulong dataOffset = entry.LocalHeaderOffset + LocalFileHeaderFixedSize + fileNameLen + extraLen;
        if (dataOffset > archiveLen || entry.CompressedSize > archiveLen - dataOffset)
        {
            throw new ZipFormatException(
                $"Entry compressed payload (offset={dataOffset}, size={entry.CompressedSize}) exceeds archive bounds ({archiveLen}).",
                entry.RawFileName,
                "INVALID_LOCAL_HEADER");
        }

        return dataOffset;
    }

    private static long FindEocdOffset(Stream stream, long archiveLength)
    {
        int scanLen = (int)Math.Min(archiveLength, EocdMinSize + MaxZipCommentLength);
        long scanStart = archiveLength - scanLen;
        byte[] buffer = new byte[scanLen];

        stream.Position = scanStart;
        stream.ReadExactly(buffer);

        for (int i = scanLen - EocdMinSize; i >= 0; i--)
        {
            if (BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(i, 4)) != EocdSignature)
            {
                continue;
            }

            ushort commentLen = BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(i + 20, 2));
            if (i + EocdMinSize + commentLen == scanLen)
            {
                return scanStart + i;
            }
        }

        throw new ZipFormatException(
            "End of Central Directory (EOCD) record was not found.",
            errorCode: "EOCD_NOT_FOUND");
    }

    private static EocdRecord ReadEocd(Stream stream, long eocdOffset, long archiveLength)
    {
        Span<byte> fixedBytes = stackalloc byte[EocdMinSize];
        stream.Position = eocdOffset;
        stream.ReadExactly(fixedBytes);

        ushort diskNumber = BinaryPrimitives.ReadUInt16LittleEndian(fixedBytes.Slice(4, 2));
        ushort cdStartDisk = BinaryPrimitives.ReadUInt16LittleEndian(fixedBytes.Slice(6, 2));
        ushort entriesOnDisk = BinaryPrimitives.ReadUInt16LittleEndian(fixedBytes.Slice(8, 2));
        ushort totalEntries = BinaryPrimitives.ReadUInt16LittleEndian(fixedBytes.Slice(10, 2));
        uint cdSize = BinaryPrimitives.ReadUInt32LittleEndian(fixedBytes.Slice(12, 4));
        uint cdOffset = BinaryPrimitives.ReadUInt32LittleEndian(fixedBytes.Slice(16, 4));
        ushort commentLen = BinaryPrimitives.ReadUInt16LittleEndian(fixedBytes.Slice(20, 2));

        if ((diskNumber != 0 && diskNumber != 0xFFFF)
            || (cdStartDisk != 0 && cdStartDisk != 0xFFFF)
            || entriesOnDisk != totalEntries)
        {
            throw new ZipFormatException(
                "Multi-disk or split ZIP archives are not supported.",
                errorCode: "MULTIDISK_UNSUPPORTED");
        }

        string comment = string.Empty;
        if (commentLen > 0)
        {
            if (eocdOffset + EocdMinSize + commentLen > archiveLength)
            {
                throw new ZipFormatException("ZIP comment extends past end of file.");
            }

            byte[] commentBytes = new byte[commentLen];
            stream.ReadExactly(commentBytes);
            comment = Encoding.UTF8.GetString(commentBytes);
        }

        return new EocdRecord(diskNumber, cdStartDisk, entriesOnDisk, totalEntries, cdSize, cdOffset, comment);
    }

    private static bool TryReadZip64Locator(Stream stream, long eocdOffset, out ulong zip64EocdOffset)
    {
        zip64EocdOffset = 0;
        if (eocdOffset < Zip64LocatorSize)
        {
            return false;
        }

        Span<byte> locator = stackalloc byte[Zip64LocatorSize];
        stream.Position = eocdOffset - Zip64LocatorSize;
        stream.ReadExactly(locator);

        if (BinaryPrimitives.ReadUInt32LittleEndian(locator[..4]) != Zip64LocatorSignature)
        {
            return false;
        }

        uint diskWithZip64Eocd = BinaryPrimitives.ReadUInt32LittleEndian(locator.Slice(4, 4));
        zip64EocdOffset = BinaryPrimitives.ReadUInt64LittleEndian(locator.Slice(8, 8));
        uint totalDisks = BinaryPrimitives.ReadUInt32LittleEndian(locator.Slice(16, 4));

        if (diskWithZip64Eocd != 0 || totalDisks > 1)
        {
            throw new ZipFormatException(
                "Multi-disk ZIP64 archives are not supported.",
                errorCode: "MULTIDISK_UNSUPPORTED");
        }

        return true;
    }

    private static Zip64EocdRecord ReadZip64Eocd(Stream stream, ulong zip64EocdOffset, long eocdOffset)
    {
        long locatorOffset = eocdOffset - Zip64LocatorSize;
        if (zip64EocdOffset > (ulong)locatorOffset || (ulong)locatorOffset - zip64EocdOffset < Zip64EocdMinSize)
        {
            throw new ZipFormatException(
                $"ZIP64 EOCD offset ({zip64EocdOffset}) is invalid relative to locator ({locatorOffset}).",
                errorCode: "INVALID_ZIP64_EOCD");
        }

        Span<byte> buf = stackalloc byte[Zip64EocdMinSize];
        stream.Position = (long)zip64EocdOffset;
        stream.ReadExactly(buf);

        if (BinaryPrimitives.ReadUInt32LittleEndian(buf[..4]) != Zip64EocdSignature)
        {
            throw new ZipFormatException(
                "ZIP64 End of Central Directory signature mismatch.",
                errorCode: "INVALID_ZIP64_EOCD");
        }

        ulong remainingRecordSize = BinaryPrimitives.ReadUInt64LittleEndian(buf.Slice(4, 8));
        if (remainingRecordSize < 44)
        {
            throw new ZipFormatException(
                $"ZIP64 EOCD record size ({remainingRecordSize}) is smaller than minimum 44 bytes.",
                errorCode: "INVALID_ZIP64_EOCD");
        }

        uint diskNumber = BinaryPrimitives.ReadUInt32LittleEndian(buf.Slice(16, 4));
        uint cdStartDisk = BinaryPrimitives.ReadUInt32LittleEndian(buf.Slice(20, 4));
        ulong entriesOnDisk = BinaryPrimitives.ReadUInt64LittleEndian(buf.Slice(24, 8));
        ulong totalEntries = BinaryPrimitives.ReadUInt64LittleEndian(buf.Slice(32, 8));
        ulong cdSize = BinaryPrimitives.ReadUInt64LittleEndian(buf.Slice(40, 8));
        ulong cdOffset = BinaryPrimitives.ReadUInt64LittleEndian(buf.Slice(48, 8));

        if (diskNumber != 0 || cdStartDisk != 0 || entriesOnDisk != totalEntries)
        {
            throw new ZipFormatException(
                "Multi-disk ZIP64 archives are not supported.",
                errorCode: "MULTIDISK_UNSUPPORTED");
        }

        return new Zip64EocdRecord(totalEntries, cdSize, cdOffset);
    }

    private static List<ZipEntryInfo> ReadCentralDirectoryEntries(
        Stream stream,
        ulong cdOffset,
        ulong cdSize,
        ulong expectedEntryCount)
    {
        var entries = new List<ZipEntryInfo>((int)Math.Min(expectedEntryCount, 65536));
        stream.Position = (long)cdOffset;
        ulong cdEnd = cdOffset + cdSize;

        Span<byte> header = stackalloc byte[CentralDirFixedHeaderSize];

        for (ulong i = 0; i < expectedEntryCount; i++)
        {
            if ((ulong)stream.Position + CentralDirFixedHeaderSize > cdEnd)
            {
                throw new ZipFormatException(
                    $"Central Directory truncated before reading entry {i} of {expectedEntryCount}.");
            }

            stream.ReadExactly(header);

            uint signature = BinaryPrimitives.ReadUInt32LittleEndian(header[..4]);
            if (signature != CentralDirHeaderSignature)
            {
                throw new ZipFormatException(
                    $"Unexpected Central Directory entry signature 0x{signature:X8} at index {i}.");
            }

            byte hostOs = header[5];
            ushort flag = BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(8, 2));
            ushort method = BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(10, 2));
            ushort dosTime = BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(12, 2));
            ushort dosDate = BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(14, 2));
            uint crc32 = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(16, 4));
            uint compSize32 = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(20, 4));
            uint uncompSize32 = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(24, 4));
            ushort fileNameLen = BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(28, 2));
            ushort extraLen = BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(30, 2));
            ushort commentLen = BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(32, 2));
            ushort diskStart16 = BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(34, 2));
            uint externalAttrs = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(38, 4));
            uint localHeaderOffset32 = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(42, 4));

            ulong variableLen = (ulong)fileNameLen + extraLen + commentLen;
            if ((ulong)stream.Position + variableLen > cdEnd)
            {
                throw new ZipFormatException(
                    $"Central Directory entry {i} variable fields exceed Central Directory bounds.");
            }

            byte[] fileNameBytes = fileNameLen > 0 ? new byte[fileNameLen] : [];
            if (fileNameLen > 0)
            {
                stream.ReadExactly(fileNameBytes);
            }

            byte[] extraBytes = extraLen > 0 ? new byte[extraLen] : [];
            if (extraLen > 0)
            {
                stream.ReadExactly(extraBytes);
            }

            if (commentLen > 0)
            {
                stream.Seek(commentLen, SeekOrigin.Current);
            }

            bool isUtf8 = (flag & 0x0800) != 0;
            string rawFileName = fileNameBytes.Length == 0
                ? string.Empty
                : (isUtf8 ? Encoding.UTF8 : LegacyCp437).GetString(fileNameBytes);

            ulong uncompSize = uncompSize32;
            ulong compSize = compSize32;
            ulong localOffset = localHeaderOffset32;
            uint diskStart = diskStart16;
            DateTimeOffset lastModifiedUtc = DecodeDosDateTime(dosDate, dosTime);

            ParseExtraFields(
                extraBytes,
                fileNameBytes,
                rawFileName,
                uncompSize32 == 0xFFFFFFFF,
                compSize32 == 0xFFFFFFFF,
                localHeaderOffset32 == 0xFFFFFFFF,
                diskStart16 == 0xFFFF,
                ref uncompSize,
                ref compSize,
                ref localOffset,
                ref diskStart,
                ref rawFileName,
                ref lastModifiedUtc);

            if (diskStart != 0)
            {
                throw new ZipFormatException(
                    "Multi-disk ZIP entries are not supported.",
                    rawFileName,
                    errorCode: "MULTIDISK_UNSUPPORTED");
            }

            bool hasDirSuffix = rawFileName.EndsWith('/') || rawFileName.EndsWith('\\');
            bool isDosHost = hostOs is 0 or 10 or 11 or 14;
            bool hasDosDirAttr = isDosHost && (externalAttrs & 0x10) != 0 && uncompSize == 0;
            bool hasUnixDirAttr = hostOs == 3 && ((externalAttrs >> 16) & 0xF000U) == 0x4000U && uncompSize == 0;
            bool isDirectory = hasDirSuffix || hasDosDirAttr || hasUnixDirAttr;

            entries.Add(new ZipEntryInfo(
                RawFileName: rawFileName,
                LocalHeaderOffset: localOffset,
                CompressedSize: compSize,
                UncompressedSize: uncompSize,
                CompressionMethod: method,
                ExpectedCrc32: crc32,
                GeneralPurposeBitFlag: flag,
                ExternalAttributes: externalAttrs,
                LastModifiedUtc: lastModifiedUtc,
                IsDirectory: isDirectory));
        }

        if ((ulong)stream.Position != cdEnd)
        {
            throw new ZipFormatException(
                $"Central Directory ended at {stream.Position}, expected {cdEnd}.");
        }

        return entries;
    }

    private static void ParseExtraFields(
        ReadOnlySpan<byte> extra,
        ReadOnlySpan<byte> rawFileNameBytes,
        string entryNameForError,
        bool needZip64Uncomp,
        bool needZip64Comp,
        bool needZip64Offset,
        bool needZip64Disk,
        ref ulong uncompSize,
        ref ulong compSize,
        ref ulong localOffset,
        ref uint diskStart,
        ref string fileName,
        ref DateTimeOffset lastModifiedUtc)
    {
        bool resolvedZip64 = !(needZip64Uncomp || needZip64Comp || needZip64Offset || needZip64Disk);
        int pos = 0;

        while (pos + 4 <= extra.Length)
        {
            ushort headerId = BinaryPrimitives.ReadUInt16LittleEndian(extra.Slice(pos, 2));
            ushort dataSize = BinaryPrimitives.ReadUInt16LittleEndian(extra.Slice(pos + 2, 2));
            pos += 4;

            if (pos + dataSize > extra.Length)
            {
                throw new ZipFormatException(
                    $"Malformed extra field 0x{headerId:X4} exceeds entry extra data.",
                    entryNameForError);
            }

            ReadOnlySpan<byte> payload = extra.Slice(pos, dataSize);
            pos += dataSize;

            switch (headerId)
            {
                case ExtraIdZip64:
                {
                    int zPos = 0;
                    if (needZip64Uncomp)
                    {
                        uncompSize = ReadUInt64Checked(payload, ref zPos, entryNameForError);
                    }
                    if (needZip64Comp)
                    {
                        compSize = ReadUInt64Checked(payload, ref zPos, entryNameForError);
                    }
                    if (needZip64Offset)
                    {
                        localOffset = ReadUInt64Checked(payload, ref zPos, entryNameForError);
                    }
                    if (needZip64Disk)
                    {
                        if (zPos + 4 > payload.Length)
                        {
                            throw new ZipFormatException("Truncated ZIP64 disk start field.", entryNameForError);
                        }

                        diskStart = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(zPos, 4));
                    }

                    resolvedZip64 = true;
                    break;
                }

                case ExtraIdUnicodePath:
                {
                    // Info-ZIP Unicode Path Extra Field: Version (1B), NameCRC32 (4B), UTF-8 Name
                    if (payload.Length >= 5 && payload[0] == 1)
                    {
                        uint expectedNameCrc = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(1, 4));
                        if (expectedNameCrc == Crc32Calculator.Compute(rawFileNameBytes))
                        {
                            fileName = Encoding.UTF8.GetString(payload[5..]);
                        }
                    }
                    break;
                }

                case ExtraIdNtfs:
                {
                    // NTFS Extra Field: Reserved (4B), then Attribute Tag (2B) + Tag Size (2B)
                    int nPos = 4;
                    while (nPos + 4 <= payload.Length)
                    {
                        ushort tag = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(nPos, 2));
                        ushort tagSize = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(nPos + 2, 2));
                        nPos += 4;

                        if (nPos + tagSize > payload.Length)
                        {
                            break;
                        }

                        if (tag == 0x0001 && tagSize >= 24)
                        {
                            long mtimeFileTime = BinaryPrimitives.ReadInt64LittleEndian(payload.Slice(nPos, 8));
                            if (mtimeFileTime > 0 && mtimeFileTime <= DateTime.MaxValue.ToFileTimeUtc())
                            {
                                lastModifiedUtc = DateTimeOffset.FromFileTime(mtimeFileTime).ToUniversalTime();
                            }
                            break;
                        }

                        nPos += tagSize;
                    }
                    break;
                }
            }
        }

        if (!resolvedZip64)
        {
            throw new ZipFormatException(
                "Entry contains 0xFFFFFFFF/0xFFFF ZIP64 sentinel values without a ZIP64 extra field (0x0001).",
                entryNameForError,
                errorCode: "ZIP64_EXTRA_MISSING");
        }
    }

    private static ulong ReadUInt64Checked(ReadOnlySpan<byte> payload, ref int offset, string entryName)
    {
        if (offset + 8 > payload.Length)
        {
            throw new ZipFormatException("Truncated ZIP64 extra field.", entryName);
        }

        ulong value = BinaryPrimitives.ReadUInt64LittleEndian(payload.Slice(offset, 8));
        offset += 8;
        return value;
    }

    private static DateTimeOffset DecodeDosDateTime(ushort dosDate, ushort dosTime)
    {
        int year = ((dosDate >> 9) & 0x7F) + 1980;
        int month = (dosDate >> 5) & 0x0F;
        int day = dosDate & 0x1F;
        int hour = (dosTime >> 11) & 0x1F;
        int minute = (dosTime >> 5) & 0x3F;
        int second = (dosTime & 0x1F) * 2;

        if (month is < 1 or > 12 || day < 1 || day > DateTime.DaysInMonth(year, month)
            || hour > 23 || minute > 59 || second > 59)
        {
            return new DateTimeOffset(1980, 1, 1, 0, 0, 0, TimeSpan.Zero);
        }

        return new DateTimeOffset(year, month, day, hour, minute, second, TimeSpan.Zero);
    }

    private readonly record struct EocdRecord(
        ushort DiskNumber,
        ushort CdStartDisk,
        ushort EntriesOnDisk16,
        ushort TotalEntries16,
        uint CdSize32,
        uint CdOffset32,
        string Comment);

    private readonly record struct Zip64EocdRecord(
        ulong TotalEntries,
        ulong CdSize,
        ulong CdOffset);
}
