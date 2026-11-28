namespace ZipVault.Core.ZipFormat;

/// <summary>
/// Represents a single entry parsed from the ZIP / ZIP64 Central Directory.
/// </summary>
public sealed record ZipEntryInfo(
    string RawFileName,
    ulong LocalHeaderOffset,
    ulong CompressedSize,
    ulong UncompressedSize,
    ushort CompressionMethod,
    uint ExpectedCrc32,
    ushort GeneralPurposeBitFlag,
    uint ExternalAttributes,
    DateTimeOffset LastModifiedUtc,
    bool IsDirectory)
{
    public bool IsEncrypted => (GeneralPurposeBitFlag & 0x0001) != 0;
    public bool HasDataDescriptor => (GeneralPurposeBitFlag & 0x0008) != 0;
    public bool IsUtf8 => (GeneralPurposeBitFlag & 0x0800) != 0;
}

/// <summary>
/// Archive-level metadata and Central Directory entries parsed by <see cref="Zip64Parser"/>.
/// </summary>
public sealed record ZipArchiveMetadata(
    long ArchiveSizeBytes,
    ulong CentralDirectoryOffset,
    ulong CentralDirectorySizeBytes,
    ulong ExpectedEntryCount,
    bool IsZip64,
    string ArchiveComment,
    IReadOnlyList<ZipEntryInfo> Entries);
