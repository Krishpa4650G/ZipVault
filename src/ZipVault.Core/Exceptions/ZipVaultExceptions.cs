namespace ZipVault.Core.Exceptions;

/// <summary>
/// Base exception for all domain-specific failures in the ZipVault engine.
/// </summary>
public class ZipVaultException : Exception
{
    public string ErrorCode { get; }
    public string? EntryPath { get; }

    public ZipVaultException(string errorCode, string message, string? entryPath = null, Exception? innerException = null)
        : base(message, innerException)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(errorCode);
        ErrorCode = errorCode;
        EntryPath = entryPath;
    }
}

/// <summary>
/// Thrown when an archive is malformed, truncated unexpectedly, or uses an unsupported ZIP feature
/// (such as encryption, multi-disk splitting, or unsupported compression methods).
/// </summary>
public sealed class ZipFormatException : ZipVaultException
{
    public ZipFormatException(string message, string? entryPath = null, string errorCode = "ZIP_FORMAT_ERROR", Exception? innerException = null)
        : base(errorCode, message, entryPath, innerException)
    {
    }
}

/// <summary>
/// Thrown when an archive triggers a security guardrail (ZIP-Slip traversal, reserved Windows device name,
/// NTFS Alternate Data Stream, symlink escape, or overlapping/ratio Zip-Bomb).
/// </summary>
public sealed class ZipSecurityException : ZipVaultException
{
    public ZipSecurityException(string message, string? entryPath = null, string errorCode = "ZIP_SECURITY_VIOLATION", Exception? innerException = null)
        : base(errorCode, message, entryPath, innerException)
    {
    }
}

/// <summary>
/// Thrown when the destination drive lacks sufficient space for the peak single-entry headroom or safety reserve.
/// </summary>
public sealed class InsufficientSpaceException : ZipVaultException
{
    public ulong RequiredBytes { get; }
    public ulong AvailableBytes { get; }
    public string? TargetDrive { get; }

    public InsufficientSpaceException(
        ulong requiredBytes,
        ulong availableBytes,
        string? targetDrive = null,
        string? message = null)
        : base(
            "INSUFFICIENT_SPACE",
            message ?? $"Insufficient disk space on '{targetDrive ?? "target drive"}': need {requiredBytes:N0} bytes, available {availableBytes:N0} bytes.")
    {
        RequiredBytes = requiredBytes;
        AvailableBytes = availableBytes;
        TargetDrive = targetDrive;
    }
}

/// <summary>
/// Thrown when an extracted entry fails IEEE 802.3 CRC-32 verification prior to archive truncation.
/// </summary>
public sealed class CrcMismatchException : ZipVaultException
{
    public uint ExpectedCrc32 { get; }
    public uint ActualCrc32 { get; }

    public CrcMismatchException(string entryPath, uint expectedCrc32, uint actualCrc32)
        : base(
            "CRC_MISMATCH",
            $"CRC-32 verification failed for '{entryPath}': expected 0x{expectedCrc32:X8}, got 0x{actualCrc32:X8}. Source archive was NOT truncated.",
            entryPath)
    {
        ExpectedCrc32 = expectedCrc32;
        ActualCrc32 = actualCrc32;
    }
}
