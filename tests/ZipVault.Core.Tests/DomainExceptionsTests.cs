using ZipVault.Core.Exceptions;

namespace ZipVault.Core.Tests;

public sealed class DomainExceptionsTests
{
    [Fact]
    public void ZipVaultException_RejectsBlankErrorCode()
    {
        Assert.ThrowsAny<ArgumentException>(() => new ZipVaultException(" ", "msg"));
    }

    [Fact]
    public void ZipFormatException_SetsDefaultsAndProperties()
    {
        var inner = new InvalidDataException("corrupt header");
        var ex = new ZipFormatException("Invalid EOCD", "archive.zip", innerException: inner);

        Assert.Equal("ZIP_FORMAT_ERROR", ex.ErrorCode);
        Assert.Equal("archive.zip", ex.EntryPath);
        Assert.Equal("Invalid EOCD", ex.Message);
        Assert.Same(inner, ex.InnerException);
    }

    [Fact]
    public void ZipSecurityException_SetsCodeAndEntryPath()
    {
        var ex = new ZipSecurityException("Path escapes root", "../../evil.txt", "ZIP_SLIP");

        Assert.Equal("ZIP_SLIP", ex.ErrorCode);
        Assert.Equal("../../evil.txt", ex.EntryPath);
        Assert.Contains("Path escapes root", ex.Message);
    }

    [Fact]
    public void InsufficientSpaceException_PreservesByteCountsAndDrive()
    {
        var ex = new InsufficientSpaceException(10_000_000_000UL, 2_000_000_000UL, @"D:\");

        Assert.Equal("INSUFFICIENT_SPACE", ex.ErrorCode);
        Assert.Equal(10_000_000_000UL, ex.RequiredBytes);
        Assert.Equal(2_000_000_000UL, ex.AvailableBytes);
        Assert.Equal(@"D:\", ex.TargetDrive);
        Assert.Contains(@"D:\", ex.Message);
    }

    [Fact]
    public void CrcMismatchException_FormatsHexValuesAndWarnsArchiveNotTruncated()
    {
        var ex = new CrcMismatchException("folder/big.bin", 0xDEADBEEFU, 0x12345678U);

        Assert.Equal("CRC_MISMATCH", ex.ErrorCode);
        Assert.Equal("folder/big.bin", ex.EntryPath);
        Assert.Equal(0xDEADBEEFU, ex.ExpectedCrc32);
        Assert.Equal(0x12345678U, ex.ActualCrc32);
        Assert.Contains("DEADBEEF", ex.Message);
        Assert.Contains("12345678", ex.Message);
        Assert.Contains("NOT truncated", ex.Message);
    }
}
