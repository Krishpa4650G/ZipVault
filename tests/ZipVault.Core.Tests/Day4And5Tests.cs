using System.Buffers.Binary;
using System.IO.Compression;
using ZipVault.Core.Exceptions;
using ZipVault.Core.Security;
using ZipVault.Core.ZipFormat;

namespace ZipVault.Core.Tests;

public sealed class Day4And5Tests
{
    [Fact]
    public async Task ReadLocalDataOffset_AndBoundedReadStream_DecompressesWithoutOverReading()
    {
        byte[] expectedText = "Hello ZipVault Local Header & BoundedStream!"u8.ToArray();
        byte[] expectedDeflate = Enumerable.Range(0, 8192).Select(i => (byte)(i % 251)).ToArray();

        using var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            using (var s = archive.CreateEntry("plain.txt", CompressionLevel.NoCompression).Open())
            {
                s.Write(expectedText);
            }

            using (var s = archive.CreateEntry("nested/blob.bin", CompressionLevel.Optimal).Open())
            {
                s.Write(expectedDeflate);
            }
        }

        ms.Position = 0;
        ZipArchiveMetadata meta = Zip64Parser.Parse(ms);

        // Verify stored entry via ReadLocalDataOffset + BoundedReadStream
        ZipEntryInfo plain = meta.Entries[0];
        ulong plainDataOffset = Zip64Parser.ReadLocalDataOffset(ms, plain);
        ms.Position = (long)plainDataOffset;
        using (var bounded = new BoundedReadStream(ms, plain.CompressedSize))
        {
            byte[] actual = new byte[plain.UncompressedSize + 16];
            int read = await bounded.ReadAsync(actual);
            Assert.Equal((int)plain.UncompressedSize, read);
            Assert.Equal(0UL, bounded.BytesRemaining);
            Assert.Equal(expectedText, actual[..read]);
        }

        // Verify deflated entry via ReadLocalDataOffset + BoundedReadStream + DeflateStream
        ZipEntryInfo blob = meta.Entries[1];
        ulong blobDataOffset = Zip64Parser.ReadLocalDataOffset(ms, blob);
        ms.Position = (long)blobDataOffset;
        using (var bounded = new BoundedReadStream(ms, blob.CompressedSize))
        using (var deflate = new DeflateStream(bounded, CompressionMode.Decompress, leaveOpen: true))
        using (var outMs = new MemoryStream())
        {
            await deflate.CopyToAsync(outMs);
            Assert.Equal(expectedDeflate, outMs.ToArray());
        }
    }

    [Fact]
    public void ReadLocalDataOffset_InvalidSignatureOrOutOfBounds_ThrowsZipFormatException()
    {
        using var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            using var s = archive.CreateEntry("a.txt").Open();
            s.Write("abc"u8);
        }

        ms.Position = 0;
        ZipEntryInfo entry = Assert.Single(Zip64Parser.Parse(ms).Entries);

        // Corrupt Local File Header signature at offset 0
        byte[] bytes = ms.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0, 4), 0xDEADBEEFU);
        using var badSigStream = new MemoryStream(bytes);
        var ex = Assert.Throws<ZipFormatException>(() => Zip64Parser.ReadLocalDataOffset(badSigStream, entry));
        Assert.Equal("INVALID_LOCAL_HEADER", ex.ErrorCode);

        // Offset past EOF
        ZipEntryInfo outOfBounds = entry with { LocalHeaderOffset = (ulong)bytes.Length + 10 };
        ms.Position = 0;
        Assert.Throws<ZipFormatException>(() => Zip64Parser.ReadLocalDataOffset(ms, outOfBounds));
    }

    [Theory]
    [InlineData("../evil.txt")]
    [InlineData("..\\evil.txt")]
    [InlineData("a/../../evil.txt")]
    [InlineData("./hidden")]
    [InlineData("/etc/passwd")]
    [InlineData("\\Windows\\System32\\cmd.exe")]
    [InlineData("C:\\evil.txt")]
    [InlineData("\\\\server\\share\\evil.txt")]
    [InlineData("file.txt:Zone.Identifier")]
    [InlineData("CON")]
    [InlineData("folder/con.txt")]
    [InlineData("NUL.log")]
    [InlineData("COM1")]
    [InlineData("LPT9.dat")]
    [InlineData("trailing-dot.")]
    [InlineData("trailing-space ")]
    [InlineData("null\0byte.txt")]
    [InlineData("")]
    public void PathSanitizer_AdversarialPaths_ThrowZipSecurityException(string maliciousPath)
    {
        string root = Path.Combine(Path.GetTempPath(), "ZipVaultTestRoot");
        Assert.Throws<ZipSecurityException>(() => PathSanitizer.SanitizeAndResolve(root, maliciousPath));
    }

    [Theory]
    [InlineData(0xA1FF0000U)] // Unix symlink mode 0xA000
    [InlineData(0x00000400U)] // Windows FILE_ATTRIBUTE_REPARSE_POINT
    public void PathSanitizer_SymlinkOrReparsePointEntry_ThrowsSymlinkBlocked(uint externalAttrs)
    {
        string root = Path.Combine(Path.GetTempPath(), "ZipVaultTestRoot");
        var entry = new ZipEntryInfo(
            "link.txt",
            0,
            10,
            10,
            0,
            0,
            0,
            externalAttrs,
            DateTimeOffset.UtcNow,
            false);

        var ex = Assert.Throws<ZipSecurityException>(() => PathSanitizer.SanitizeAndResolve(root, entry));
        Assert.Equal("SYMLINK_BLOCKED", ex.ErrorCode);
    }

    [Fact]
    public void PathSanitizer_ValidPathsAndLongPaths_ResolveSafelyInsideRoot()
    {
        string root = Path.Combine(Path.GetTempPath(), "ZipVaultTestRoot");

        string dotfile = PathSanitizer.SanitizeAndResolve(root, ".gitignore");
        Assert.Equal(Path.Combine(Path.GetFullPath(root), ".gitignore"), dotfile);

        string dir = PathSanitizer.SanitizeAndResolve(root, "docs/sub/", isDirectory: true);
        Assert.Equal(Path.Combine(Path.GetFullPath(root), "docs", "sub"), dir);

        string deepSegment = new('a', 100);
        string longRelative = $"{deepSegment}/{deepSegment}/{deepSegment}/file.txt";
        string resolvedLong = PathSanitizer.SanitizeAndResolve(root, longRelative);

        if (OperatingSystem.IsWindows())
        {
            Assert.StartsWith(@"\\?\", resolvedLong, StringComparison.Ordinal);
        }
        Assert.EndsWith("file.txt", resolvedLong, StringComparison.Ordinal);
    }
}
