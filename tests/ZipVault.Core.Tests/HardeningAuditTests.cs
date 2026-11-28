using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using ZipVault.Core.Engine;
using ZipVault.Core.Exceptions;
using ZipVault.Core.Security;

namespace ZipVault.Core.Tests;

public sealed class HardeningAuditTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "ZipVault_Hardening_" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            // Remove any test junctions cleanly before deleting tree.
            foreach (string dir in Directory.GetDirectories(_tempDir, "*", SearchOption.AllDirectories))
            {
                if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
                {
                    Directory.Delete(dir, recursive: false);
                }
            }
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Theory]
    [InlineData("bad<file>.txt")]
    [InlineData("what?.txt")]
    [InlineData("pipe|name.txt")]
    [InlineData("quote\"name.txt")]
    [InlineData("star*name.txt")]
    [InlineData("CONIN$")]
    [InlineData("sub/CONOUT$.txt")]
    public void PathSanitizer_InvalidWindowsCharsAndConsoleDevices_ThrowsZipSecurityException(string entryName)
    {
        string root = Path.Combine(_tempDir, "root");
        Assert.Throws<ZipSecurityException>(() => PathSanitizer.SanitizeAndResolve(root, entryName));
    }

    [Fact]
    public async Task ReverseTruncateExtractor_ExistingJunctionInDestination_BlocksEscapeBeforeWriting()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        Directory.CreateDirectory(_tempDir);
        string outDir = Path.Combine(_tempDir, "out");
        string outsideDir = Path.Combine(_tempDir, "outside_secret");
        string junctionDir = Path.Combine(outDir, "sub");
        Directory.CreateDirectory(outDir);
        Directory.CreateDirectory(outsideDir);

        // Create a real Windows NTFS Directory Junction (no admin required) inside destination pointing outside.
        using (var proc = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junctionDir}\" \"{outsideDir}\"")
        {
            CreateNoWindow = true,
            UseShellExecute = false
        }))
        {
            proc!.WaitForExit();
            Assert.Equal(0, proc.ExitCode);
        }

        string zipPath = CreateZip("junction.zip", ("sub/escaped.txt", "should-not-write"u8.ToArray()));

        var ex = await Assert.ThrowsAsync<ZipSecurityException>(() =>
            ReverseTruncateExtractor.ExtractAsync(zipPath, outDir, safetyReserveBytes: 0));

        Assert.Equal("REPARSE_ESCAPE_BLOCKED", ex.ErrorCode);
        Assert.False(File.Exists(Path.Combine(outsideDir, "escaped.txt")));
        Assert.True(File.Exists(zipPath));
    }

    [Fact]
    public void PreflightAnalyzer_CaseInsensitiveDuplicatesAndFileVsDirCollision_BlockedBeforeExtraction()
    {
        Directory.CreateDirectory(_tempDir);

        // 1. Case-insensitive duplicate file names
        string dupZip = CreateZip("dup.zip", ("Docs/Readme.txt", "a"u8.ToArray()), ("docs/readme.txt", "b"u8.ToArray()));
        var dupEx = Assert.Throws<ZipFormatException>(() =>
            PreflightAnalyzer.Analyze(dupZip, Path.Combine(_tempDir, "dupOut"), safetyReserveBytes: 0));
        Assert.Equal("PATH_COLLISION", dupEx.ErrorCode);

        // 2. File-vs-Directory path collision ("docs" as file + "docs/child.txt")
        string collideZip = CreateZip("collide.zip", ("docs", "file"u8.ToArray()), ("docs/child.txt", "child"u8.ToArray()));
        var colEx = Assert.Throws<ZipFormatException>(() =>
            PreflightAnalyzer.Analyze(collideZip, Path.Combine(_tempDir, "colOut"), safetyReserveBytes: 0));
        Assert.Equal("PATH_COLLISION", colEx.ErrorCode);

        // 3. Self-overwrite (entry targets archive path itself)
        string selfZip = CreateZip("self.zip", ("self.zip", "overwrite-self"u8.ToArray()));
        var selfEx = Assert.Throws<ZipSecurityException>(() =>
            PreflightAnalyzer.Analyze(selfZip, _tempDir, safetyReserveBytes: 0));
        Assert.Equal("SELF_OVERWRITE_BLOCKED", selfEx.ErrorCode);
    }

    [Fact]
    public void PreflightAnalyzer_ReadOnlySourceArchive_RejectsUpfront()
    {
        Directory.CreateDirectory(_tempDir);
        string roZip = CreateZip("ro_preflight.zip", ("a.txt", "abc"u8.ToArray()));
        File.SetAttributes(roZip, FileAttributes.ReadOnly);

        try
        {
            Assert.Throws<UnauthorizedAccessException>(() =>
                PreflightAnalyzer.Analyze(roZip, Path.Combine(_tempDir, "out"), safetyReserveBytes: 0));
        }
        finally
        {
            File.SetAttributes(roZip, FileAttributes.Normal);
        }
    }

    [Fact]
    public async Task EntryExtractor_OverwriteExistingReadOnlyDestinationFile_SucceedsCleanly()
    {
        Directory.CreateDirectory(_tempDir);
        string zipPath = CreateZip("ro_target.zip", ("config.json", "{\"new\":true}"u8.ToArray()));
        string outDir = Path.Combine(_tempDir, "out");
        Directory.CreateDirectory(outDir);

        string existing = Path.Combine(outDir, "config.json");
        File.WriteAllText(existing, "{\"old\":true}");
        File.SetAttributes(existing, FileAttributes.ReadOnly);

        await ReverseTruncateExtractor.ExtractAsync(
            zipPath,
            outDir,
            safetyReserveBytes: 0,
            conflictPolicy: FileConflictPolicy.Overwrite);

        Assert.False(File.Exists(zipPath));
        Assert.Equal("{\"new\":true}", File.ReadAllText(existing));
    }

    [Fact]
    public void PreflightAnalyzer_LocalHeaderCompressionMismatch_ThrowsInvalidLocalHeader()
    {
        Directory.CreateDirectory(_tempDir);
        string zipPath = CreateZip("lfh_mismatch.zip", ("a.txt", "hello world"u8.ToArray()));
        byte[] bytes = File.ReadAllBytes(zipPath);

        // Patch Local File Header compression method (offset 8..9) from Deflate(8) to Store(0) while CD says 8.
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(8, 2), 0);
        using var ms = new MemoryStream(bytes);

        var ex = Assert.Throws<ZipFormatException>(() =>
            PreflightAnalyzer.Analyze(ms, zipPath, Path.Combine(_tempDir, "out"), 0, ulong.MaxValue, "NTFS"));
        Assert.Equal("INVALID_LOCAL_HEADER", ex.ErrorCode);
    }

    private string CreateZip(string fileName, params (string Name, byte[] Data)[] entries)
    {
        string path = Path.Combine(_tempDir, fileName);
        using var fs = File.Create(path);
        using var archive = new ZipArchive(fs, ZipArchiveMode.Create);
        foreach ((string name, byte[] data) in entries)
        {
            using var s = archive.CreateEntry(name, CompressionLevel.Optimal).Open();
            s.Write(data);
        }
        return path;
    }
}
