using System.Buffers;
using System.IO.Compression;
using ZipVault.Core.Exceptions;
using ZipVault.Core.ZipFormat;

namespace ZipVault.Core.Engine;

/// <summary>
/// Extracts a single pre-validated entry using pooled streaming decompression,
/// runtime ratio Zip-Bomb bounds checking, disk flush, CRC-32 verification, and atomic rename.
/// </summary>
public static class EntryExtractor
{
    private const int CopyBufferSize = 256 * 1024;

    public static async Task<bool> ExtractEntryAsync(
        Stream archiveStream,
        PlannedEntry planned,
        Action<long>? onBytesWritten = null,
        ExtractionPauseGate? pauseGate = null,
        FileConflictPolicy conflictPolicy = FileConflictPolicy.Overwrite,
        Func<string, ValueTask<ConflictResolution>>? onConflict = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(archiveStream);
        ArgumentNullException.ThrowIfNull(planned);

        ZipEntryInfo entry = planned.Entry;
        if (entry.IsDirectory)
        {
            Directory.CreateDirectory(planned.ResolvedTargetPath);
            TrySetDirectoryLastWriteUtc(planned.ResolvedTargetPath, entry.LastModifiedUtc.UtcDateTime);
            return true;
        }

        string? targetPath = await ResolveConflictTargetAsync(
            planned.ResolvedTargetPath,
            conflictPolicy,
            onConflict).ConfigureAwait(false);

        if (targetPath is null)
        {
            return false;
        }

        string? parentDir = Path.GetDirectoryName(targetPath);
        if (!string.IsNullOrEmpty(parentDir))
        {
            Directory.CreateDirectory(parentDir);
        }

        string tempPartPath = targetPath + ".zipvault-part";
        byte[] buffer = ArrayPool<byte>.Shared.Rent(CopyBufferSize);
        bool succeeded = false;

        try
        {
            archiveStream.Position = (long)planned.DataOffset;
            using var bounded = new BoundedReadStream(archiveStream, entry.CompressedSize);
            using DeflateStream? deflate = entry.CompressionMethod == 8
                ? new DeflateStream(bounded, CompressionMode.Decompress, leaveOpen: true)
                : null;
            Stream sourceStream = deflate ?? (Stream)bounded;

            var crc = new Crc32Calculator();
            ulong totalWritten = 0;

            await using (var outStream = new FileStream(
                tempPartPath,
                FileMode.Create,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 65536,
                FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                while (true)
                {
                    if (pauseGate is not null)
                    {
                        await pauseGate.WaitIfPausedAsync(cancellationToken).ConfigureAwait(false);
                    }

                    int bytesRead = await sourceStream
                        .ReadAsync(buffer.AsMemory(0, CopyBufferSize), cancellationToken)
                        .ConfigureAwait(false);

                    if (bytesRead == 0)
                    {
                        break;
                    }

                    totalWritten += (ulong)bytesRead;
                    if (totalWritten > entry.UncompressedSize)
                    {
                        throw new ZipSecurityException(
                            $"Decompressed output exceeded declared size ({entry.UncompressedSize:N0} bytes).",
                            entry.RawFileName,
                            "ZIP_BOMB_SIZE_MISMATCH");
                    }

                    crc.Update(buffer.AsSpan(0, bytesRead));
                    await outStream.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
                    onBytesWritten?.Invoke(bytesRead);
                }

                if (totalWritten < entry.UncompressedSize)
                {
                    throw new ZipFormatException(
                        $"Decompressed stream ended early ({totalWritten:N0} of {entry.UncompressedSize:N0} bytes).",
                        entry.RawFileName,
                        "PREMATURE_EOF");
                }

                await outStream.FlushAsync(cancellationToken).ConfigureAwait(false);
                outStream.Flush(flushToDisk: true);
            }

            uint actualCrc = crc.FinalizeHash();
            if (actualCrc != entry.ExpectedCrc32)
            {
                throw new CrcMismatchException(entry.RawFileName, entry.ExpectedCrc32, actualCrc);
            }

            ClearReadOnlyIfExists(targetPath);
            File.Move(tempPartPath, targetPath, overwrite: true);
            File.SetLastWriteTimeUtc(targetPath, entry.LastModifiedUtc.UtcDateTime);
            succeeded = true;
            return true;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            if (!succeeded)
            {
                TryDeleteFile(tempPartPath);
            }
        }
    }

    private static async ValueTask<string?> ResolveConflictTargetAsync(
        string targetPath,
        FileConflictPolicy policy,
        Func<string, ValueTask<ConflictResolution>>? onConflict)
    {
        if (!File.Exists(targetPath))
        {
            return targetPath;
        }

        return policy switch
        {
            FileConflictPolicy.Overwrite => targetPath,
            FileConflictPolicy.SkipExisting => null,
            FileConflictPolicy.KeepBothRename => GetUniqueRenamedPath(targetPath),
            FileConflictPolicy.PromptUser => (onConflict is not null
                ? await onConflict(targetPath).ConfigureAwait(false)
                : ConflictResolution.Skip) switch
            {
                ConflictResolution.Overwrite => targetPath,
                ConflictResolution.Rename => GetUniqueRenamedPath(targetPath),
                _ => null
            },
            _ => targetPath
        };
    }

    private static string GetUniqueRenamedPath(string path)
    {
        string dir = Path.GetDirectoryName(path) ?? string.Empty;
        string stem = Path.GetFileNameWithoutExtension(path);
        string ext = Path.GetExtension(path);

        for (int n = 1; ; n++)
        {
            string candidate = Path.Combine(dir, $"{stem} ({n}){ext}");
            if (!File.Exists(candidate))
            {
                return candidate;
            }
        }
    }

    private static void TrySetDirectoryLastWriteUtc(string path, DateTime utcTime)
    {
        try
        {
            Directory.SetLastWriteTimeUtc(path, utcTime);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private static void ClearReadOnlyIfExists(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                FileAttributes attrs = File.GetAttributes(path);
                if ((attrs & FileAttributes.ReadOnly) != 0)
                {
                    File.SetAttributes(path, attrs & ~FileAttributes.ReadOnly);
                }
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
