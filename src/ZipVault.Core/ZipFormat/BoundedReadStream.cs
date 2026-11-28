namespace ZipVault.Core.ZipFormat;

/// <summary>
/// Read-only stream wrapper that exposes at most <paramref name="maxBytes"/> from the underlying
/// stream so DeflateStream never over-reads into trailing Data Descriptors or adjacent entries.
/// </summary>
public sealed class BoundedReadStream(Stream inner, ulong maxBytes) : Stream
{
    private ulong _remaining = maxBytes;

    public ulong BytesRemaining => _remaining;
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count) =>
        Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        if (_remaining == 0 || buffer.IsEmpty)
        {
            return 0;
        }

        int maxChunk = (int)Math.Min((ulong)buffer.Length, _remaining);
        int bytesRead = inner.Read(buffer[..maxChunk]);
        _remaining -= (ulong)bytesRead;
        return bytesRead;
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (_remaining == 0 || buffer.IsEmpty)
        {
            return 0;
        }

        int maxChunk = (int)Math.Min((ulong)buffer.Length, _remaining);
        int bytesRead = await inner.ReadAsync(buffer[..maxChunk], cancellationToken).ConfigureAwait(false);
        _remaining -= (ulong)bytesRead;
        return bytesRead;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override void Flush() => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
