namespace ZipVault.Core.Engine;

/// <summary>
/// Cooperative, zero-polling async pause gate shared between UI/caller and extraction loops.
/// </summary>
public sealed class ExtractionPauseGate
{
    private readonly Lock _sync = new();
    private TaskCompletionSource? _pausedTcs;

    public bool IsPaused
    {
        get
        {
            lock (_sync)
            {
                return _pausedTcs is not null;
            }
        }
    }

    public void Pause()
    {
        lock (_sync)
        {
            _pausedTcs ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }
    }

    public void Resume()
    {
        TaskCompletionSource? toRelease;
        lock (_sync)
        {
            toRelease = _pausedTcs;
            _pausedTcs = null;
        }
        toRelease?.TrySetResult();
    }

    public ValueTask WaitIfPausedAsync(CancellationToken cancellationToken = default)
    {
        Task? waitTask;
        lock (_sync)
        {
            waitTask = _pausedTcs?.Task;
        }

        return waitTask is null
            ? ValueTask.CompletedTask
            : new ValueTask(waitTask.WaitAsync(cancellationToken));
    }
}
