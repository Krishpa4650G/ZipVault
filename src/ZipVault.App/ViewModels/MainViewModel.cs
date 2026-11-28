using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using ZipVault.App.Infrastructure;
using ZipVault.Core.Engine;
using ZipVault.Core.Exceptions;

namespace ZipVault.App.ViewModels;

public sealed record ResumableJobItem(
    string JournalPath,
    string ArchiveName,
    string ArchivePath,
    string DestinationRoot,
    int RemainingEntries,
    int TotalEntries,
    string RemainingArchiveSizeText)
{
    public string ProgressSummary => $"{TotalEntries - RemainingEntries}/{TotalEntries} done ({RemainingArchiveSizeText} left)";
}

public sealed class MainViewModel : ObservableObject, IDisposable
{
    private readonly string? _journalDirectory;
    private readonly Func<string, ValueTask<ConflictResolution>>? _conflictPrompter;
    private readonly Action<string>? _openFolderAction;

    private string _archivePath = string.Empty;
    private string _destinationPath = string.Empty;
    private PreflightReport? _currentReport;
    private string? _preflightError;
    private bool _isScanning;
    private bool _isDestructiveConfirmed;
    private bool _isExtracting;
    private bool _isPaused;
    private bool _hasCompletedCurrentArchive;
    private bool _openDestinationOnComplete = true;
    private int _safetyReserveMb = 256;
    private FileConflictPolicy _selectedConflictPolicy = FileConflictPolicy.Overwrite;

    private double _progressPercent;
    private string _fileProgressText = "0 / 0 files";
    private string _currentEntryPath = "Select a source archive and destination folder to begin";
    private string _zipRemainingText = "—";
    private string _spaceReclaimedText = "—";
    private string _speedText = "—";
    private string _etaText = "—";
    private string _extractionStatusBanner = string.Empty;

    private ExtractionPauseGate? _pauseGate;
    private CancellationTokenSource? _cts;
    private Stopwatch? _runStopwatch;
    private ulong _runStartingExtractedBytes;

    public MainViewModel(
        string? journalDirectory = null,
        Func<string, ValueTask<ConflictResolution>>? conflictPrompter = null,
        Action<string>? openFolderAction = null)
    {
        _journalDirectory = journalDirectory;
        _conflictPrompter = conflictPrompter;
        _openFolderAction = openFolderAction;

        StartExtractCommand = new RelayCommand(async () => await StartExtractAsync(), CanStartExtract);
        PauseOrResumeCommand = new RelayCommand(TogglePauseOrResume, () => IsExtracting);
        CancelCommand = new RelayCommand(CancelExtraction, () => IsExtracting);
        ResumeJobCommand = new RelayCommand<ResumableJobItem>(async job => await ResumeJobAsync(job), _ => !IsExtracting);
        DiscardJobCommand = new RelayCommand<ResumableJobItem>(DiscardJob, _ => !IsExtracting);

        RefreshResumableJobs();
    }

    public ObservableCollection<ResumableJobItem> ResumableJobs { get; } = [];
    public ObservableCollection<string> ActivityLog { get; } = [];

    public IReadOnlyList<int> SafetyReserveOptionsMb { get; } = [128, 256, 512, 1024];
    public IReadOnlyList<FileConflictPolicy> ConflictPolicyOptions { get; } =
    [
        FileConflictPolicy.Overwrite,
        FileConflictPolicy.SkipExisting,
        FileConflictPolicy.KeepBothRename,
        FileConflictPolicy.PromptUser
    ];

    public RelayCommand StartExtractCommand { get; }
    public RelayCommand PauseOrResumeCommand { get; }
    public RelayCommand CancelCommand { get; }
    public RelayCommand<ResumableJobItem> ResumeJobCommand { get; }
    public RelayCommand<ResumableJobItem> DiscardJobCommand { get; }

    public string ArchivePath
    {
        get => _archivePath;
        set
        {
            if (SetProperty(ref _archivePath, value))
            {
                IsDestructiveConfirmed = false;
                _hasCompletedCurrentArchive = false;
                if (!string.IsNullOrWhiteSpace(value) && string.IsNullOrWhiteSpace(DestinationPath))
                {
                    string? dir = Path.GetDirectoryName(value);
                    string stem = Path.GetFileNameWithoutExtension(value);
                    if (!string.IsNullOrEmpty(dir) && !string.IsNullOrEmpty(stem))
                    {
                        DestinationPath = Path.Combine(dir, stem);
                    }
                }

                NotifyStepHighlightProperties();
                _ = RunPreflightAsync();
            }
        }
    }

    public string DestinationPath
    {
        get => _destinationPath;
        set
        {
            if (SetProperty(ref _destinationPath, value))
            {
                NotifyStepHighlightProperties();
                _ = RunPreflightAsync();
            }
        }
    }

    public PreflightReport? CurrentReport
    {
        get => _currentReport;
        private set
        {
            if (SetProperty(ref _currentReport, value))
            {
                NotifyPreflightComputedProperties();
                StartExtractCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string? PreflightError
    {
        get => _preflightError;
        private set
        {
            if (SetProperty(ref _preflightError, value))
            {
                OnPropertyChanged(nameof(HasPreflightError));
                StartExtractCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool IsScanning
    {
        get => _isScanning;
        private set
        {
            if (SetProperty(ref _isScanning, value))
            {
                OnPropertyChanged(nameof(StatusBadgeText));
                StartExtractCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool IsDestructiveConfirmed
    {
        get => _isDestructiveConfirmed;
        set
        {
            if (SetProperty(ref _isDestructiveConfirmed, value))
            {
                StartExtractCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool IsExtracting
    {
        get => _isExtracting;
        private set
        {
            if (SetProperty(ref _isExtracting, value))
            {
                StartExtractCommand.RaiseCanExecuteChanged();
                PauseOrResumeCommand.RaiseCanExecuteChanged();
                CancelCommand.RaiseCanExecuteChanged();
                ResumeJobCommand.RaiseCanExecuteChanged();
                DiscardJobCommand.RaiseCanExecuteChanged();
                OnPropertyChanged(nameof(ShowResumeBanner));
                OnPropertyChanged(nameof(CanEditPaths));
                OnPropertyChanged(nameof(StatusBadgeText));
                NotifyStepHighlightProperties();
            }
        }
    }

    public bool IsPaused
    {
        get => _isPaused;
        private set
        {
            if (SetProperty(ref _isPaused, value))
            {
                OnPropertyChanged(nameof(PauseButtonLabel));
                OnPropertyChanged(nameof(StatusBadgeText));
            }
        }
    }

    public bool OpenDestinationOnComplete
    {
        get => _openDestinationOnComplete;
        set => SetProperty(ref _openDestinationOnComplete, value);
    }

    public int SafetyReserveMb
    {
        get => _safetyReserveMb;
        set
        {
            if (SetProperty(ref _safetyReserveMb, value))
            {
                _ = RunPreflightAsync();
            }
        }
    }

    public FileConflictPolicy SelectedConflictPolicy
    {
        get => _selectedConflictPolicy;
        set => SetProperty(ref _selectedConflictPolicy, value);
    }

    public double ProgressPercent { get => _progressPercent; private set => SetProperty(ref _progressPercent, value); }
    public string FileProgressText { get => _fileProgressText; private set => SetProperty(ref _fileProgressText, value); }
    public string CurrentEntryPath { get => _currentEntryPath; private set => SetProperty(ref _currentEntryPath, value); }
    public string ZipRemainingText { get => _zipRemainingText; private set => SetProperty(ref _zipRemainingText, value); }
    public string SpaceReclaimedText { get => _spaceReclaimedText; private set => SetProperty(ref _spaceReclaimedText, value); }
    public string SpeedText { get => _speedText; private set => SetProperty(ref _speedText, value); }
    public string EtaText { get => _etaText; private set => SetProperty(ref _etaText, value); }
    public string ExtractionStatusBanner
    {
        get => _extractionStatusBanner;
        private set
        {
            if (SetProperty(ref _extractionStatusBanner, value))
            {
                OnPropertyChanged(nameof(HasExtractionStatusBanner));
            }
        }
    }

    // Guided Step Highlights (Change #2)
    public bool HasValidArchivePath => !string.IsNullOrWhiteSpace(ArchivePath) && File.Exists(ArchivePath);
    public bool HasDestinationPath => !string.IsNullOrWhiteSpace(DestinationPath);
    public bool IsStep1Highlighted => !IsExtracting && !HasValidArchivePath;
    public bool IsStep2Highlighted => !IsExtracting && (!HasDestinationPath || HasValidArchivePath);
    public string Step1BadgeText => HasValidArchivePath ? "STEP 1 · SELECTED" : "STEP 1 · REQUIRED";
    public string Step2BadgeText => HasDestinationPath ? "STEP 2 · DESTINATION" : "STEP 2 · REQUIRED";
    public string StatusBadgeText =>
        IsPaused ? "PAUSED" :
        IsExtracting ? "EXTRACTING" :
        IsScanning ? "SCANNING" :
        CurrentReport is { HasEnoughSpace: true } ? "READY TO EXTRACT" :
        "AWAITING INPUT";

    public bool HasPreflightReport => CurrentReport is not null;
    public bool HasPreflightError => !string.IsNullOrWhiteSpace(PreflightError);
    public bool HasInsufficientSpaceWarning => CurrentReport is { HasEnoughSpace: false };
    public bool HasExtractionStatusBanner => !string.IsNullOrWhiteSpace(ExtractionStatusBanner);
    public bool ShowResumeBanner => ResumableJobs.Count > 0 && !IsExtracting;
    public bool CanEditPaths => !IsExtracting;
    public string PauseButtonLabel => IsPaused ? "Resume" : "Pause";

    public string ArchiveSizeText => CurrentReport is null ? "—" : BytesFormatter.Format(CurrentReport.ArchiveSizeBytes);
    public string TotalUncompressedText => CurrentReport is null ? "—" : BytesFormatter.Format(CurrentReport.TotalUncompressedBytes);
    public string LargestEntryText => CurrentReport is null ? "—" : BytesFormatter.Format(CurrentReport.LargestEntryUncompressedBytes);
    public string StandardRequiredText => CurrentReport is null ? "—" : BytesFormatter.Format(CurrentReport.StandardUnzipRequiredBytes);
    public string ZipVaultRequiredText => CurrentReport is null ? "—" : BytesFormatter.Format(CurrentReport.ZipVaultRequiredHeadroomBytes);
    public string EstimatedSavedText => CurrentReport is null ? "—" : BytesFormatter.Format(CurrentReport.EstimatedSpaceSavedBytes);
    public string DriveFreeText => CurrentReport is null
        ? "—"
        : CurrentReport.AvailableDriveBytes == ulong.MaxValue
            ? "Unknown"
            : $"{BytesFormatter.Format(CurrentReport.AvailableDriveBytes)} ({CurrentReport.DriveFormat})";
    public string EntryCountText => CurrentReport is null ? "—" : $"{CurrentReport.OrderedEntries.Count:N0} entries";

    public double ZipVaultComparisonRatio =>
        CurrentReport is null || CurrentReport.StandardUnzipRequiredBytes == 0
            ? 0.0
            : Math.Clamp((double)CurrentReport.ZipVaultRequiredHeadroomBytes / CurrentReport.StandardUnzipRequiredBytes, 0.06, 1.0);

    public void RefreshResumableJobs()
    {
        ResumableJobs.Clear();
        foreach (ResumableJobSummary job in ResumeJournal.ListResumableJobs(_journalDirectory))
        {
            ResumableJobs.Add(new ResumableJobItem(
                job.JournalPath,
                Path.GetFileName(job.Record.ArchivePath),
                job.Record.ArchivePath,
                job.Record.DestinationRoot,
                job.RemainingEntries,
                job.TotalEntries,
                BytesFormatter.Format((ulong)Math.Max(0L, job.CurrentArchiveLength))));
        }

        OnPropertyChanged(nameof(ShowResumeBanner));
    }

    public async Task RunPreflightAsync()
    {
        if (IsExtracting)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(ArchivePath) || string.IsNullOrWhiteSpace(DestinationPath) || !File.Exists(ArchivePath))
        {
            CurrentReport = null;
            PreflightError = null;
            OnPropertyChanged(nameof(StatusBadgeText));
            return;
        }

        string archive = ArchivePath;
        string dest = DestinationPath;
        ulong reserve = (ulong)SafetyReserveMb * 1024UL * 1024UL;

        IsScanning = true;
        PreflightError = null;

        try
        {
            PreflightReport report = await Task.Run(() =>
                PreflightAnalyzer.Analyze(archive, dest, reserve, throwIfInsufficientSpace: false));

            if (archive != ArchivePath || dest != DestinationPath)
            {
                return;
            }

            CurrentReport = report;
            ZipRemainingText = BytesFormatter.Format(report.ArchiveSizeBytes);
            SpaceReclaimedText = "0 B";
            CurrentEntryPath = "Ready to extract";
            AppendLog($"Pre-flight OK: {report.OrderedEntries.Count:N0} entries, peak headroom {BytesFormatter.Format(report.ZipVaultRequiredHeadroomBytes)} (saves ~{BytesFormatter.Format(report.EstimatedSpaceSavedBytes)}).");
        }
        catch (Exception ex) when (ex is ZipVaultException or IOException or UnauthorizedAccessException)
        {
            CurrentReport = null;
            PreflightError = ex.Message;
            AppendLog($"Pre-flight blocked: {ex.Message}");
        }
        finally
        {
            IsScanning = false;
            OnPropertyChanged(nameof(StatusBadgeText));
        }
    }

    public async Task StartExtractAsync()
    {
        if (!CanStartExtract())
        {
            return;
        }

        string archive = ArchivePath;
        string dest = DestinationPath;
        ulong reserve = (ulong)SafetyReserveMb * 1024UL * 1024UL;
        FileConflictPolicy policy = SelectedConflictPolicy;

        await ExecuteExtractionRunAsync(
            isResume: false,
            async (progress, pauseGate, token) =>
                await ReverseTruncateExtractor.ExtractWithJournalAsync(
                    archive,
                    dest,
                    reserve,
                    _journalDirectory,
                    progress,
                    onEntryTruncated: null,
                    pauseGate,
                    policy,
                    _conflictPrompter,
                    token),
            dest);
    }

    public async Task ResumeJobAsync(ResumableJobItem? job)
    {
        if (job is null || IsExtracting)
        {
            return;
        }

        FileConflictPolicy policy = SelectedConflictPolicy;
        AppendLog($"Resuming {job.ArchiveName} ({job.RemainingEntries} entries remaining)...");

        await ExecuteExtractionRunAsync(
            isResume: true,
            async (progress, pauseGate, token) =>
                await ReverseTruncateExtractor.ResumeAsync(
                    job.JournalPath,
                    progress,
                    onEntryTruncated: null,
                    pauseGate,
                    policy,
                    _conflictPrompter,
                    token),
            job.DestinationRoot);
    }

    public void DiscardJob(ResumableJobItem? job)
    {
        if (job is null || IsExtracting)
        {
            return;
        }

        ResumeJournal.Delete(job.JournalPath);
        AppendLog($"Discarded resume journal for {job.ArchiveName}.");
        RefreshResumableJobs();
    }

    public void TogglePauseOrResume()
    {
        if (_pauseGate is null || !IsExtracting)
        {
            return;
        }

        if (IsPaused)
        {
            _pauseGate.Resume();
            IsPaused = false;
            AppendLog("Extraction resumed.");
        }
        else
        {
            _pauseGate.Pause();
            IsPaused = true;
            AppendLog("Extraction paused (archive lock held safely).");
        }
    }

    public void CancelExtraction()
    {
        if (!IsExtracting)
        {
            return;
        }

        AppendLog("Cancelling extraction — preserving remaining archive and resume journal...");
        _pauseGate?.Resume();
        _cts?.Cancel();
    }

    public void ExportDiagnosticsLog(string outputPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);

        var lines = new List<string>
        {
            $"ZipVault Diagnostics Report ({DateTimeOffset.Now:O})",
            $"Archive: {ArchivePath}",
            $"Destination: {DestinationPath}",
            $"Safety Reserve: {SafetyReserveMb} MB",
            $"Conflict Policy: {SelectedConflictPolicy}",
            ""
        };

        if (CurrentReport is not null)
        {
            lines.Add($"PreFlight Entries: {CurrentReport.OrderedEntries.Count}");
            lines.Add($"Archive Size: {CurrentReport.ArchiveSizeBytes:N0} bytes");
            lines.Add($"Uncompressed Total: {CurrentReport.TotalUncompressedBytes:N0} bytes");
            lines.Add($"Peak Headroom Needed: {CurrentReport.ZipVaultRequiredHeadroomBytes:N0} bytes");
            lines.Add($"Drive Free: {CurrentReport.AvailableDriveBytes:N0} bytes ({CurrentReport.DriveFormat})");
            lines.Add("");
        }

        lines.Add("Activity Log:");
        lines.AddRange(ActivityLog);
        File.WriteAllLines(outputPath, lines);
        AppendLog($"Exported diagnostics log to {outputPath}");
    }

    private async Task ExecuteExtractionRunAsync(
        bool isResume,
        Func<IProgress<ExtractionProgress>, ExtractionPauseGate, CancellationToken, Task<ExtractionResult>> runWork,
        string destinationFolder)
    {
        IsExtracting = true;
        IsPaused = false;
        ExtractionStatusBanner = string.Empty;
        ProgressPercent = 0;
        _pauseGate = new ExtractionPauseGate();
        _cts = new CancellationTokenSource();
        _runStopwatch = Stopwatch.StartNew();
        _runStartingExtractedBytes = 0;

        bool firstReport = true;
        var progress = new Progress<ExtractionProgress>(snap =>
        {
            if (firstReport)
            {
                _runStartingExtractedBytes = isResume ? snap.ExtractedBytes : 0UL;
                firstReport = false;
            }

            UpdateProgressUi(snap);
        });

        try
        {
            ExtractionResult result = await Task.Run(
                () => runWork(progress, _pauseGate, _cts.Token),
                _cts.Token);

            _runStopwatch.Stop();
            ProgressPercent = 100.0;
            ZipRemainingText = "0 B (deleted)";
            SpaceReclaimedText = BytesFormatter.Format(result.OriginalArchiveBytes);
            CurrentEntryPath = "Completed";
            ExtractionStatusBanner = $"Extracted {result.ExtractedEntries:N0} entries and reclaimed {BytesFormatter.Format(result.OriginalArchiveBytes)}.";
            AppendLog(ExtractionStatusBanner);

            _hasCompletedCurrentArchive = true;
            IsDestructiveConfirmed = false;
            StartExtractCommand.RaiseCanExecuteChanged();

            if (OpenDestinationOnComplete && Directory.Exists(destinationFolder))
            {
                _openFolderAction?.Invoke(destinationFolder);
            }
        }
        catch (OperationCanceledException)
        {
            ExtractionStatusBanner = "Cancelled safely. Remaining .zip and resume journal were preserved.";
            AppendLog(ExtractionStatusBanner);
        }
        catch (Exception ex) when (ex is ZipVaultException or IOException or UnauthorizedAccessException)
        {
            ExtractionStatusBanner = $"Stopped: {ex.Message}";
            AppendLog(ExtractionStatusBanner);
        }
        finally
        {
            _runStopwatch?.Stop();
            _cts.Dispose();
            _cts = null;
            _pauseGate = null;
            IsPaused = false;
            IsExtracting = false;
            RefreshResumableJobs();
        }
    }

    private void UpdateProgressUi(ExtractionProgress snap)
    {
        FileProgressText = $"{snap.CompletedEntries:N0} / {snap.TotalEntries:N0} files";
        CurrentEntryPath = string.IsNullOrEmpty(snap.CurrentEntryPath) ? "Finalizing..." : snap.CurrentEntryPath;
        ZipRemainingText = BytesFormatter.Format(snap.CurrentArchiveBytes);
        SpaceReclaimedText = BytesFormatter.Format(snap.SpaceReclaimedBytes);

        if (snap.TotalUncompressedBytes > 0)
        {
            ProgressPercent = Math.Clamp((double)snap.ExtractedBytes / snap.TotalUncompressedBytes * 100.0, 0.0, 100.0);
        }
        else if (snap.TotalEntries > 0)
        {
            ProgressPercent = Math.Clamp((double)snap.CompletedEntries / snap.TotalEntries * 100.0, 0.0, 100.0);
        }

        double elapsedSec = _runStopwatch?.Elapsed.TotalSeconds ?? 0.0;
        ulong deltaBytes = snap.ExtractedBytes > _runStartingExtractedBytes
            ? snap.ExtractedBytes - _runStartingExtractedBytes
            : 0UL;

        if (elapsedSec >= 0.25 && deltaBytes > 0)
        {
            double bytesPerSec = deltaBytes / elapsedSec;
            SpeedText = $"{BytesFormatter.Format((ulong)bytesPerSec)}/s";

            ulong remainingBytes = snap.TotalUncompressedBytes > snap.ExtractedBytes
                ? snap.TotalUncompressedBytes - snap.ExtractedBytes
                : 0UL;
            var eta = TimeSpan.FromSeconds(remainingBytes / bytesPerSec);
            EtaText = eta.TotalHours >= 1
                ? $"{(int)eta.TotalHours}h {eta.Minutes:D2}m"
                : $"{eta.Minutes:D2}m {eta.Seconds:D2}s";
        }
    }

    private bool CanStartExtract() =>
        !IsExtracting
        && !IsScanning
        && !_hasCompletedCurrentArchive
        && File.Exists(ArchivePath)
        && CurrentReport is { HasEnoughSpace: true }
        && IsDestructiveConfirmed
        && !HasPreflightError;

    private void NotifyStepHighlightProperties()
    {
        OnPropertyChanged(nameof(HasValidArchivePath));
        OnPropertyChanged(nameof(HasDestinationPath));
        OnPropertyChanged(nameof(IsStep1Highlighted));
        OnPropertyChanged(nameof(IsStep2Highlighted));
        OnPropertyChanged(nameof(Step1BadgeText));
        OnPropertyChanged(nameof(Step2BadgeText));
        OnPropertyChanged(nameof(StatusBadgeText));
    }

    private void NotifyPreflightComputedProperties()
    {
        OnPropertyChanged(nameof(HasPreflightReport));
        OnPropertyChanged(nameof(HasInsufficientSpaceWarning));
        OnPropertyChanged(nameof(ArchiveSizeText));
        OnPropertyChanged(nameof(TotalUncompressedText));
        OnPropertyChanged(nameof(LargestEntryText));
        OnPropertyChanged(nameof(StandardRequiredText));
        OnPropertyChanged(nameof(ZipVaultRequiredText));
        OnPropertyChanged(nameof(EstimatedSavedText));
        OnPropertyChanged(nameof(DriveFreeText));
        OnPropertyChanged(nameof(EntryCountText));
        OnPropertyChanged(nameof(ZipVaultComparisonRatio));
        OnPropertyChanged(nameof(StatusBadgeText));
    }

    private void AppendLog(string message)
    {
        ActivityLog.Insert(0, $"[{DateTime.Now:HH:mm:ss}] {message}");
        while (ActivityLog.Count > 200)
        {
            ActivityLog.RemoveAt(ActivityLog.Count - 1);
        }
    }

    public void Dispose()
    {
        _cts?.Cancel();
        _cts?.Dispose();
    }
}
