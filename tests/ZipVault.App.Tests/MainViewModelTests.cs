using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Windows;
using ZipVault.App.Infrastructure;
using ZipVault.App.ViewModels;
using ZipVault.Core.Engine;

namespace ZipVault.App.Tests;

public sealed class MainViewModelTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "ZipVault_AppTests_" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public void ConvertersAndFormatter_FormatUnitsAndToggleVisibility()
    {
        Assert.Equal("512 B", BytesFormatter.Format(512));
        Assert.Equal("1.5 KB", BytesFormatter.Format(1536));
        Assert.Equal("2 MB", BytesFormatter.Format(2UL * 1024 * 1024));
        Assert.Equal("10 GB", BytesFormatter.Format(10UL * 1024 * 1024 * 1024));

        var conv = new BoolToVisibilityConverter();
        Assert.Equal(Visibility.Visible, conv.Convert(true, typeof(Visibility), null!, CultureInfo.InvariantCulture));
        Assert.Equal(Visibility.Collapsed, conv.Convert(false, typeof(Visibility), null!, CultureInfo.InvariantCulture));
        Assert.Equal(Visibility.Collapsed, conv.Convert(true, typeof(Visibility), "Invert", CultureInfo.InvariantCulture));
        Assert.Equal(Visibility.Visible, conv.Convert(false, typeof(Visibility), "Invert", CultureInfo.InvariantCulture));
    }

    [Fact]
    public async Task MainViewModel_SafetyGatePreflightAndExtraction_TransitionsStateCleanly()
    {
        Directory.CreateDirectory(_tempDir);
        string zipPath = Path.Combine(_tempDir, "sample.zip");
        string outDir = Path.Combine(_tempDir, "extracted");
        string journalDir = Path.Combine(_tempDir, "journals");

        byte[] payload = "ZipVault UI Integration Payload"u8.ToArray();
        using (var fs = File.Create(zipPath))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            using var s = archive.CreateEntry("notes/hello.txt", CompressionLevel.Optimal).Open();
            s.Write(payload);
        }

        string? openedFolder = null;
        using var vm = new MainViewModel(
            journalDirectory: journalDir,
            openFolderAction: f => openedFolder = f);

        vm.SafetyReserveMb = 128;
        Assert.True(vm.IsStep1Highlighted);
        Assert.Equal("STEP 1 · REQUIRED", vm.Step1BadgeText);

        vm.ArchivePath = zipPath;
        vm.DestinationPath = outDir;
        Assert.False(vm.IsStep1Highlighted);
        Assert.True(vm.IsStep2Highlighted);
        Assert.Equal("STEP 1 · SELECTED", vm.Step1BadgeText);
        Assert.Equal("STEP 2 · DESTINATION", vm.Step2BadgeText);
        await vm.RunPreflightAsync();

        Assert.True(vm.HasPreflightReport);
        Assert.False(vm.HasPreflightError);
        Assert.False(vm.StartExtractCommand.CanExecute(null)); // Blocked until safety gate checked

        vm.IsDestructiveConfirmed = true;
        Assert.True(vm.StartExtractCommand.CanExecute(null));

        await vm.StartExtractAsync();

        Assert.False(File.Exists(zipPath));
        Assert.Equal(payload, File.ReadAllBytes(Path.Combine(outDir, "notes", "hello.txt")));
        Assert.Equal(100.0, vm.ProgressPercent);
        Assert.Equal("0 B (deleted)", vm.ZipRemainingText);
        Assert.Equal(outDir, openedFolder);
        Assert.False(vm.IsDestructiveConfirmed);
        vm.IsDestructiveConfirmed = true;
        Assert.False(vm.StartExtractCommand.CanExecute(null)); // Deleted archive cannot be re-run
        Assert.NotEmpty(vm.ActivityLog);

        string logExport = Path.Combine(_tempDir, "diag.txt");
        vm.ExportDiagnosticsLog(logExport);
        Assert.Contains("ZipVault Diagnostics Report", File.ReadAllText(logExport));
    }

    [Fact]
    public async Task MainViewModel_BlockedArchiveAndResumeBanner_HandleErrorsAndDiscard()
    {
        Directory.CreateDirectory(_tempDir);
        string badZip = Path.Combine(_tempDir, "bad.zip");
        string outDir = Path.Combine(_tempDir, "out");
        string journalDir = Path.Combine(_tempDir, "journals");

        using (var fs = File.Create(badZip))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            using var s = archive.CreateEntry("../escape.txt").Open();
            s.Write("evil"u8);
        }

        using var vm = new MainViewModel(journalDirectory: journalDir);
        vm.ArchivePath = badZip;
        vm.DestinationPath = outDir;
        await vm.RunPreflightAsync();

        Assert.False(vm.HasPreflightReport);
        Assert.True(vm.HasPreflightError);
        Assert.False(vm.StartExtractCommand.CanExecute(null));

        // Test incomplete journal discovery + DiscardJob
        string goodZip = Path.Combine(_tempDir, "incomplete.zip");
        using (var fs = File.Create(goodZip))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            using var s = archive.CreateEntry("a.txt").Open();
            s.Write("abc"u8);
        }

        PreflightReport report = PreflightAnalyzer.Analyze(goodZip, outDir, safetyReserveBytes: 0);
        JournalRecord rec = ResumeJournal.CreateFromReport(report);
        ResumeJournal.SaveAtomic(rec, journalDir);

        vm.RefreshResumableJobs();
        ResumableJobItem job = Assert.Single(vm.ResumableJobs);
        Assert.True(vm.ShowResumeBanner);

        vm.DiscardJob(job);
        Assert.Empty(vm.ResumableJobs);
        Assert.False(vm.ShowResumeBanner);
    }

    [Fact]
    public void MainWindow_InitializeAndMeasureOnStaThread_BindsAllXamlWithoutExceptions()
    {
        Exception? captured = null;
        var sta = new Thread(() =>
        {
            try
            {
                if (Application.Current is null)
                {
                    var app = new Application
                    {
                        ShutdownMode = ShutdownMode.OnExplicitShutdown
                    };
                    app.Resources.MergedDictionaries.Add(new ResourceDictionary
                    {
                        Source = new Uri("pack://application:,,,/ZipVault.App;component/Styles/Theme.xaml", UriKind.Absolute)
                    });
                }

                using var window = new MainWindow();
                window.Measure(new Size(1040, 800));
                window.Arrange(new Rect(0, 0, 1040, 800));
                window.UpdateLayout();

                using var vm = new MainViewModel();
                var settingsWindow = new SettingsAndLogWindow(vm);
                settingsWindow.Measure(new Size(720, 600));
                settingsWindow.Arrange(new Rect(0, 0, 720, 600));
                settingsWindow.UpdateLayout();
                settingsWindow.Close();

                window.Close();
            }
            catch (Exception ex)
            {
                captured = ex;
            }
        });

        sta.SetApartmentState(ApartmentState.STA);
        sta.Start();
        sta.Join();

        Assert.Null(captured);
    }
}
