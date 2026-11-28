using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Media;
using Microsoft.Win32;
using ZipVault.App.ViewModels;
using ZipVault.Core.Engine;

namespace ZipVault.App;

public sealed partial class MainWindow : Window, IDisposable
{
    private readonly MainViewModel _viewModel;
    private SettingsAndLogWindow? _settingsWindow;

    public MainWindow()
    {
        InitializeComponent();

        _viewModel = new MainViewModel(
            conflictPrompter: PromptConflictOnUiAsync,
            openFolderAction: folder =>
            {
                try
                {
                    Process.Start(new ProcessStartInfo("explorer.exe", folder) { UseShellExecute = true });
                }
                catch
                {
                    // Non-critical shell launch failure.
                }
            });

        DataContext = _viewModel;
        Closed += (_, _) =>
        {
            _settingsWindow?.Close();
            _viewModel.Dispose();
        };
    }

    private ValueTask<ConflictResolution> PromptConflictOnUiAsync(string targetPath) =>
        ValueTask.FromResult(Dispatcher.Invoke(() =>
        {
            MessageBoxResult choice = MessageBox.Show(
                this,
                $"File already exists:\n{targetPath}\n\nYes = Overwrite\nNo = Keep Both (Rename)\nCancel = Skip Existing",
                "ZipVault — File Conflict",
                MessageBoxButton.YesNoCancel,
                MessageBoxImage.Question);

            return choice switch
            {
                MessageBoxResult.Yes => ConflictResolution.Overwrite,
                MessageBoxResult.No => ConflictResolution.Rename,
                _ => ConflictResolution.Skip
            };
        }));

    private void OpenSettingsWindowButton_Click(object sender, RoutedEventArgs e)
    {
        if (_settingsWindow is not null)
        {
            _settingsWindow.Activate();
            return;
        }

        _settingsWindow = new SettingsAndLogWindow(_viewModel)
        {
            Owner = this
        };
        _settingsWindow.Closed += (_, _) => _settingsWindow = null;
        _settingsWindow.Show();
    }

    private void BrowseArchiveButton_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Select ZIP or ZIP64 Archive",
            Filter = "ZIP Archives (*.zip;*.zip64)|*.zip;*.zip64|All Files (*.*)|*.*"
        };

        if (dialog.ShowDialog(this) == true)
        {
            _viewModel.ArchivePath = dialog.FileName;
        }
    }

    private void BrowseDestinationButton_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog
        {
            Title = "Select Extraction Destination Folder"
        };

        if (dialog.ShowDialog(this) == true)
        {
            _viewModel.DestinationPath = dialog.FolderName;
        }
    }

    private void Window_PreviewDragOver(object sender, DragEventArgs e)
    {
        e.Effects = HasSingleZipDrop(e, out _) ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private void Window_PreviewDrop(object sender, DragEventArgs e)
    {
        if (!_viewModel.IsExtracting && HasSingleZipDrop(e, out string? path) && path is not null)
        {
            _viewModel.ArchivePath = path;
            e.Handled = true;
        }
    }

    private void DropZone_DragEnter(object sender, DragEventArgs e)
    {
        if (HasSingleZipDrop(e, out _))
        {
            DropZoneBorder.BorderBrush = (Brush)FindResource("EmeraldAccent");
        }
    }

    private void DropZone_DragLeave(object sender, DragEventArgs e)
    {
        DropZoneBorder.BorderBrush = new SolidColorBrush(Color.FromRgb(0x2C, 0x39, 0x4E));
    }

    private void DropZone_Drop(object sender, DragEventArgs e)
    {
        DropZoneBorder.BorderBrush = new SolidColorBrush(Color.FromRgb(0x2C, 0x39, 0x4E));
        if (!_viewModel.IsExtracting && HasSingleZipDrop(e, out string? path) && path is not null)
        {
            _viewModel.ArchivePath = path;
            e.Handled = true;
        }
    }

    private static bool HasSingleZipDrop(DragEventArgs e, out string? filePath)
    {
        filePath = null;
        if (!e.Data.GetDataPresent(DataFormats.FileDrop))
        {
            return false;
        }

        if (e.Data.GetData(DataFormats.FileDrop) is string[] files && files.Length == 1 && File.Exists(files[0]))
        {
            filePath = files[0];
            return true;
        }

        return false;
    }

    public void Dispose() => _viewModel.Dispose();
}
