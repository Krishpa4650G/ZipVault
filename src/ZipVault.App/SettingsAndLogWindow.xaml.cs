using System.Windows;
using Microsoft.Win32;
using ZipVault.App.ViewModels;

namespace ZipVault.App;

public sealed partial class SettingsAndLogWindow : Window
{
    private readonly MainViewModel _viewModel;

    public SettingsAndLogWindow(MainViewModel viewModel)
    {
        InitializeComponent();
        _viewModel = viewModel;
        DataContext = viewModel;
    }

    private void ExportLogButton_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new SaveFileDialog
        {
            Title = "Export ZipVault Diagnostics Log",
            Filter = "Text Files (*.txt)|*.txt",
            FileName = $"zipvault-log-{DateTime.Now:yyyyMMdd-HHmmss}.txt"
        };

        if (dialog.ShowDialog(this) == true)
        {
            _viewModel.ExportDiagnosticsLog(dialog.FileName);
        }
    }

    private void CloseButton_Click(object sender, RoutedEventArgs e) => Close();
}
