using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Security.Principal;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Threading;
using BradescoScanner.Engine;
using BradescoScanner.Models;
using BradescoScanner.Reports;

namespace BradescoScanner;

public partial class MainWindow : Window
{
    private readonly ScanEngine _engine = new();
    private readonly ObservableCollection<Finding> _findings = new();
    private readonly ICollectionView _view;
    private CancellationTokenSource? _scanCancellation;
    private ScanReport? _lastReport;
    private int _currentNav;

    public MainWindow()
    {
        InitializeComponent();
        FindingsGrid.ItemsSource = _findings;
        _view = CollectionViewSource.GetDefaultView(_findings);
        _view.Filter = Filter;
        PidText.Text = $"PID: {Environment.ProcessId}";
        bool admin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        AdminStatus.Text = admin ? "ADMINISTRADOR" : "SEM ELEVAÇÃO";
        AdminStatus.Foreground = new System.Windows.Media.SolidColorBrush(
            (System.Windows.Media.Color)System.Windows.Media.ColorConverter.ConvertFromString(admin ? "#00E676" : "#FFC300"));
        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        timer.Tick += (_, _) => UptimeText.Text = "UPTIME: " +
            TimeSpan.FromMilliseconds(Environment.TickCount64).ToString(@"dd\.hh\:mm\:ss");
        timer.Start();
    }

    private async Task ScanAsync(bool full)
    {
        if (_scanCancellation != null) return;
        _scanCancellation = new CancellationTokenSource();
        _findings.Clear();
        UpdateCounters(0, 0, 0);
        ScanProgressBar.IsIndeterminate = true;
        CancelButton.IsEnabled = true;
        ModeBadge.Text = full ? "● VARREDURA COMPLETA" : "● VARREDURA RÁPIDA";
        StatusText.Text = "Iniciando módulos...";
        var prior = _lastReport;
        var progress = new Progress<ScanProgress>(p =>
        {
            StatusText.Text = $"{p.Module}: {p.Message}";
            if (p.Finding is not null)
            {
                _findings.Add(p.Finding);
                ReviewKpi.Text = _findings.Count(f => f.Severity is Severity.Medium or Severity.High).ToString("N0");
                if (_findings.Count % 25 == 0) RefreshFilter();
            }
        });

        try
        {
            _lastReport = await _engine.RunAsync(full, progress, prior, _scanCancellation.Token);
            _findings.Clear();
            foreach (var finding in _lastReport.Findings) _findings.Add(finding);
            UpdateCounters(_lastReport.FilesIndexed, _lastReport.EventsInspected, _lastReport.ChangesFromBaseline);
            StatusText.Text = _lastReport.Complete ?
                $"Auditoria concluída. {_lastReport.Findings.Count} registros." :
                "Auditoria cancelada; resultados parciais mantidos.";
            RefreshFilter();
        }
        catch (Exception e)
        {
            StatusText.Text = "Falha no scanner: " + e.Message;
            MessageBox.Show(e.Message, "Erro na auditoria", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _scanCancellation.Dispose();
            _scanCancellation = null;
            CancelButton.IsEnabled = false;
            ScanProgressBar.IsIndeterminate = false;
            ScanProgressBar.Value = 100;
            ModeBadge.Text = "● LOCAL / OFFLINE";
        }
    }

    private void UpdateCounters(long files, long events, int changes)
    {
        FilesKpi.Text = files.ToString("N0");
        EventsKpi.Text = events.ToString("N0");
        ChangesKpi.Text = changes.ToString("N0");
        ReviewKpi.Text = _findings.Count(f => f.Severity is Severity.Medium or Severity.High).ToString("N0");
    }

    private bool Filter(object item)
    {
        if (item is not Finding f) return false;
        string search = SearchBox?.Text?.Trim() ?? "";
        if (search.Length > 0 && !string.Join(" | ", new[] { f.Module, f.Title, f.Evidence, f.Path ?? "" })
                .Contains(search, StringComparison.OrdinalIgnoreCase)) return false;
        string level = (SeverityFilter?.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "TODOS";
        if (level != "TODOS" && f.Level != level) return false;
        return _currentNav switch
        {
            1 => f.Module is "Processos e memória" or "FastFlags e configurações",
            2 => (f.Module is "Processos e memória" or "Arquivos e ofuscação") &&
                (f.Evidence.Contains("termo", StringComparison.OrdinalIgnoreCase) ||
                 f.Title.Contains("string", StringComparison.OrdinalIgnoreCase)),
            3 => f.Module == "Rastros de execução",
            4 => f.Module is "USN Journal" or "Arquivos e ofuscação",
            5 => f.Module is "Serviços e EventLog" or "USN Journal",
            6 => f.Module == "Arquivos e ofuscação",
            7 => f.Module == "Macros e USB" || f.Title.Contains("macro", StringComparison.OrdinalIgnoreCase),
            8 => f.Module == "Rede e persistência",
            9 => f.Module == "Kernel e drivers",
            10 => f.Module == "Ferramentas externas",
            _ => true
        };
    }

    private void RefreshFilter()
    {
        _view.Refresh();
        LinesCount.Text = $"{_view.Cast<object>().Count():N0} linhas";
    }

    private void Navigation_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (Navigation is null || SectionTitle is null || LinesCount is null || _view is null) return;
        _currentNav = Navigation.SelectedIndex;
        SectionTitle.Text = (Navigation.SelectedItem as ListBoxItem)?.Content?.ToString()?[5..] ?? "Visão geral";
        RefreshFilter();
        if (_currentNav == 10)
            StatusText.Text = "Ferramentas opcionais: copie fontes oficiais para a subpasta tools; operação manual.";
        if (_currentNav == 9)
            StatusText.Text = "Drivers: inventário WMI e BCD. Não analisa assinatura de todo driver nem técnicas BYOVD.";
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e) { if (_view is not null) RefreshFilter(); }
    private void SeverityFilter_SelectionChanged(object sender, SelectionChangedEventArgs e) { if (_view is not null) RefreshFilter(); }
    private async void QuickScan_Click(object sender, RoutedEventArgs e) => await ScanAsync(false);
    private async void FullScan_Click(object sender, RoutedEventArgs e) => await ScanAsync(true);
    private void Cancel_Click(object sender, RoutedEventArgs e) => _scanCancellation?.Cancel();

    private async void Export_Click(object sender, RoutedEventArgs e)
    {
        if (_lastReport is null)
        {
            MessageBox.Show("Execute uma auditoria antes de exportar.", "Relatórios");
            return;
        }
        try
        {
            string directory = await ReportWriter.ExportAsync(_lastReport);
            StatusText.Text = "Relatórios JSON, CSV e HTML salvos em: " + directory;
            MessageBox.Show($"Relatórios exportados em:\n{directory}", "Concluído");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        { MessageBox.Show(ex.Message, "Erro ao exportar", MessageBoxButton.OK, MessageBoxImage.Warning); }
    }

    private void CopyEvidence_Click(object sender, RoutedEventArgs e)
    {
        if (FindingsGrid.SelectedItem is Finding f)
            Clipboard.SetText($"[{f.Level}] {f.Module} — {f.Title}\n{f.Evidence}\n{f.Path}\nSHA256: {f.Sha256}");
    }

    private void OpenLocation_Click(object sender, RoutedEventArgs e)
    {
        if (FindingsGrid.SelectedItem is not Finding finding) return;
        string? path = finding.Path;
        if (string.IsNullOrEmpty(path) || !File.Exists(path)) return;
        Process.Start(new ProcessStartInfo("explorer.exe") { UseShellExecute = true, ArgumentList = { "/select,", path } });
    }

    private void TitleBar_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ClickCount == 2) WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
        else if (e.LeftButton == MouseButtonState.Pressed) DragMove();
    }
    private void Minimize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    private void Maximize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    private void Close_Click(object sender, RoutedEventArgs e) { _scanCancellation?.Cancel(); Close(); }
}
