using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;
using BradescoScanner.Engine;
using BradescoScanner.Models;
using BradescoScanner.Reports;

namespace BradescoScanner;

public partial class MainWindow : Window
{
    private static readonly string[] PageTitles =
    [
        "Visão geral", "Processos e memória", "Executores e arquivos", "Rastros de execução",
        "USN e pastas", "Integridade e bypass", "Ofuscação e scripts", "Macros e USB",
        "Rede e persistência", "Kernel e drivers", "Parecer técnico", "Webhook", "Relatórios"
    ];
    private static readonly string[] PageDescriptions =
    [
        "Um resumo do que merece revisão no computador.",
        "Memória de jogos, módulos carregados e configurações.",
        "Indicadores em nomes, arquivos e rastros: sem acusações automáticas.",
        "BAM, Prefetch, UserAssist, PCA e arquivos recentes.",
        "Alterações de arquivos, renomeações e histórico NTFS.",
        "Serviços, eventos e mudanças de configuração.",
        "Análise PE, streams NTFS e scripts locais.",
        "Dispositivos USB e ferramentas de automação.",
        "Hosts, proxy, firewall e persistência WMI.",
        "Drivers e configuração de inicialização do Windows.",
        "Interpretação local contextual, sem envio à nuvem.",
        "Envio manual de relatórios para seu Discord.",
        "Exportação de evidências estruturadas."
    ];

    private readonly IReadOnlyDictionary<int, string[]> _categoryModules = new Dictionary<int, string[]>
    {
        [0] = ["Serviços e EventLog", "Rastros de execução", "Processos e memória"],
        [1] = ["Processos e memória", "FastFlags e configurações"],
        [2] = ["Arquivos e ofuscação", "Rastros de execução", "Processos e memória"],
        [3] = ["Rastros de execução", "PCA: arquivos de execução", "Atividades recentes e falhas"],
        [4] = ["USN Journal", "Arquivos e ofuscação"],
        [5] = ["Serviços e EventLog", "Antivírus e integridade", "USN Journal"],
        [6] = ["Arquivos e ofuscação", "Scripts e ofuscação"],
        [7] = ["Macros e USB", "Rastros de execução"],
        [8] = ["Rede e persistência"],
        [9] = ["Kernel e drivers"]
    };

    private readonly ScanEngine _engine = new();
    private readonly ObservableCollection<Finding> _findings = new();
    private readonly ICollectionView _view;
    private CancellationTokenSource? _scanCancellation;
    private ScanReport? _lastReport;
    private int _currentNav;

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr handle, int attribute, ref int value, int size);

    public MainWindow()
    {
        InitializeComponent();
        FindingsGrid.ItemsSource = _findings;
        _view = CollectionViewSource.GetDefaultView(_findings);
        _view.Filter = Filter;
        PidText.Text = $"PID {Environment.ProcessId}";
        bool admin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        AdminStatus.Text = admin ? "ADMINISTRADOR" : "SEM ELEVAÇÃO";
        AdminStatus.Foreground = Brush(admin ? "#60DDB7" : "#FFC76A");
        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        timer.Tick += (_, _) => UptimeText.Text = "UP " +
            TimeSpan.FromMilliseconds(Environment.TickCount64).ToString(@"dd\.hh\:mm\:ss");
        timer.Start();
        RefreshFilter();
        SetInspector(null);
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        try
        {
            IntPtr handle = new WindowInteropHelper(this).Handle;
            int rounded = 2;
            DwmSetWindowAttribute(handle, 33, ref rounded, sizeof(int)); // Windows 11: bordas arredondadas
            int dark = 1;
            DwmSetWindowAttribute(handle, 20, ref dark, sizeof(int)); // Dark titlebar onde suportado
        }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }
    }

    private async Task ScanAsync(bool full, IReadOnlyCollection<string>? moduleNames = null)
    {
        if (_scanCancellation is not null) return;
        _scanCancellation = new CancellationTokenSource();
        _findings.Clear();
        SetInspector(null);
        UpdateCounters(0, 0, 0);
        ScanProgressBar.IsIndeterminate = true;
        CancelButton.IsEnabled = true;
        ModeBadge.Text = moduleNames is not null ? "●  ANALISANDO CATEGORIA" : "●  VARREDURA COMPLETA EM ANDAMENTO";
        StatusText.Text = "Preparando as fontes forenses...";
        var previous = _lastReport;
        var progress = new Progress<ScanProgress>(p =>
        {
            if (_scanCancellation is null) return;
            StatusText.Text = $"{p.Module}  •  {p.Message}";
            if (p.TotalModules is > 0 && p.CompletedModules.HasValue)
            {
                ScanProgressBar.IsIndeterminate = false;
                ScanProgressBar.Value = 100.0 * p.CompletedModules.Value / p.TotalModules.Value;
            }
            if (p.Finding is null) return;
            _findings.Add(p.Finding);
            ReviewKpi.Text = _findings.Count(f => f.Severity is Severity.High or Severity.Medium).ToString("N0");
            if (_findings.Count % 25 == 0) RefreshFilter();
        });

        try
        {
            _lastReport = await _engine.RunAsync(full, progress, previous, _scanCancellation.Token, moduleNames);
            _findings.Clear();
            foreach (Finding finding in _lastReport.Findings) _findings.Add(finding);
            UpdateCounters(_lastReport.FilesIndexed, _lastReport.EventsInspected, _lastReport.ChangesFromBaseline);
            string duration = (_lastReport.FinishedAt - _lastReport.StartedAt).ToString(@"mm\:ss");
            StatusText.Text = _lastReport.Complete
                ? $"Concluído  •  {_lastReport.Findings.Count:N0} registros  •  {duration} de análise"
                : "Análise interrompida. Evidências parciais preservadas.";
            RefreshFilter();
            FindingsGrid.SelectedItem = _findings.FirstOrDefault(f => f.Severity is Severity.High or Severity.Medium)
                ?? _findings.FirstOrDefault();
        }
        catch (Exception ex)
        {
            StatusText.Text = "Erro ao processar a auditoria: " + ex.Message;
            MessageBox.Show(ex.Message, "Não foi possível concluir a análise", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _scanCancellation.Dispose();
            _scanCancellation = null;
            CancelButton.IsEnabled = false;
            ScanProgressBar.IsIndeterminate = false;
            ScanProgressBar.Value = 100;
            ModeBadge.Text = "●  AUDITORIA LOCAL · PRONTO";
        }
    }

    private void UpdateCounters(long files, long events, int changes)
    {
        FilesKpi.Text = files.ToString("N0");
        EventsKpi.Text = events.ToString("N0");
        ChangesKpi.Text = changes.ToString("N0");
        ReviewKpi.Text = _findings.Count(f => f.Severity is Severity.High or Severity.Medium).ToString("N0");
    }

    private bool Filter(object item)
    {
        if (item is not Finding f) return false;
        string search = SearchBox?.Text?.Trim() ?? "";
        if (search.Length > 0 &&
            !string.Join(" | ", new[] { f.Module, f.Title, f.Evidence, f.Path ?? "" })
                .Contains(search, StringComparison.OrdinalIgnoreCase)) return false;
        string level = (SeverityFilter?.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "TODOS";
        if (level != "TODOS" && f.Level != level) return false;
        return _currentNav switch
        {
            1 => f.Module is "Processos e memória" or "FastFlags e configurações",
            2 => f.Module is "Arquivos e ofuscação" or "Processos e memória" or "Rastros de execução" or "Regras locais",
            3 => f.Module is "Rastros de execução" or "PCA: arquivos de execução"
                or "Atividades recentes e falhas" or "Correlações",
            4 => f.Module is "USN Journal" or "Arquivos e ofuscação",
            5 => f.Module is "Serviços e EventLog" or "Antivírus e integridade" or "USN Journal",
            6 => f.Module is "Arquivos e ofuscação" or "Scripts e ofuscação",
            7 => f.Module == "Macros e USB" || f.Title.Contains("macro", StringComparison.OrdinalIgnoreCase),
            8 => f.Module == "Rede e persistência",
            9 => f.Module == "Kernel e drivers",
            _ => true
        };
    }

    private void RefreshFilter()
    {
        if (_view is null) return;
        _view.Refresh();
        LinesCount.Text = $"{_view.Cast<object>().Count():N0} registros";
    }

    private void Navigation_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (Navigation is null || SectionTitle is null || SectionSubtitle is null || _view is null) return;
        _currentNav = Navigation.SelectedIndex;
        if (_currentNav < 0 || _currentNav >= PageTitles.Length) return;
        SectionTitle.Text = PageTitles[_currentNav];
        SectionSubtitle.Text = PageDescriptions[_currentNav];
        RefreshFilter();
        CategoryScanButton.IsEnabled = _categoryModules.ContainsKey(_currentNav);
        if (_currentNav == 10)
            StatusText.Text = "Clique no parecer técnico para resumir os últimos achados.";
        else if (_currentNav == 11)
            StatusText.Text = "O envio de relatórios ao Discord depende de confirmação explícita.";
        else if (_currentNav == 12)
            StatusText.Text = "Use EXPORTAR para gerar JSON, CSV e HTML locais.";
        else
            StatusText.Text = "Categoria selecionada: " + PageTitles[_currentNav] + ".";
        if (_currentNav == 10)
            Dispatcher.BeginInvoke(new Action(() => new OpinionWindow(_lastReport) { Owner = this }.ShowDialog()),
                DispatcherPriority.Background);
        else if (_currentNav == 11)
            Dispatcher.BeginInvoke(new Action(() => new WebhookWindow(_lastReport) { Owner = this }.ShowDialog()),
                DispatcherPriority.Background);
    }

    private static SolidColorBrush Brush(string hex) =>
        new((Color)ColorConverter.ConvertFromString(hex));

    private void SetInspector(Finding? finding)
    {
        if (DetailTitle is null) return;
        if (finding is null)
        {
            DetailTitle.Text = "Selecione um resultado";
            DetailLevel.Text = "AGUARDANDO ANÁLISE";
            DetailSource.Text = "—";
            DetailTimestamp.Text = "—";
            DetailEvidence.Text = "Execute uma varredura e selecione um achado para entender a origem, o motivo e a próxima verificação.";
            DetailPath.Text = "Nenhum arquivo associado";
            DetailHash.Text = "—";
            DetailGuidance.Text = "Uma evidência isolada não confirma cheat ou bypass. Correlacione registros e horários.";
            return;
        }
        DetailTitle.Text = finding.Title;
        DetailLevel.Text = finding.Level + "  /  TRIAGEM FORENSE";
        DetailLevel.Foreground = Brush(finding.Severity switch
        {
            Severity.High => "#FF6580",
            Severity.Medium => "#FFC65A",
            Severity.Clean => "#49DBA9",
            _ => "#9BA6B7"
        });
        DetailSource.Text = finding.Module;
        DetailTimestamp.Text = finding.Timestamp.ToString("dd/MM/yyyy  HH:mm:ss zzz");
        DetailEvidence.Text = finding.Evidence;
        DetailPath.Text = finding.Path ?? "Sem caminho de arquivo associado";
        DetailHash.Text = finding.Sha256 ?? "Não calculado / não aplicável";
        DetailGuidance.Text = finding.Severity switch
        {
            Severity.High => "O sinal é relevante, mas confirme integridade, contexto, origem e horário antes de concluir qualquer infração.",
            Severity.Medium => "Verifique a origem e procure outra fonte independente (BAM, Prefetch, USN, EventLog ou assinatura).",
            Severity.Clean => "Esta fonte não apresentou o indicador específico testado. Não significa que o sistema inteiro está limpo.",
            _ => "Registro contextual. Pode explicar o ambiente, mas não confirma uso indevido por si só."
        };
    }

    private void FindingsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
        => SetInspector(FindingsGrid?.SelectedItem as Finding);

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e) => RefreshFilter();
    private void SeverityFilter_SelectionChanged(object sender, SelectionChangedEventArgs e) => RefreshFilter();
    private async void QuickScan_Click(object sender, RoutedEventArgs e)
    {
        if (!_categoryModules.TryGetValue(_currentNav, out var modules)) return;
        await ScanAsync(_currentNav != 0, modules);
    }
    private async void FullScan_Click(object sender, RoutedEventArgs e) => await ScanAsync(true);
    private void Cancel_Click(object sender, RoutedEventArgs e) => _scanCancellation?.Cancel();

    private async void Export_Click(object sender, RoutedEventArgs e)
    {
        if (_lastReport is null)
        {
            MessageBox.Show("Execute ao menos uma varredura antes de exportar.", "Relatórios");
            return;
        }
        try
        {
            string path = await ReportWriter.ExportAsync(_lastReport);
            StatusText.Text = "Relatórios salvos em: " + path;
            MessageBox.Show($"JSON, CSV e HTML exportados para:\n{path}", "Relatório disponível");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            MessageBox.Show(ex.Message, "Falha na exportação", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void CopyEvidence_Click(object sender, RoutedEventArgs e)
    {
        if (FindingsGrid.SelectedItem is Finding f)
            Clipboard.SetText($"[{f.Level}] {f.Module} — {f.Title}\n{f.Timestamp:O}\n{f.Evidence}\n{f.Path}\nSHA256: {f.Sha256}");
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
        if (e.ClickCount == 2)
            WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    }
    private void Minimize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    private void Maximize_Click(object sender, RoutedEventArgs e) =>
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    private void Close_Click(object sender, RoutedEventArgs e) { _scanCancellation?.Cancel(); Close(); }
}
