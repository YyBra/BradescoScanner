using System.Windows;
using System.Windows.Input;
using BradescoScanner.Models;

namespace BradescoScanner;

public partial class OpinionWindow : Window
{
    private readonly string _copyText;

    public OpinionWindow(ScanReport? report)
    {
        InitializeComponent();
        if (report is null)
        {
            _copyText = "Nenhuma auditoria disponível. Execute uma varredura primeiro.";
            SummaryText.Text = _copyText;
            EvidenceList.ItemsSource = new[] { "Sem resultados para interpretar." };
            return;
        }

        var relevant = report.Findings.Where(f => f.Severity is Severity.Medium or Severity.High).ToArray();
        var bySource = relevant.GroupBy(f => f.Module).OrderByDescending(g => g.Count()).Take(5)
            .Select(g => $"{g.Key}: {g.Count()} registros").ToArray();
        _copyText = $"Auditoria {(report.Complete ? "concluída" : "parcial")} em {report.FinishedAt:dd/MM/yyyy HH:mm}. " +
            $"{report.Findings.Count:N0} registros totais, {relevant.Length:N0} pontos para revisão. " +
            "Um indicador isolado não comprova trapaça nem bypass. " +
            (bySource.Length == 0 ? "Não foram obtidos alertas de prioridade média/alta no escopo analisado." :
                "Fontes com mais alertas: " + string.Join("; ", bySource) + ".");
        SummaryText.Text = _copyText;
        EvidenceList.ItemsSource = relevant.Take(16)
            .Select(f => $"{f.Level}  •  {f.Module}  •  {f.Title}\n{f.Evidence[..Math.Min(200, f.Evidence.Length)]}")
            .DefaultIfEmpty("Sem alertas de prioridade média/alta neste relatório.")
            .ToArray();
    }

    private void Copy_Click(object sender, RoutedEventArgs e) => Clipboard.SetText(_copyText);
    private void Close_Click(object sender, RoutedEventArgs e) => Close();
    private void Window_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ButtonState == MouseButtonState.Pressed && e.OriginalSource is not System.Windows.Controls.TextBox)
        {
            try { DragMove(); } catch (InvalidOperationException) { }
        }
    }
}