using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Input;
using BradescoScanner.Models;

namespace BradescoScanner;

public partial class WebhookWindow : Window
{
    private readonly ScanReport? _report;

    public WebhookWindow(ScanReport? report)
    {
        InitializeComponent();
        _report = report;
        if (report is null)
        {
            SendButton.IsEnabled = false;
            StatusText.Text = "Execute uma varredura antes de enviar um relatório.";
        }
    }

    private async void Send_Click(object sender, RoutedEventArgs e)
    {
        if (_report is null) return;
        if (!Uri.TryCreate(WebhookUrl.Password.Trim(), UriKind.Absolute, out var endpoint) ||
            endpoint.Scheme != Uri.UriSchemeHttps ||
            (endpoint.Host != "discord.com" && endpoint.Host != "discordapp.com") ||
            !endpoint.AbsolutePath.StartsWith("/api/webhooks/", StringComparison.OrdinalIgnoreCase))
        {
            StatusText.Text = "Informe uma URL HTTPS válida de webhook Discord.";
            return;
        }

        bool attach = AttachFullReport.IsChecked == true;
        string consent = attach
            ? "Enviar resumo e o JSON completo, que pode conter caminhos e outros dados locais, para este webhook?"
            : "Enviar apenas um resumo dos indicadores da auditoria para este webhook?";
        if (MessageBox.Show(this, consent, "Confirmar envio ao Discord", MessageBoxButton.YesNo,
                MessageBoxImage.Warning) != MessageBoxResult.Yes) return;

        SendButton.IsEnabled = false;
        StatusText.Text = "Enviando dados selecionados...";
        try
        {
            int warnings = _report.Findings.Count(f => f.Severity is Severity.Medium or Severity.High);
            string brief = string.Join("\n", _report.Findings
                .Where(f => f.Severity is Severity.Medium or Severity.High)
                .Take(12)
                .Select(f => $"• [{f.Level}] {f.Module}: {f.Title}"));
            if (brief.Length > 2700) brief = brief[..2700] + "…";
            if (brief.Length == 0) brief = "Nenhum alerta de prioridade média/alta neste escopo.";
            var payload = new
            {
                username = "Bradesco Scanner",
                allowed_mentions = new { parse = Array.Empty<string>() },
                embeds = new[]
                {
                    new
                    {
                        title = "Bradesco Scanner • Relatório de triagem",
                        description = brief,
                        color = 15151968,
                        fields = new[]
                        {
                            new { name = "Situação", value = _report.Complete ? "Concluída" : "Parcial", inline = true },
                            new { name = "Alertas para revisão", value = warnings.ToString(), inline = true },
                            new { name = "Registros coletados", value = _report.Findings.Count.ToString(), inline = true }
                        },
                        footer = new { text = "Triagem forense: nenhum indicador isolado comprova infração." },
                        timestamp = _report.FinishedAt.ToUniversalTime().ToString("O")
                    }
                }
            };
            using var multipart = new MultipartFormDataContent();
            multipart.Add(new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json"),
                "payload_json");
            if (attach)
            {
                var settings = new JsonSerializerOptions { WriteIndented = true };
                settings.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter());
                byte[] data = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(_report, settings));
                var fileContent = new ByteArrayContent(data);
                fileContent.Headers.ContentType = new MediaTypeHeaderValue("application/json");
                multipart.Add(fileContent, "files[0]", $"BradescoScanner_{_report.StartedAt:yyyyMMdd_HHmmss}.json");
            }
            using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
            using var response = await client.PostAsync(endpoint, multipart);
            StatusText.Text = response.IsSuccessStatusCode
                ? "Relatório enviado ao Discord com sucesso."
                : $"Discord recusou o envio. HTTP {(int)response.StatusCode}.";
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException)
        {
            StatusText.Text = "Não foi possível enviar: " + ex.Message;
        }
        finally { SendButton.IsEnabled = true; }
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();
    private void Window_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ButtonState == MouseButtonState.Pressed)
        {
            try { DragMove(); } catch (InvalidOperationException) { }
        }
    }
}