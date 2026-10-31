using System.Net;
using System.Text;
using System.Text.Json;
using BradescoScanner.Models;

namespace BradescoScanner.Reports;

public static class ReportWriter
{
    public static async Task<string> ExportAsync(ScanReport report, CancellationToken ct = default)
    {
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            "BradescoScanner", "auditorias");
        Directory.CreateDirectory(root);
        string stem = $"BradescoScan_{report.StartedAt:yyyyMMdd_HHmmss}";
        string json = Path.Combine(root, stem + ".json");
        string csv = Path.Combine(root, stem + ".csv");
        string html = Path.Combine(root, stem + ".html");
        var options = new JsonSerializerOptions { WriteIndented = true };
        options.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter());
        await File.WriteAllTextAsync(json, JsonSerializer.Serialize(report, options), Encoding.UTF8, ct);

        var csvText = new StringBuilder("Timestamp,Module,Severity,Title,Evidence,Path,Sha256\r\n");
        foreach (var f in report.Findings)
            csvText.AppendLine(string.Join(',', new[]
            { f.Timestamp.ToString("O"), f.Module, f.Level, f.Title, f.Evidence, f.Path ?? "", f.Sha256 ?? "" }
                .Select(Csv)));
        await File.WriteAllTextAsync(csv, csvText.ToString(), new UTF8Encoding(true), ct);

        string H(string? str) => WebUtility.HtmlEncode(str ?? "");
        int flagged = report.Findings.Count(f => f.Severity is Severity.High or Severity.Medium);
        var page = new StringBuilder();
        page.Append("""
            <!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
            <meta name="viewport" content="width=device-width,initial-scale=1">
            <title>Bradesco Scanner • Relatório de Auditoria</title>
            <style>
            :root{color-scheme:dark}body{margin:0;background:#070709;color:#f3f4f6;font:14px Segoe UI,Arial,sans-serif}
            aside{position:fixed;inset:0 auto 0 0;width:210px;background:#0b090b;padding:30px;border-right:1px solid #29242a}
            main{margin-left:270px;padding:35px;max-width:1300px}.red{color:#ff2e43}.muted{color:#a19ca7}
            .badge{display:inline-block;background:#260b12;border:1px solid #6e1423;padding:8px 14px;border-radius:30px;color:#ff6980}
            .stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:28px 0}.card{padding:22px;background:#111115;border:1px solid #29242a;border-radius:12px}
            .card strong{font-size:27px;display:block;margin-top:8px}.warning{border-left:4px solid #ff2e43;background:#210c12;padding:18px;margin-bottom:24px}
            input{background:#17171d;border:1px solid #39313b;color:white;border-radius:8px;padding:13px;width:100%;box-sizing:border-box}
            table{width:100%;border-collapse:collapse;background:#111115;margin-top:14px}th,td{text-align:left;padding:13px;border-bottom:1px solid #29242a;vertical-align:top;overflow-wrap:anywhere}
            th{color:#aca7b2}td{font:12px Consolas,monospace}.HIGH{color:#ff2e43}.MEDIUM{color:#ffc300}.CLEAN{color:#00e676}.INFO{color:#9e98a5}
            @media(max-width:850px){aside{position:static;width:auto}main{margin:0}.stats{grid-template-columns:1fr 1fr}}
            </style></head><body><aside><h3>🔴 BRADESCO <span class="red">SCANNER</span></h3>
            <p class="muted">FINAL EDITION • PC FORENSICS</p><p class="muted">Relatório local, sem upload.</p>
            </aside><main><span class="badge">● LOCAL / OFFLINE</span>
            <h1>Relatório de auditoria</h1>
            """);
        page.Append($"<p class='muted'>Host: {H(report.Computer)} • {report.StartedAt:O} a {report.FinishedAt:O}</p>");
        page.Append($"<div class='stats'><div class='card'>ARQUIVOS INDEXADOS<strong>{report.FilesIndexed:N0}</strong></div>");
        page.Append($"<div class='card'>EVENTOS LIDOS<strong>{report.EventsInspected:N0}</strong></div>");
        page.Append($"<div class='card'>A REVISAR<strong>{flagged:N0}</strong></div>");
        page.Append($"<div class='card'>MUDANÇAS<strong>{report.ChangesFromBaseline:N0}</strong></div></div>");
        page.Append("<div class='warning'><b>ATENÇÃO</b> — indicadores técnicos não são veredito. " +
            "Ausência de logs não prova bypass; correlacione contexto, horário e autorização.</div>");
        page.Append("<input id='search' placeholder='Pesquisar título, evidência, módulo...' oninput='filterRows()'>");
        page.Append("<table id='findings'><thead><tr><th>Quando</th><th>Módulo</th><th>Nível</th><th>Achado</th><th>Evidência</th><th>SHA-256</th></tr></thead><tbody>");
        foreach (var f in report.Findings.OrderByDescending(f => f.Timestamp))
        {
            page.Append($"<tr><td>{H(f.Timestamp.ToString("O"))}</td><td>{H(f.Module)}</td>");
            page.Append($"<td class='{f.Level}'>{f.Level}</td><td>{H(f.Title)}</td>");
            page.Append($"<td>{H(f.Evidence)}<p class='muted'>{H(f.Path)}</p></td><td>{H(f.Sha256)}</td></tr>");
        }
        page.Append("""
            </tbody></table><p class="muted">Bradesco Scanner • Revisão humana obrigatória.</p></main>
            <script>function filterRows(){const q=document.getElementById('search').value.toLowerCase();
            document.querySelectorAll('#findings tbody tr').forEach(r=>r.hidden=!r.textContent.toLowerCase().includes(q));}</script>
            </body></html>
            """);
        await File.WriteAllTextAsync(html, page.ToString(), Encoding.UTF8, ct);
        return root;
    }

    private static string Csv(string s)
    {
        s = s.Replace("\r", " ").Replace("\n", " ");
        // Reduz risco de CSV formula injection ao abrir o arquivo em planilhas.
        if (s.TrimStart().StartsWith('=') || s.TrimStart().StartsWith('+') ||
            s.TrimStart().StartsWith('-') || s.TrimStart().StartsWith('@')) s = "'" + s;
        return "\"" + s.Replace("\"", "\"\"") + "\"";
    }
}
