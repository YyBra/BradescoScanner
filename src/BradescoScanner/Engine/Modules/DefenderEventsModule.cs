using System.Diagnostics.Eventing.Reader;
using System.Xml.Linq;
using BradescoScanner.Models;

namespace BradescoScanner.Engine.Modules;

/// <summary>Leitura local e somente leitura dos eventos de integridade do Microsoft Defender.</summary>
public sealed class DefenderEventsModule : IScanModule
{
    public string Name => "Antivírus e integridade";
    public bool FullOnly => false;

    public Task ScanAsync(ScanContext ctx, CancellationToken cancellationToken)
    {
        const string channel = "Microsoft-Windows-Windows Defender/Operational";
        try
        {
            const string xPath = "*[System[(EventID=1116 or EventID=1117 or EventID=5001 or EventID=5007)]]";
            var query = new EventLogQuery(channel, PathType.LogName, xPath) { ReverseDirection = true };
            using var reader = new EventLogReader(query);
            int inspected = 0;
            for (; inspected < 1300; inspected++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                using var record = reader.ReadEvent();
                if (record is null) break;
                if (record.TimeCreated is DateTime when && when.ToUniversalTime() < ctx.Since.UtcDateTime) break;
                ctx.EventInspected();

                string details = ReadFields(record);
                var (level, title, interpretation) = record.Id switch
                {
                    1116 => (Severity.Medium, "Detecção registrada pelo Microsoft Defender",
                        "O antivírus sinalizou conteúdo; investigue o diagnóstico e a ação aplicada."),
                    1117 => (Severity.Info, "Ação de proteção do Microsoft Defender",
                        "Uma ação de proteção foi registrada; confirme o resultado."),
                    5001 => (Severity.Medium, "Proteção em tempo real desativada",
                        "Pode ocorrer por política administrativa ou por software; confira o motivo."),
                    5007 => (Severity.Medium, "Configuração do Defender modificada",
                        "Mudanças legítimas e suspeitas compartilham este evento; compare valores."),
                    _ => (Severity.Info, "Evento de integridade", "Contexto do sistema.")
                };
                ctx.Add(Name, level, title,
                    $"EventID={record.Id}; Registro={record.RecordId}; {record.TimeCreated:O}; {details}. {interpretation}");
            }
            ctx.Add(Name, Severity.Info, "Histórico do Defender consultado",
                $"{inspected} registros analisados no período de 24h; eventos anteriores podem ter sido descartados.");
        }
        catch (Exception e) when (e is EventLogException or UnauthorizedAccessException or System.Xml.XmlException)
        {
            ctx.Add(Name, Severity.Info, "Log do Defender indisponível",
                $"{channel}: {e.Message}. O canal pode estar restrito ou sem eventos.");
        }
        return Task.CompletedTask;
    }

    private static string ReadFields(EventRecord record)
    {
        try
        {
            var doc = XDocument.Parse(record.ToXml());
            var parts = doc.Descendants().Where(e => e.Name.LocalName == "Data")
                .Select(e =>
                {
                    string name = e.Attribute("Name")?.Value ?? "campo";
                    string value = e.Value.Trim();
                    return value.Length == 0 ? "" : $"{name}={value}";
                }).Where(s => s.Length > 0).Take(12);
            string text = string.Join("; ", parts);
            return text.Length <= 800 ? text : text[..800] + "…";
        }
        catch (System.Xml.XmlException) { return "dados de evento não interpretados"; }
    }
}
