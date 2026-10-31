using System.Diagnostics.Eventing.Reader;
using System.ServiceProcess;
using System.Xml.Linq;
using BradescoScanner.Models;

namespace BradescoScanner.Engine.Modules;

public sealed class ServicesAndEventsModule : IScanModule
{
    public string Name => "Serviços e EventLog";
    public bool FullOnly => false;
    private static readonly string[] WatchedServices = ["EventLog", "SysMain", "DPS", "PcaSvc", "DiagTrack"];
    private static readonly string[] DestructiveCommands =
        ["wevtutil cl", "clear-eventlog", "fsutil usn deletejournal", "remove-item", "reg delete", "icacls"];

    public Task ScanAsync(ScanContext context, CancellationToken ct)
    {
        try
        {
            var services = ServiceController.GetServices().ToDictionary(s => s.ServiceName, StringComparer.OrdinalIgnoreCase);
            foreach (var name in WatchedServices)
            {
                ct.ThrowIfCancellationRequested();
                if (!services.TryGetValue(name, out var service))
                {
                    context.Add(Name, Severity.Info, "Serviço ausente", name);
                    continue;
                }
                using (service)
                {
                    var severity = service.Status == ServiceControllerStatus.Running ? Severity.Clean :
                        name == "EventLog" ? Severity.Medium : Severity.Info;
                    context.Add(Name, severity, $"{name}: {service.Status}",
                        $"Inicialização={service.StartType}; status observado={service.Status}. " +
                        "Serviços sob demanda podem estar parados legitimamente.");
                }
            }
        }
        catch (Exception e) when (e is UnauthorizedAccessException or InvalidOperationException)
        {
            context.Add(Name, Severity.Info, "Serviços não disponíveis", e.Message);
        }

        ReadLog(context, ct, "Security", [1102, 4688], 2500);
        ReadLog(context, ct, "System", [104], 1200);
        if (context.FullScan)
            ReadLog(context, ct, "Microsoft-Windows-PowerShell/Operational", [4103, 4104], 1500);
        if (context.FullScan) ReadConsoleHistory(context, ct);
        return Task.CompletedTask;
    }

    private void ReadConsoleHistory(ScanContext ctx, CancellationToken ct)
    {
        string profile = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        string history = Path.Combine(profile, "Microsoft", "Windows", "PowerShell", "PSReadLine",
            "ConsoleHost_history.txt");
        try
        {
            if (!File.Exists(history)) return;
            int lineNumber = 0;
            foreach (string line in File.ReadLines(history))
            {
                ct.ThrowIfCancellationRequested();
                lineNumber++;
                if (Indicators.ContainsAny(line, DestructiveCommands, out var command))
                    ctx.Add(Name, Severity.Medium, "Comando em histórico PowerShell",
                        $"Linha={lineNumber}; expressão={command}; comando={line[..Math.Min(500, line.Length)]}. " +
                        "Esse arquivo não contém timestamps confiáveis por linha.", history);
            }
            ctx.Add(Name, Severity.Info, "Histórico PowerShell consultado",
                $"{lineNumber} linhas; arquivo={history}. Pode ter sido sobrescrito/limpo.");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        { ctx.Add(Name, Severity.Info, "Histórico PowerShell inacessível", e.Message); }
    }

    private void ReadLog(ScanContext context, CancellationToken ct, string log, int[] ids, int limit)
    {
        try
        {
            var xPath = "*[System[(" + string.Join(" or ", ids.Select(n => $"EventID={n}")) + ")]]";
            var query = new EventLogQuery(log, PathType.LogName, xPath) { ReverseDirection = true };
            using var reader = new EventLogReader(query);
            for (int i = 0; i < limit; i++)
            {
                ct.ThrowIfCancellationRequested();
                using var record = reader.ReadEvent();
                if (record is null) break;
                if (record.TimeCreated is DateTime time && time.ToUniversalTime() < context.Since.UtcDateTime) break;
                context.EventInspected();
                if (record.Id is 1102 or 104)
                {
                    context.Add(Name, Severity.Medium, "Evento de limpeza de log",
                        $"{log}, EventID={record.Id}, registro={record.RecordId}, hora={record.TimeCreated:O}. " +
                        "Verificar o agente e motivo; limpeza pode ser administrativa.");
                    continue;
                }
                string xml = record.ToXml();
                string command = ExtractCommand(xml);
                if (Indicators.ContainsAny(command, DestructiveCommands, out string hit))
                    context.Add(Name, Severity.Medium, "Comando de possível anti-forense",
                        $"{log} EventID={record.Id}, {record.TimeCreated:O}, termo={hit}; " +
                        $"dados={Truncate(command, 550)}");
            }
        }
        catch (Exception e) when (e is EventLogException or UnauthorizedAccessException or System.Xml.XmlException)
        {
            context.Add(Name, Severity.Info, "Canal de eventos não legível",
                $"{log}: {e.Message}. Logs podem estar desativados, ausentes ou restringidos.");
        }
    }

    private static string ExtractCommand(string xml)
    {
        var x = XDocument.Parse(xml);
        return string.Join(" | ", x.Descendants().Where(el => el.Name.LocalName is "Data" or "Message")
            .Select(el => (string?)el).Where(s => !string.IsNullOrWhiteSpace(s)));
    }

    private static string Truncate(string s, int limit) => s.Length > limit ? s[..limit] + "…" : s;
}
