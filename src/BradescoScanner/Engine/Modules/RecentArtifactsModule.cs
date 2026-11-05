using BradescoScanner.Models;

namespace BradescoScanner.Engine.Modules;

/// <summary>Inventário limitado de atalhos, WER e dumps (sem ler conteúdo privado).</summary>
public sealed class RecentArtifactsModule : IScanModule
{
    public string Name => "Atividades recentes e falhas";
    public bool FullOnly => true;

    public Task ScanAsync(ScanContext ctx, CancellationToken ct)
    {
        string roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var roots = new[]
        {
            Path.Combine(roaming, "Microsoft", "Windows", "Recent"),
            Path.Combine(roaming, "Microsoft", "Windows", "Recent", "AutomaticDestinations"),
            Path.Combine(programData, "Microsoft", "Windows", "WER", "ReportArchive"),
            Path.Combine(programData, "Microsoft", "Windows", "WER", "ReportQueue"),
            Path.Combine(local, "CrashDumps")
        };
        int seen = 0, flagged = 0;
        foreach (string root in roots)
        {
            if (!Directory.Exists(root)) continue;
            var dirs = new Stack<string>();
            dirs.Push(root);
            while (dirs.Count > 0 && seen < 10000)
            {
                ct.ThrowIfCancellationRequested();
                string dir = dirs.Pop();
                try
                {
                    foreach (string file in Directory.EnumerateFiles(dir))
                    {
                        if (++seen >= 10000) break;
                        var info = new FileInfo(file);
                        if (info.LastWriteTimeUtc < ctx.Since.UtcDateTime) continue;
                        if (!Indicators.ContainsAny(info.Name, Indicators.Executors.Concat(Indicators.Macros),
                            out var indicator)) continue;
                        flagged++;
                        ctx.Add(Name, Severity.Medium, "Artefato recente com nome a revisar",
                            $"Indicador={indicator}; modificado UTC={info.LastWriteTimeUtc:O}; " +
                            "metadado de artefato, não prova execução nem autoria.", file);
                    }
                    foreach (string sub in Directory.EnumerateDirectories(dir))
                        if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) == 0) dirs.Push(sub);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            }
        }
        ctx.Add(Name, Severity.Info, "Inventário de artefatos recentes",
            $"Entradas verificadas={seen}; nomes relevantes={flagged}. Não interpreta o conteúdo de JumpLists ou dumps.");
        return Task.CompletedTask;
    }
}
