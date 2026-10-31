using BradescoScanner.Models;

namespace BradescoScanner.Engine.Modules;

public sealed class ExternalToolsModule : IScanModule
{
    public string Name => "Ferramentas externas";
    public bool FullOnly => false;

    private static readonly string[] Supported =
    [
        "BamParser++.exe", "JournalTrace++.exe", "JournalTrace.exe",
        "WinPrefetchView.exe", "LastActivityView.exe", "SavedFilesViewer++.exe",
        "RecentFilesView.exe", "USBDeview++.exe"
    ];

    public Task ScanAsync(ScanContext ctx, CancellationToken ct)
    {
        string folder = Path.Combine(AppContext.BaseDirectory, "tools");
        int found = 0;
        foreach (string name in Supported)
        {
            ct.ThrowIfCancellationRequested();
            string file = Path.Combine(folder, name);
            if (!File.Exists(file)) continue;
            found++;
            ctx.Add(Name, Severity.Info, "Ferramenta opcional encontrada",
                $"{name} está disponível em {folder}. Não é executada automaticamente.", file, true);
        }
        ctx.Add(Name, Severity.Info, "Inventário de ferramentas opcionais",
            $"{found} ferramentas reconhecidas; pasta={folder}. Prefira downloads das fontes oficiais.");
        return Task.CompletedTask;
    }
}
