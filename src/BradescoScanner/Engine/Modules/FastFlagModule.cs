using System.Text.Json;
using BradescoScanner.Models;

namespace BradescoScanner.Engine.Modules;

public sealed class FastFlagModule : IScanModule
{
    public string Name => "FastFlags e configurações";
    public bool FullOnly => false;

    private static readonly object Gate = new();
    private static readonly Dictionary<string, HashSet<string>> Baselines = new(StringComparer.OrdinalIgnoreCase);
    private static readonly string[] Watched =
    [
        "timestep", "freefall", "velocity", "humanoid", "hipheight", "collision",
        "worldstep", "physics", "bounding", "replicatoranimation", "interpolation",
        "maxframebuffersize", "targettimedelayfacctortenths", "touchsendermaxbandwidthbps"
    ];

    public Task ScanAsync(ScanContext ctx, CancellationToken ct)
    {
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var candidates = new List<string>();
        string versions = Path.Combine(local, "Roblox", "Versions");
        if (Directory.Exists(versions))
        {
            try
            {
                foreach (string dir in Directory.EnumerateDirectories(versions, "version-*"))
                    candidates.Add(Path.Combine(dir, "ClientSettings", "ClientAppSettings.json"));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
        foreach (string strap in new[] { "Bloxstrap", "Fishstrap", "Fischstrap", "Voidstrap" })
        {
            candidates.Add(Path.Combine(local, strap, "Modifications", "ClientSettings", "ClientAppSettings.json"));
            candidates.Add(Path.Combine(local, strap, "ClientSettings", "ClientAppSettings.json"));
        }
        int found = 0;
        foreach (string path in candidates.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            ct.ThrowIfCancellationRequested();
            if (!File.Exists(path)) continue;
            try
            {
                using var document = JsonDocument.Parse(File.ReadAllText(path));
                if (document.RootElement.ValueKind != JsonValueKind.Object) continue;
                found++;
                var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var entry in document.RootElement.EnumerateObject())
                {
                    if (!Indicators.ContainsAny(entry.Name, Watched, out var group)) continue;
                    string value = entry.Value.ToString();
                    keys.Add(entry.Name + "=" + value);
                    ctx.Add(Name, Severity.Info, "Configuração monitorada",
                        $"Grupo={group}; chave={entry.Name}; valor={value}", path);
                }
                lock (Gate)
                {
                    if (Baselines.TryGetValue(path, out var previous))
                    {
                        foreach (string added in keys.Except(previous).Take(60))
                            ctx.Add(Name, Severity.Medium, "FastFlag adicionada/modificada entre scans",
                                $"Configuração atual: {added}. Comparação de arquivo, não prova injeção na RAM.", path);
                        foreach (string removed in previous.Except(keys).Take(60))
                            ctx.Add(Name, Severity.Medium, "FastFlag modificada/removida entre scans",
                                $"Configuração anterior: {removed}. Comparação do arquivo, não evidência de injeção em RAM.", path);
                    }
                    Baselines[path] = keys;
                }
            }
            catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException)
            { ctx.Add(Name, Severity.Info, "ClientAppSettings inacessível/inválido", $"{path}: {e.Message}"); }
        }
        ctx.Add(Name, Severity.Info, "Arquivos ClientAppSettings consultados", $"{found} arquivos encontrados.");
        return Task.CompletedTask;
    }
}
