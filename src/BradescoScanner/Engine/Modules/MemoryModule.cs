using System.Diagnostics;
using System.ComponentModel;
using BradescoScanner.Models;
using BradescoScanner.Native;

namespace BradescoScanner.Engine.Modules;

public sealed class MemoryModule : IScanModule
{
    private static readonly Dictionary<int, HashSet<string>> ModuleBaselines = new();
    private static readonly object BaselineGate = new();
    public string Name => "Processos e memória";
    public bool FullOnly => false;

    public Task ScanAsync(ScanContext ctx, CancellationToken ct)
    {
        var allowedTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        { "RobloxPlayerBeta", "RobloxPlayer", "javaw", "FiveM", "GTA5", "cs2" };
        int processCount = 0;
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                ct.ThrowIfCancellationRequested();
                string name;
                try { name = process.ProcessName; }
                catch (InvalidOperationException) { continue; }
                processCount++;
                if (Indicators.ContainsAny(name, Indicators.Executors.Concat(Indicators.Macros), out string tool))
                    ctx.Add(Name, Severity.Medium, "Processo com nome a revisar",
                        $"PID={process.Id}; nome={name}; termo={tool}.");
                if (!allowedTargets.Contains(name)) continue;
                ctx.Status(Name, $"Analisando PID {process.Id} ({name})...");
                InspectLoadedModules(process, ctx, ct);
                try
                {
                    var scan = ProcessMemoryReader.Scan(process.Id, Indicators.MemoryPatterns, ct,
                        ctx.FullScan ? 128L * 1024 * 1024 : 32L * 1024 * 1024);
                    foreach (var match in scan.Matches)
                        ctx.Add(Name, Severity.Medium, "String localizada em memória",
                            $"PID={process.Id}; processo={name}; padrão={match.Pattern}; " +
                            $"codificação={(match.Wide ? "UTF-16" : "UTF-8")}; endereço=0x{match.Address:X}. " +
                            "Strings podem pertencer a software legítimo.");
                    if (scan.PrivateExecutableRegions > 0)
                        ctx.Add(Name, Severity.Info, "Regiões privadas executáveis",
                            $"PID={process.Id}; regiões={scan.PrivateExecutableRegions}; " +
                            "JIT e outros mecanismos legítimos também criam tais regiões.");
                    ctx.Add(Name, Severity.Info, "Memória examinada",
                        $"{name} PID={process.Id}, bytes lidos={scan.BytesRead:N0}; " +
                        "leitura amostral limitada (não cobre todo o espaço de endereçamento).");
                }
                catch (Exception e) when (e is Win32Exception or InvalidOperationException or OverflowException)
                {
                    ctx.Add(Name, Severity.Info, "Memória inacessível",
                        $"{name} PID={process.Id}: {e.Message}");
                }
            }
        }
        ctx.Add(Name, Severity.Info, "Inventário de processos", $"{processCount} processos observados.");
        return Task.CompletedTask;
    }

    private static void InspectLoadedModules(Process process, ScanContext ctx, CancellationToken ct)
    {
        try
        {
            var current = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int total = 0;
            foreach (ProcessModule module in process.Modules)
            {
                ct.ThrowIfCancellationRequested();
                if (++total > 650) break;
                string path = module.FileName;
                current.Add(path);
                string filename = Path.GetFileName(path);
                bool nameHit = Indicators.ContainsAny(filename, Indicators.Executors, out var hit);
                bool unusualLocation = path.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
                                       path.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase);
                if (!nameHit && !unusualLocation) continue;
                bool trusted = BradescoScanner.Native.AuthenticodeVerifier.IsExpectedPublisher(path);
                if (trusted) continue;
                ctx.Add("Processos e memória", Severity.Medium, "Módulo carregado exige revisão",
                    $"PID={process.Id}; módulo={filename}; termo={(nameHit ? hit : "local temporário")}; " +
                    "verifique assinatura, pasta e necessidade da DLL. Bibliotecas legítimas também podem carregar fora de System32.",
                    path, true);
            }
            lock (BaselineGate)
            {
                if (ModuleBaselines.TryGetValue(process.Id, out var previous))
                {
                    foreach (string missing in previous.Except(current).Take(15))
                    {
                        if (Indicators.ContainsAny(Path.GetFileName(missing), Indicators.Executors, out var match))
                            ctx.Add("Processos e memória", Severity.Medium, "Módulo deixou de estar listado entre scans",
                                $"PID={process.Id}; módulo={missing}; termo={match}. " +
                                "Unloads e reinícios são normais; isto não confirma desinjeção.");
                    }
                }
                ModuleBaselines[process.Id] = current;
            }
            ctx.Add("Processos e memória", Severity.Info, "Módulos do processo inventariados",
                $"PID={process.Id}; módulos enumerados={total}; snapshot usado para comparação na sessão.");
        }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException or UnauthorizedAccessException)
        {
            ctx.Add("Processos e memória", Severity.Info, "Lista de módulos inacessível",
                $"PID={process.Id}: {e.Message}. Processos protegidos podem restringir enumeração.");
        }
    }
}
