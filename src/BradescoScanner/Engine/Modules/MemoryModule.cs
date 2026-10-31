using System.Diagnostics;
using System.ComponentModel;
using BradescoScanner.Models;
using BradescoScanner.Native;

namespace BradescoScanner.Engine.Modules;

public sealed class MemoryModule : IScanModule
{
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
}
