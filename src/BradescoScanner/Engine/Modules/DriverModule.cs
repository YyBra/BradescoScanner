using System.Diagnostics;
using System.ComponentModel;
using System.Management;
using BradescoScanner.Models;

namespace BradescoScanner.Engine.Modules;

public sealed class DriverModule : IScanModule
{
    public string Name => "Kernel e drivers";
    public bool FullOnly => true;

    public Task ScanAsync(ScanContext ctx, CancellationToken ct)
    {
        try
        {
            using var search = new ManagementObjectSearcher(
                "SELECT Name, State, PathName, StartMode FROM Win32_SystemDriver");
            using var results = search.Get();
            int total = 0;
            foreach (ManagementObject driver in results)
            {
                ct.ThrowIfCancellationRequested();
                using (driver)
                {
                    total++;
                    string name = driver["Name"]?.ToString() ?? "";
                    string path = driver["PathName"]?.ToString() ?? "";
                    if (Indicators.ContainsAny(name + " " + path, ["kdmapper", "dmapper"], out var term))
                        ctx.Add(Name, Severity.Medium, "Nome de driver/carregador a revisar",
                            $"Termo={term}; driver={name}; status={driver["State"]}; caminho={path}");
                }
            }
            ctx.Add(Name, Severity.Info, "Inventário de serviços de driver",
                $"{total} entradas WMI. Este módulo não identifica automaticamente drivers vulneráveis nem manual mapping.");
        }
        catch (Exception e) when (e is ManagementException or UnauthorizedAccessException or
            System.Runtime.InteropServices.COMException)
        { ctx.Add(Name, Severity.Info, "Inventário de drivers indisponível", e.Message); }

        try
        {
            var start = new ProcessStartInfo("bcdedit.exe")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            start.ArgumentList.Add("/enum");
            start.ArgumentList.Add("{current}");
            using var process = Process.Start(start);
            if (process is null) return Task.CompletedTask;
            if (!process.WaitForExit(3000))
            {
                process.Kill();
                ctx.Add(Name, Severity.Info, "Consulta BCD excedeu tempo limite", "A leitura de bcdedit foi interrompida após 3 segundos.");
                return Task.CompletedTask;
            }
            string data = process.StandardOutput.ReadToEnd();
            foreach (string line in data.Split('\n'))
            {
                ct.ThrowIfCancellationRequested();
                string trimmed = line.Trim();
                if ((trimmed.Contains("testsigning", StringComparison.OrdinalIgnoreCase) ||
                     trimmed.Contains("nointegritychecks", StringComparison.OrdinalIgnoreCase)) &&
                    (trimmed.EndsWith("Yes", StringComparison.OrdinalIgnoreCase) ||
                     trimmed.EndsWith("Sim", StringComparison.OrdinalIgnoreCase)))
                    ctx.Add(Name, Severity.Medium, "Configuração de boot a revisar", trimmed);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or Win32Exception)
        { ctx.Add(Name, Severity.Info, "BCD indisponível", e.Message); }
        return Task.CompletedTask;
    }
}
