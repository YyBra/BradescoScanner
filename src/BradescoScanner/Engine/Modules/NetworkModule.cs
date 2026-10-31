using System.Management;
using Microsoft.Win32;
using BradescoScanner.Models;

namespace BradescoScanner.Engine.Modules;

public sealed class NetworkModule : IScanModule
{
    public string Name => "Rede e persistência";
    public bool FullOnly => true;

    public Task ScanAsync(ScanContext ctx, CancellationToken ct)
    {
        CheckHosts(ctx, ct);
        CheckProxy(ctx);
        CheckDefender(ctx);
        CheckFirewall(ctx, ct);
        CheckWmi(ctx, ct);
        return Task.CompletedTask;
    }

    private void CheckHosts(ScanContext ctx, CancellationToken ct)
    {
        string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
            @"drivers\etc\hosts");
        try
        {
            foreach (string line in File.ReadLines(path))
            {
                ct.ThrowIfCancellationRequested();
                var trimmed = line.Trim();
                if (trimmed.Length == 0 || trimmed.StartsWith('#')) continue;
                string[] fields = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length < 2 || fields[0] is not ("0.0.0.0" or "127.0.0.1" or "::1")) continue;
                string domain = string.Join(' ', fields.Skip(1));
                if (Indicators.ContainsAny(domain, ["roblox", "discord", "microsoft", "github"], out var hit))
                    ctx.Add(Name, Severity.Medium, "Hosts: possível bloqueio relevante",
                        $"Domínio contém {hit}: {trimmed}", path);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        { ctx.Add(Name, Severity.Info, "Hosts inacessível", e.Message); }
    }

    private void CheckProxy(ScanContext ctx)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            if (key is null) return;
            string? pac = key.GetValue("AutoConfigURL") as string;
            string? server = key.GetValue("ProxyServer") as string;
            bool enabled = Convert.ToInt32(key.GetValue("ProxyEnable") ?? 0) != 0;
            if (!string.IsNullOrWhiteSpace(pac))
                ctx.Add(Name, Severity.Info, "Proxy PAC configurado", pac);
            if (enabled && !string.IsNullOrWhiteSpace(server))
                ctx.Add(Name, Severity.Info, "Proxy manual configurado", server);
        }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException)
        { ctx.Add(Name, Severity.Info, "Proxy inacessível", e.Message); }
    }

    private void CheckDefender(ScanContext ctx)
    {
        try
        {
            using var root = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Exclusions");
            if (root is null) return;
            foreach (string group in root.GetSubKeyNames())
            {
                using var key = root.OpenSubKey(group);
                if (key is null) continue;
                foreach (string entry in key.GetValueNames().Take(100))
                    ctx.Add(Name, Severity.Info, "Exclusão do Defender (revisão manual)",
                        $"Grupo={group}; exclusão={entry}. Exceções podem ser legítimas.");
            }
        }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        { ctx.Add(Name, Severity.Info, "Exclusões do Defender indisponíveis", e.Message); }
    }

    private void CheckFirewall(ScanContext ctx, CancellationToken ct)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules");
            if (key is null) return;
            int total = 0, blocked = 0;
            foreach (string valueName in key.GetValueNames())
            {
                ct.ThrowIfCancellationRequested();
                total++;
                if (key.GetValue(valueName) is not string value ||
                    !value.Contains("Action=Block", StringComparison.OrdinalIgnoreCase)) continue;
                blocked++;
                if (Indicators.ContainsAny(value, ["roblox", "discord", "bloxstrap"], out var hit))
                    ctx.Add(Name, Severity.Medium, "Regra de bloqueio no Firewall",
                        $"Termo={hit}; regra={valueName}; dados={value[..Math.Min(350, value.Length)]}");
            }
            ctx.Add(Name, Severity.Info, "Inventário de regras do Firewall",
                $"{total} regras; {blocked} com Action=Block (inclui configurações legítimas).");
        }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        { ctx.Add(Name, Severity.Info, "Regras do Firewall indisponíveis", e.Message); }
    }

    private void CheckWmi(ScanContext ctx, CancellationToken ct)
    {
        try
        {
            using var scope = new ManagementObjectSearcher(@"root\subscription",
                "SELECT Name, CommandLineTemplate FROM CommandLineEventConsumer");
            using var consumers = scope.Get();
            foreach (ManagementObject item in consumers)
            {
                ct.ThrowIfCancellationRequested();
                using (item)
                    ctx.Add(Name, Severity.Medium, "WMI CommandLineEventConsumer configurado",
                        $"Nome={item["Name"]}; comando={item["CommandLineTemplate"]}. " +
                        "Persistência WMI exige análise contextual.");
            }
        }
        catch (Exception e) when (e is ManagementException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException)
        { ctx.Add(Name, Severity.Info, "WMI subscription inacessível", e.Message); }
    }
}
