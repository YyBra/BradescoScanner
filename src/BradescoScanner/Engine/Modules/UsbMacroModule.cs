using System.Management;
using Microsoft.Win32;
using BradescoScanner.Models;

namespace BradescoScanner.Engine.Modules;

public sealed class UsbMacroModule : IScanModule
{
    public string Name => "Macros e USB";
    public bool FullOnly => true;

    public Task ScanAsync(ScanContext ctx, CancellationToken ct)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\USBSTOR");
            if (key is null)
            {
                ctx.Add(Name, Severity.Info, "Histórico USBSTOR ausente", "Chave não encontrada.");
            }
            else
            {
                int count = 0;
                foreach (string device in key.GetSubKeyNames())
                {
                    ct.ThrowIfCancellationRequested();
                    using var sub = key.OpenSubKey(device);
                    if (sub is null) continue;
                    foreach (var serial in sub.GetSubKeyNames())
                    {
                        count++;
                        ctx.Add(Name, Severity.Info, "Dispositivo USBSTOR registrado",
                            $"Dispositivo={device}; instância={serial}. Presença no registro não confirma execução.");
                    }
                }
                ctx.Add(Name, Severity.Info, "Inventário USB concluído", $"{count} instâncias registradas.");
            }
        }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        { ctx.Add(Name, Severity.Info, "USBSTOR inacessível", e.Message); }

        try
        {
            using var search = new ManagementObjectSearcher("SELECT DeviceID, Name FROM Win32_DiskDrive WHERE InterfaceType='USB'");
            using var results = search.Get();
            foreach (ManagementObject drive in results)
            {
                ct.ThrowIfCancellationRequested();
                using (drive)
                    ctx.Add(Name, Severity.Info, "Disco USB conectado",
                        $"{drive["Name"]} | DeviceID={drive["DeviceID"]}");
            }
        }
        catch (Exception e) when (e is ManagementException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException)
        { ctx.Add(Name, Severity.Info, "Inventário WMI USB indisponível", e.Message); }
        return Task.CompletedTask;
    }
}
