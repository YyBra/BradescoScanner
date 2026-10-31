using Microsoft.Win32;
using BradescoScanner.Models;

namespace BradescoScanner.Engine.Modules;

public sealed class ArtifactModule : IScanModule
{
    public string Name => "Rastros de execução";
    public bool FullOnly => false;

    public Task ScanAsync(ScanContext context, CancellationToken ct)
    {
        ReadBam(context, ct);
        ReadUserAssist(context, ct);
        ReadPrefetch(context, ct);
        ReadMuiCache(context, ct);
        ReadCompatibilityAssistant(context, ct);
        return Task.CompletedTask;
    }

    private void ReadBam(ScanContext ctx, CancellationToken ct)
    {
        foreach (string path in new[]
        {
            @"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
            @"SYSTEM\CurrentControlSet\Services\bam\UserSettings"
        })
        {
            try
            {
                using var root = Registry.LocalMachine.OpenSubKey(path);
                if (root is null) continue;
                long count = 0;
                foreach (string sid in root.GetSubKeyNames())
                {
                    ct.ThrowIfCancellationRequested();
                    using var key = root.OpenSubKey(sid);
                    if (key is null) continue;
                    foreach (string value in key.GetValueNames())
                    {
                        ct.ThrowIfCancellationRequested();
                        count++;
                        if (!Indicators.ContainsAny(value, Indicators.Executors.Concat(Indicators.Macros), out var term)) continue;
                        string when = "desconhecido";
                        if (key.GetValue(value) is byte[] data && data.Length >= 8)
                        {
                            try { when = DateTime.FromFileTimeUtc(BitConverter.ToInt64(data, 0)).ToString("O"); }
                            catch (ArgumentOutOfRangeException) { }
                        }
                        ctx.Add(Name, Severity.Medium, "BAM: execução a revisar",
                            $"Indicador={term}; última execução (se disponível)={when}; entrada={value}");
                    }
                }
                ctx.Add(Name, Severity.Info, "BAM consultado", $"{count} entradas no hive {path}.");
                return;
            }
            catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException)
            { ctx.Add(Name, Severity.Info, "BAM inacessível", e.Message); }
        }
        ctx.Add(Name, Severity.Info, "BAM ausente", "Nenhuma das chaves conhecidas foi encontrada.");
    }

    private void ReadUserAssist(ScanContext ctx, CancellationToken ct)
    {
        try
        {
            using var root = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist");
            if (root is null) return;
            int total = 0;
            foreach (string guid in root.GetSubKeyNames())
            {
                ct.ThrowIfCancellationRequested();
                using var countKey = root.OpenSubKey(guid + @"\Count");
                if (countKey is null) continue;
                foreach (string encodedName in countKey.GetValueNames())
                {
                    ct.ThrowIfCancellationRequested();
                    total++;
                    string decoded = Rot13(encodedName);
                    if (!Indicators.ContainsAny(decoded, Indicators.Executors.Concat(Indicators.Macros), out var match)) continue;
                    string when = "indisponível";
                    if (countKey.GetValue(encodedName) is byte[] bytes && bytes.Length >= 68)
                    {
                        try { when = DateTime.FromFileTimeUtc(BitConverter.ToInt64(bytes, 60)).ToString("O"); }
                        catch (ArgumentOutOfRangeException) { }
                    }
                    ctx.Add(Name, Severity.Medium, "UserAssist: entrada a revisar",
                        $"Termo={match}; UTC={when}; caminho={decoded}");
                }
            }
            ctx.Add(Name, Severity.Info, "UserAssist consultado", $"{total} entradas registradas para o usuário atual.");
        }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        { ctx.Add(Name, Severity.Info, "UserAssist inacessível", e.Message); }
    }

    private void ReadPrefetch(ScanContext ctx, CancellationToken ct)
    {
        string folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
        try
        {
            using var config = Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters");
            if (config?.GetValue("EnablePrefetcher") is int mode && mode == 0)
                ctx.Add(Name, Severity.Medium, "Prefetch desativado por configuração",
                    "EnablePrefetcher=0. Pode resultar de manutenção, imagem do Windows ou otimização; não confirma ocultação.");
        }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException)
        { ctx.Add(Name, Severity.Info, "Configuração Prefetch inacessível", e.Message); }
        try
        {
            if (!Directory.Exists(folder))
            {
                ctx.Add(Name, Severity.Info, "Prefetch não encontrado", folder);
                return;
            }
            int total = 0;
            foreach (string file in Directory.EnumerateFiles(folder, "*.pf"))
            {
                ct.ThrowIfCancellationRequested();
                total++;
                ctx.FileInspected();
                if (!Indicators.ContainsAny(Path.GetFileName(file), Indicators.Executors.Concat(Indicators.Macros), out var term)) continue;
                var info = new FileInfo(file);
                ctx.Add(Name, Severity.Medium, "Prefetch: nome a revisar",
                    $"Termo={term}; Última modificação do .pf={info.LastWriteTimeUtc:O} (não é necessariamente a última execução).",
                    file);
            }
            ctx.Add(Name, Severity.Info, "Prefetch enumerado", $"{total} arquivos .pf encontrados.");
        }
        catch (Exception e) when (e is UnauthorizedAccessException or IOException)
        { ctx.Add(Name, Severity.Info, "Prefetch inacessível", $"{folder}: {e.Message}"); }
    }

    private void ReadMuiCache(ScanContext ctx, CancellationToken ct)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache");
            if (key is null) return;
            int total = 0;
            foreach (string name in key.GetValueNames())
            {
                ct.ThrowIfCancellationRequested();
                total++;
                if (Indicators.ContainsAny(name, Indicators.Executors.Concat(Indicators.Macros), out var term))
                    ctx.Add(Name, Severity.Medium, "MuiCache: referência a revisar", $"Termo={term}; entrada={name}");
            }
            ctx.Add(Name, Severity.Info, "MuiCache consultado", $"{total} valores enumerados.");
        }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        { ctx.Add(Name, Severity.Info, "MuiCache indisponível", e.Message); }
    }

    private static string Rot13(string text) => new(text.Select(c =>
        c is >= 'A' and <= 'Z' ? (char)('A' + (c - 'A' + 13) % 26) :
        c is >= 'a' and <= 'z' ? (char)('a' + (c - 'a' + 13) % 26) : c).ToArray());

    private void ReadCompatibilityAssistant(ScanContext ctx, CancellationToken ct)
    {
        const string prefix = @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant";
        foreach (string subPath in new[] { "Store", "Persisted" })
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(prefix + @"\" + subPath);
                if (key is null) continue;
                int total = 0;
                foreach (string entry in key.GetValueNames())
                {
                    ct.ThrowIfCancellationRequested();
                    total++;
                    if (Indicators.ContainsAny(entry, Indicators.Executors.Concat(Indicators.Macros), out var term))
                        ctx.Add(Name, Severity.Medium, "PCA: referência a executável a revisar",
                            $"Chave={subPath}; termo={term}; registro={entry}. PCA não fornece aqui execução/hora confirmada.");
                }
                ctx.Add(Name, Severity.Info, "PCA Compatibility Assistant consultado",
                    $"Chave={subPath}; {total} valores enumerados.");
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            { ctx.Add(Name, Severity.Info, "PCA inacessível", e.Message); }
        }
    }
}
