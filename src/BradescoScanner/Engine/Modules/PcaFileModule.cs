using System.Text;
using System.Globalization;
using BradescoScanner.Models;

namespace BradescoScanner.Engine.Modules;

/// <summary>Leitura limitada dos arquivos PCA presentes em builds compatíveis do Windows 11.</summary>
public sealed class PcaFileModule : IScanModule
{
    public string Name => "PCA: arquivos de execução";
    public bool FullOnly => false;

    public Task ScanAsync(ScanContext ctx, CancellationToken ct)
    {
        string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "appcompat", "pca");
        foreach (string name in new[] { "PcaAppLaunchDic.txt", "PcaGeneralDb0.txt", "PcaGeneralDb1.txt" })
        {
            ct.ThrowIfCancellationRequested();
            string path = Path.Combine(directory, name);
            if (!File.Exists(path)) continue;
            int scanned = 0, relevant = 0, recent = 0;
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete, 8192, FileOptions.SequentialScan);
                using var reader = new StreamReader(fs, detectEncodingFromByteOrderMarks: true);
                while (!reader.EndOfStream && scanned < 150000)
                {
                    ct.ThrowIfCancellationRequested();
                    string? line = reader.ReadLine();
                    if (line is null) break;
                    scanned++;
                    if (line.Length > 4096) continue;
                    string[] fields = line.Split('|');
                    string exe = name == "PcaAppLaunchDic.txt" ? fields[0].Trim() :
                        fields.Length > 2 ? fields[2].Trim() : "";
                    string clock = name == "PcaAppLaunchDic.txt" && fields.Length > 1 ? fields[1] :
                        fields.Length > 0 ? fields[0] : "";
                    bool dateValid = DateTime.TryParse(clock, CultureInfo.InvariantCulture,
                        DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var utc);
                    if (dateValid && utc >= ctx.Since.UtcDateTime) recent++;
                    if (!Indicators.ContainsAny(exe, Indicators.Executors.Concat(Indicators.Macros), out string term))
                        continue;
                    relevant++;
                    ctx.Add(Name, Severity.Medium, "PCA: referência de execução a revisar",
                        $"Arquivo={name}; termo={term}; registro UTC={(dateValid ? utc.ToString("O") : clock)}; " +
                        "a presença do registro não identifica o responsável nem comprova infração.", exe);
                }
                ctx.Add(Name, Severity.Info, "PCA: fonte consultada",
                    $"{name}; linhas={scanned}; dentro da janela de 24h={recent}; indicadores={relevant}. " +
                    "Arquivos PCA podem estar ausentes dependendo da versão e configuração do Windows.");
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or DecoderFallbackException)
            { ctx.Add(Name, Severity.Info, "PCA indisponível", $"{name}: {e.Message}"); }
        }
        return Task.CompletedTask;
    }
}
