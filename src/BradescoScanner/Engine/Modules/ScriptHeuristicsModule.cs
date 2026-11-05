using System.Text;
using BradescoScanner.Models;

namespace BradescoScanner.Engine.Modules;

/// <summary>Triagem não executável, por padrões combinados em scripts locais.</summary>
public sealed class ScriptHeuristicsModule : IScanModule
{
    public string Name => "Scripts e ofuscação";
    public bool FullOnly => true;

    private static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase)
    { ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".py", ".lua" };
    private static readonly string[] Patterns =
    {
        "FromBase64String", "-EncodedCommand", "Invoke-Expression", "IEX(", "DownloadString",
        "WebClient", "VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread",
        "Add-Type", "Reflection.Assembly", "Xor "
    };

    public Task ScanAsync(ScanContext ctx, CancellationToken ct)
    {
        string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string[] roots = { Path.Combine(profile, "Downloads"),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Path.GetTempPath() };
        int files = 0, flagged = 0;
        foreach (string folder in roots.Where(Directory.Exists))
        {
            var pending = new Stack<string>();
            pending.Push(folder);
            while (pending.Count > 0 && files < 5000)
            {
                ct.ThrowIfCancellationRequested();
                string dir = pending.Pop();
                try
                {
                    foreach (string file in Directory.EnumerateFiles(dir))
                    {
                        ct.ThrowIfCancellationRequested();
                        if (!Extensions.Contains(Path.GetExtension(file))) continue;
                        files++;
                        var info = new FileInfo(file);
                        if (info.Length > 2 * 1024 * 1024 || info.Length < 8) continue;
                        using var stream = new FileStream(file, FileMode.Open, FileAccess.Read,
                            FileShare.ReadWrite | FileShare.Delete);
                        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
                        char[] buffer = new char[32768];
                        int n = reader.ReadBlock(buffer, 0, buffer.Length);
                        string content = new(buffer, 0, n);
                        string[] hits = Patterns.Where(p => content.Contains(p, StringComparison.OrdinalIgnoreCase))
                            .Take(10).ToArray();
                        if (hits.Length < 2) continue;
                        flagged++;
                        ctx.Add(Name, Severity.Medium, "Script com padrões combinados a revisar",
                            $"Padrões={string.Join(", ", hits)}; arquivo={info.Name}; tamanho={info.Length}. " +
                            "Heurística textual: ferramentas administrativas legítimas podem conter os mesmos comandos.",
                            file, true);
                    }
                    foreach (string child in Directory.EnumerateDirectories(dir))
                    {
                        if ((File.GetAttributes(child) & FileAttributes.ReparsePoint) == 0) pending.Push(child);
                    }
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            }
        }
        ctx.Add(Name, Severity.Info, "Triagem de scripts concluída",
            $"Scripts inspecionados={files}; alertas contextuais={flagged}; máximo=5000; sem executar scripts.");
        return Task.CompletedTask;
    }
}
