using BradescoScanner.Models;

namespace BradescoScanner.Engine.Modules;

public sealed class FilesModule : IScanModule
{
    public string Name => "Arquivos e ofuscação";
    public bool FullOnly => false;
    private static readonly HashSet<string> Disguised = new(StringComparer.OrdinalIgnoreCase)
    { ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".txt", ".pdf", ".mp3", ".mp4", ".doc", ".docx", ".json", ".log", ".dat", ".tmp" };
    private static readonly HashSet<string> Binaries = new(StringComparer.OrdinalIgnoreCase) { ".exe", ".dll", ".sys" };
    private static readonly string[] PackerNames = [".vmp0", ".vmp1", ".themida", "upx0", ".enigma", ".packed"];

    public Task ScanAsync(ScanContext ctx, CancellationToken ct)
    {
        string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var folders = new List<string>
        {
            Path.Combine(profile, "Downloads"),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Path.GetTempPath(),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Roblox")
        };
        if (ctx.FullScan)
        {
            folders.Add(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
            folders.Add(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
        }
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int limit = ctx.FullScan ? 40000 : 8000;
        int inspected = 0;
        foreach (string folder in folders.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(folder) || !Directory.Exists(folder)) continue;
            ctx.Status(Name, $"Indexando {folder}");
            foreach (string path in EnumerateSafe(folder, ct))
            {
                ct.ThrowIfCancellationRequested();
                if (inspected >= limit) break;
                if (!seen.Add(path)) continue;
                inspected++;
                ctx.FileInspected();
                if (inspected % 750 == 0) ctx.Status(Name, $"{inspected:N0} arquivos examinados...");
                Inspect(ctx, path);
            }
            if (inspected >= limit) break;
        }
        ctx.Add(Name, Severity.Info, "Busca de arquivos concluída",
            $"Itens indexados={inspected}; limite configurado={limit}. Busca baseada em pastas, não em todos os volumes.");
        return Task.CompletedTask;
    }

    private static IEnumerable<string> EnumerateSafe(string root, CancellationToken ct)
    {
        var stack = new Stack<string>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            string dir = stack.Pop();
            string[] files, directories;
            try
            {
                files = Directory.GetFiles(dir);
                directories = Directory.GetDirectories(dir);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { continue; }
            foreach (string file in files) yield return file;
            foreach (string sub in directories)
            {
                try
                {
                    if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) == 0) stack.Push(sub);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            }
        }
    }

    private static void Inspect(ScanContext ctx, string path)
    {
        string name = Path.GetFileName(path);
        string ext = Path.GetExtension(name);
        try
        {
            var info = new FileInfo(path);
            if (name.IndexOfAny(['\u202e', '\u202d', '\u2066', '\u2067', '\u2068']) >= 0)
                ctx.Add("Arquivos e ofuscação", Severity.Medium, "Marcador Unicode bidirecional em nome",
                    "Nome contém caractere de controle de direção: " + name, path);
            if (info.CreationTimeUtc > DateTime.UtcNow.AddMinutes(10) ||
                info.LastWriteTimeUtc > DateTime.UtcNow.AddMinutes(10))
                ctx.Add("Arquivos e ofuscação", Severity.Medium, "Timestamp no futuro",
                    $"Criado={info.CreationTimeUtc:O}; modificado={info.LastWriteTimeUtc:O}.", path);
            if (info.Length < 2 || info.Length > 1024L * 1024 * 1024) return;

            bool nameHit = Indicators.ContainsAny(name, Indicators.Executors.Concat(Indicators.Macros), out string hit);
            bool checkBytes = Disguised.Contains(ext) || (ctx.FullScan && Binaries.Contains(ext)) || nameHit;
            if (!checkBytes) return;
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.SequentialScan);
            var bytes = new byte[(int)Math.Min(128 * 1024, stream.Length)];
            int read = stream.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false);
            bool mz = read >= 2 && bytes[0] == 0x4D && bytes[1] == 0x5A;
            bool zip = read >= 4 && bytes[0] == 0x50 && bytes[1] == 0x4B && bytes[2] == 3 && bytes[3] == 4;
            bool extensionMismatch = Disguised.Contains(ext) &&
                (mz || (zip && !ext.Equals(".docx", StringComparison.OrdinalIgnoreCase)));
            if (extensionMismatch)
                ctx.Add("Arquivos e ofuscação", Severity.Medium, "Assinatura incompatível com extensão",
                    $"Arquivo {name} começa com {(mz ? "MZ/PE" : "PK/ZIP")}. " +
                    "Correlacione conteúdo, extensão real e procedência.",
                    path, true);
            double entropy = ctx.FullScan && Binaries.Contains(ext) ? Entropy(bytes.AsSpan(0, read)) : 0;
            bool highEntropy = ctx.FullScan && entropy >= 7.2;
            bool expectedPublisher = Binaries.Contains(ext) && (nameHit || highEntropy) &&
                BradescoScanner.Native.AuthenticodeVerifier.IsExpectedPublisher(path);
            if (nameHit && !expectedPublisher)
                ctx.Add("Arquivos e ofuscação", Severity.Medium, "Nome de arquivo a revisar",
                    $"Termo={hit}; arquivo={name}. Nome não confirma conteúdo nem execução.", path, true);
            if (ctx.FullScan && Binaries.Contains(ext) && !expectedPublisher)
            {
                if (highEntropy)
                    ctx.Add("Arquivos e ofuscação", Severity.Medium, "Amostra de alta entropia",
                        $"Entropia da amostra de {read:N0} bytes = {entropy:F3}/8. " +
                        "Compressão e criptografia legítimas também elevam a entropia.", path, true);
                if (Indicators.ContainsAny(name, PackerNames, out var marker))
                    ctx.Add("Arquivos e ofuscação", Severity.Medium, "Nome sugere empacotador",
                        $"Marcador={marker} em {name}; necessária análise do PE.", path, true);
                if (nameHit || highEntropy)
                {
                    try
                    {
                        foreach (var signal in BradescoScanner.Native.PeInspector.Analyze(path).Take(12))
                            ctx.Add("Arquivos e ofuscação", Severity.Medium, "Seção PE exige revisão",
                                $"Seção={signal.Section}; entropia={signal.Entropy:F2}/8; " +
                                $"tamanho={signal.RawSize:N0}; nome de packer={signal.KnownPackerName}. " +
                                "Entropia elevada isoladamente não confirma crypter.", path);
                    }
                    catch (Exception e) when (e is IOException or BadImageFormatException or ArgumentException)
                    { /* Nem todo arquivo com extensão binária é um PE válido. */ }
                }
            }
            if (nameHit || extensionMismatch || highEntropy)
            {
                foreach (var streamInfo in BradescoScanner.Native.AlternateDataStreams.Enumerate(path))
                {
                    if (streamInfo.Name.Equals(":Zone.Identifier:$DATA", StringComparison.OrdinalIgnoreCase))
                    {
                        string? origin = BradescoScanner.Native.AlternateDataStreams.ReadDownloadOrigin(path);
                        if (origin is not null)
                            ctx.Add("Arquivos e ofuscação", Severity.Info, "Origem de download preservada",
                                $"{name}; {origin} (Zone.Identifier).", path);
                    }
                    else
                        ctx.Add("Arquivos e ofuscação", Severity.Medium, "Fluxo NTFS alternativo encontrado",
                            $"{name}; ADS={streamInfo.Name}; bytes={streamInfo.Size:N0}. " +
                            "ADS pode ter uso legítimo; verifique o conteúdo manualmente.", path);
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException) { /* Arquivo em uso ou inacessível. */ }
    }

    public static double Entropy(ReadOnlySpan<byte> input)
    {
        if (input.IsEmpty) return 0;
        Span<int> histogram = stackalloc int[256];
        histogram.Clear();
        foreach (byte b in input) histogram[b]++;
        double entropy = 0;
        foreach (int count in histogram)
        {
            if (count == 0) continue;
            double p = (double)count / input.Length;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }
}
