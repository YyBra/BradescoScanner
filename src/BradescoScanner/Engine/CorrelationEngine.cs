using System.Text.RegularExpressions;
using BradescoScanner.Models;

namespace BradescoScanner.Engine;

/// <summary>
/// Cria relações auditáveis entre artefatos sem declarar autoria, causalidade ou culpa.
/// A fonte original nunca é substituída pela correlação.
/// </summary>
public static partial class CorrelationEngine
{
    [GeneratedRegex(@"(?i)(?<![a-z0-9_])([a-z0-9_.-]{3,90}\.(?:exe|dll|ahk))(?![a-z0-9_])",
        RegexOptions.CultureInvariant)]
    private static partial Regex ExecutableNames();

    public static void Analyze(ScanContext ctx, CancellationToken cancellationToken)
    {
        var observations = ctx.Findings
            .Where(f => f.Severity == Severity.Medium &&
                        (f.Module is "Rastros de execução" or "Arquivos e ofuscação" or "USN Journal"
                            or "Processos e memória" or "Macros e USB"))
            .ToArray();

        var grouped = new Dictionary<string, List<Finding>>(StringComparer.OrdinalIgnoreCase);
        foreach (var finding in observations)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string candidate = (finding.Path ?? "") + " " + finding.Evidence;
            foreach (Match match in ExecutableNames().Matches(candidate))
            {
                string filename = match.Groups[1].Value;
                if (!grouped.TryGetValue(filename, out var list))
                    grouped[filename] = list = [];
                if (!list.Contains(finding)) list.Add(finding);
            }
        }

        int correlated = 0;
        foreach (var entry in grouped.OrderBy(kv => kv.Key))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var sources = entry.Value.Select(f => f.Module).Distinct().OrderBy(s => s).ToArray();
            if (sources.Length < 2) continue;
            correlated++;
            string examples = string.Join(" | ", entry.Value.Take(3).Select(f => f.Title));
            ctx.Add("Correlações", Severity.Medium, "Arquivo citado em fontes independentes",
                $"Nome={entry.Key}; fontes={string.Join(", ", sources)}; " +
                $"referências={entry.Value.Count}; exemplos={examples}. " +
                "Mesmo nome em fontes distintas aumenta a relevância da revisão, " +
                "mas não prova identidade do arquivo, execução ou uso de cheat.");
        }
        ctx.Add("Correlações", Severity.Info, "Cruzamento de evidências concluído",
            $"{correlated} nomes recorrentes em duas ou mais fontes; correlação conservadora por nome.");
    }
}
