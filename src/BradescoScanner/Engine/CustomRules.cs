using System.Text.Json;
using BradescoScanner.Models;

namespace BradescoScanner.Engine;

/// <summary>Regras locais, determinísticas e sem execução de código externo.</summary>
public static class CustomRules
{
    private sealed record Rule(string Id, string Keyword);

    public static void Apply(ScanContext ctx, CancellationToken ct)
    {
        string config = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "BradescoScanner", "rules.json");
        if (!File.Exists(config)) return;
        try
        {
            var rules = JsonSerializer.Deserialize<List<Rule>>(File.ReadAllText(config),
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? [];
            var evidence = ctx.Findings.Where(f => f.Severity is Severity.Medium or Severity.High).ToArray();
            int active = 0, matches = 0;
            foreach (var rule in rules.Take(100))
            {
                ct.ThrowIfCancellationRequested();
                if (rule is null || string.IsNullOrWhiteSpace(rule.Id) ||
                    string.IsNullOrWhiteSpace(rule.Keyword) || rule.Keyword.Length is < 3 or > 128) continue;
                active++;
                var found = evidence.Where(f => string.Join(" ", f.Title, f.Evidence, f.Path ?? "")
                    .Contains(rule.Keyword, StringComparison.OrdinalIgnoreCase)).Take(8);
                foreach (Finding f in found)
                {
                    matches++;
                    ctx.Add("Regras locais", Severity.Medium, "Regra da comunidade: " + rule.Id[..Math.Min(rule.Id.Length, 60)],
                        $"Termo={rule.Keyword}; fonte={f.Module}; achado={f.Title}. " +
                        "Correspondência textual configurada pelo usuário; não representa prova automática.",
                        f.Path);
                }
            }
            ctx.Add("Regras locais", Severity.Info, "Regras customizadas aplicadas",
                $"{active} regras válidas; {matches} correspondências; arquivo={config}.");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            ctx.Add("Regras locais", Severity.Info, "Regras locais não carregadas",
                $"{config}: {e.Message}");
        }
    }
}
