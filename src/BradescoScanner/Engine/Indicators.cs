namespace BradescoScanner.Engine;

public static class Indicators
{
    // Nomes isolados são apenas indicadores contextuais, não prova de trapaça.
    public static readonly string[] Executors =
    [
        "xeno", "synapse", "krnl", "fluxus", "oxygen_u", "solara", "jjsploit",
        "waveexecutor", "celery", "velocity", "dx9ware", "injector", "dllinject"
    ];

    public static readonly string[] Macros =
    [
        "autohotkey", "autoit", "tgmacro", "tinytask", "pulover", "op autoclicker",
        "gs autoclicker", "jitbit", "ahk2exe"
    ];

    public static readonly string[] MemoryPatterns =
    [
        "xeno", "synapse", "jjsploit", "solara", "ahk2exe", "DFIntSimTimestepMultiplierDebounceCount",
        "DFIntTargetTimeDelayFacctorTenths", "MaxMissedWorldStepsRemembered"
    ];

    public static bool ContainsAny(string text, IEnumerable<string> indicators, out string matched)
    {
        matched = indicators.FirstOrDefault(s => text.Contains(s, StringComparison.OrdinalIgnoreCase)) ?? "";
        return matched.Length > 0;
    }
}
