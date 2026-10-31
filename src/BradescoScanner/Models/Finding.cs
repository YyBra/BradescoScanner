namespace BradescoScanner.Models;

public enum Severity { Info, Clean, Medium, High }

public sealed record Finding(
    DateTimeOffset Timestamp,
    string Module,
    Severity Severity,
    string Title,
    string Evidence,
    string? Path = null,
    string? Sha256 = null)
{
    public string Level => Severity.ToString().ToUpperInvariant();
}

public sealed record ScanProgress(string Module, string Message, Finding? Finding = null,
    int? CompletedModules = null, int? TotalModules = null);

public sealed record ScanReport(
    string Application,
    DateTimeOffset StartedAt,
    DateTimeOffset FinishedAt,
    string Computer,
    string WindowsVersion,
    bool Complete,
    long FilesIndexed,
    long EventsInspected,
    int ChangesFromBaseline,
    IReadOnlyList<Finding> Findings);
