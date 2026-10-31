using BradescoScanner.Engine.Modules;
using BradescoScanner.Models;

namespace BradescoScanner.Engine;

public sealed class ScanEngine
{
    private readonly IScanModule[] _modules =
    [
        new ServicesAndEventsModule(),
        new ArtifactModule(),
        new FilesModule(),
        new FastFlagModule(),
        new MemoryModule(),
        new DriverModule(),
        new ExternalToolsModule(),
        new NetworkModule(),
        new UsbMacroModule(),
        new UsnJournalModule()
    ];

    public async Task<ScanReport> RunAsync(bool full, IProgress<ScanProgress> progress,
        ScanReport? baseline, CancellationToken cancellationToken)
    {
        var start = DateTimeOffset.Now;
        var context = new ScanContext(progress, full, start);
        using var concurrency = new SemaphoreSlim(full ? 3 : 2);
        var selected = _modules.Where(m => full || !m.FullOnly).ToArray();
        var tasks = selected.Select(async module =>
        {
            await concurrency.WaitAsync(cancellationToken);
            try
            {
                context.Status(module.Name, "Iniciando módulo");
                await Task.Run(() => module.ScanAsync(context, cancellationToken), cancellationToken);
                context.Status(module.Name, "Concluído");
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception e)
            {
                context.Add(module.Name, Severity.Info, "Módulo parcialmente indisponível",
                    $"{e.GetType().Name}: {e.Message}");
            }
            finally { concurrency.Release(); }
        });

        bool complete = true;
        try { await Task.WhenAll(tasks); }
        catch (OperationCanceledException) { complete = false; }
        var findings = context.Findings.OrderByDescending(f => f.Timestamp).ToArray();
        var baselineSet = baseline?.Findings.Select(Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        int changes = baselineSet is null ? 0 : findings.Count(f => !baselineSet.Contains(Key(f)));
        return new ScanReport("Bradesco Scanner PC — Final Edition", start, DateTimeOffset.Now,
            Environment.MachineName, Environment.OSVersion.VersionString, complete,
            context.FilesIndexed, context.EventsInspected, changes, findings);
    }

    private static string Key(Finding f) => $"{f.Module}|{f.Title}|{f.Path ?? f.Evidence}";
}
