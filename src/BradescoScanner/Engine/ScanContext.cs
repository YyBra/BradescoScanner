using System.Collections.Concurrent;
using System.Security.Cryptography;
using BradescoScanner.Models;

namespace BradescoScanner.Engine;

public sealed class ScanContext
{
    private readonly ConcurrentQueue<Finding> _findings = new();
    private readonly IProgress<ScanProgress> _progress;
    private long _files;
    private long _events;

    public ScanContext(IProgress<ScanProgress> progress, bool deep, DateTimeOffset start)
    {
        _progress = progress;
        FullScan = deep;
        StartedAt = start;
        Since = DateTimeOffset.UtcNow.AddDays(-1);
    }

    public bool FullScan { get; }
    public DateTimeOffset StartedAt { get; }
    public DateTimeOffset Since { get; }
    public long FilesIndexed => Interlocked.Read(ref _files);
    public long EventsInspected => Interlocked.Read(ref _events);
    public Finding[] Findings => _findings.ToArray();

    public void FileInspected() => Interlocked.Increment(ref _files);
    public void EventInspected() => Interlocked.Increment(ref _events);
    public void Status(string module, string message) => _progress.Report(new ScanProgress(module, message));

    public void Add(string module, Severity level, string title, string evidence, string? path = null, bool hashFile = false)
    {
        string? digest = null;
        if (hashFile && path is not null)
        {
            try
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.SequentialScan);
                digest = Convert.ToHexString(SHA256.HashData(stream));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* File inaccessible: report remains valid. */ }
        }
        var finding = new Finding(DateTimeOffset.Now, module, level, title, evidence, path, digest);
        _findings.Enqueue(finding);
        _progress.Report(new ScanProgress(module, title, finding));
    }
}
