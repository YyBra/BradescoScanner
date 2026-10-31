namespace BradescoScanner.Engine;

public interface IScanModule
{
    string Name { get; }
    bool FullOnly { get; }
    Task ScanAsync(ScanContext context, CancellationToken cancellationToken);
}
