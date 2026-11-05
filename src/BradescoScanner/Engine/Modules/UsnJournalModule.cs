using BradescoScanner.Models;
using BradescoScanner.Native;

namespace BradescoScanner.Engine.Modules;

public sealed class UsnJournalModule : IScanModule
{
    private static readonly Dictionary<char, ulong> JournalIds = new();
    private static readonly object Lock = new();
    public string Name => "USN Journal";
    public bool FullOnly => true;

    public Task ScanAsync(ScanContext context, CancellationToken cancellationToken)
    {
        foreach (DriveInfo drive in DriveInfo.GetDrives())
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (drive.DriveType != DriveType.Fixed || !drive.IsReady ||
                !drive.DriveFormat.Equals("NTFS", StringComparison.OrdinalIgnoreCase)) continue;
            char letter = drive.Name[0];
            try
            {
                var result = UsnJournalReader.ReadRecent(letter, context.Since, cancellationToken);
                lock (Lock)
                {
                    if (JournalIds.TryGetValue(letter, out var oldId) && oldId != result.JournalId)
                        context.Add(Name, Severity.Medium, "Identificador do USN Journal mudou na sessão",
                            $"Volume {letter}: — anterior {oldId}, atual {result.JournalId}. Correlacionar com manutenção do NTFS.");
                    JournalIds[letter] = result.JournalId;
                }
                context.Add(Name, Severity.Info, "Metadados do journal",
                    $"Volume {letter}: JournalId={result.JournalId}; NextUsn={result.NextUsn}; entradas recentes processadas={result.Entries.Count}.");
                foreach (var entry in result.Entries)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    const uint deletion = 0x00000200;
                    const uint renameOld = 0x00001000;
                    const uint renameNew = 0x00002000;
                    const uint overwrite = 0x00000001;
                    const uint truncate = 0x00000004;
                    const uint basicInfo = 0x00008000;
                    const uint directoryAttribute = 0x00000010;
                    if ((entry.Reason & (deletion | renameOld | renameNew | overwrite | truncate | basicInfo)) == 0) continue;
                    if ((entry.Attributes & directoryAttribute) != 0)
                    {
                        if ((entry.Reason & (renameOld | renameNew)) != 0)
                            context.Add(Name, Severity.Medium, "Pasta renomeada no NTFS (revisar)",
                                $"{entry.When:O}; nome={entry.Name}; reason=0x{entry.Reason:X8}; USN={entry.Usn}. " +
                                "Registro de renomeação sem reconstrução do caminho completo; não prova ocultação.");
                        else if ((entry.Reason & (deletion | basicInfo)) != 0)
                            context.Add(Name, Severity.Info, "Metadados de pasta modificados",
                                $"{entry.When:O}; pasta={entry.Name}; reason=0x{entry.Reason:X8}; USN={entry.Usn}.");
                        continue;
                    }
                    string extension = Path.GetExtension(entry.Name).ToLowerInvariant();
                    if (extension is not (".pf" or ".exe" or ".dll" or ".log")) continue;
                    context.Add(Name, Severity.Medium, "Alteração relevante no journal",
                        $"{entry.When:O} | {entry.Name} | USN={entry.Usn} | Reason=0x{entry.Reason:X8}. " +
                        "O journal contém apenas o nome neste relatório; não confirma caminho ou intenção.");
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
            {
                context.Add(Name, Severity.Info, "Journal indisponível",
                    $"Volume {letter}: {e.Message}. Requer NTFS e direitos adequados.");
            }
        }
        return Task.CompletedTask;
    }
}
