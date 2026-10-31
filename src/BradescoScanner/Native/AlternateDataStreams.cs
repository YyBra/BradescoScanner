using System.Runtime.InteropServices;

namespace BradescoScanner.Native;

public sealed record AlternateStream(string Name, long Size);

/// <summary>Enumeração read-only de NTFS alternate data streams.</summary>
public static class AlternateDataStreams
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FindStreamData
    {
        public long StreamSize;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 296)]
        public string StreamName;
    }

    [DllImport("kernel32.dll", EntryPoint = "FindFirstStreamW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindFirstStream(string file, int infoLevel, out FindStreamData data, uint flags);

    [DllImport("kernel32.dll", EntryPoint = "FindNextStreamW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindNextStream(IntPtr findHandle, out FindStreamData data);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindClose(IntPtr findHandle);

    public static IReadOnlyList<AlternateStream> Enumerate(string path)
    {
        var result = new List<AlternateStream>();
        IntPtr handle = FindFirstStream(path, 0, out var first, 0);
        if (handle == new IntPtr(-1)) return result;
        try
        {
            Add(first);
            while (result.Count < 32 && FindNextStream(handle, out var data)) Add(data);
        }
        finally { FindClose(handle); }
        return result;

        void Add(FindStreamData info)
        {
            if (!string.IsNullOrWhiteSpace(info.StreamName) && info.StreamName != "::$DATA")
                result.Add(new AlternateStream(info.StreamName, info.StreamSize));
        }
    }

    public static string? ReadDownloadOrigin(string path)
    {
        try
        {
            string? zone = null;
            string? host = null;
            foreach (string line in File.ReadLines(path + ":Zone.Identifier").Take(60))
            {
                if (line.StartsWith("ZoneId=", StringComparison.OrdinalIgnoreCase)) zone = line[7..].Trim();
                if (line.StartsWith("HostUrl=", StringComparison.OrdinalIgnoreCase) &&
                    Uri.TryCreate(line[8..].Trim(), UriKind.Absolute, out var uri))
                    host = uri.Host;
            }
            if (zone is null && host is null) return null;
            return $"ZoneId={zone ?? "não informado"}; origem={(host ?? "não informada")}";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        { return null; }
    }
}
