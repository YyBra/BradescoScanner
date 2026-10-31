using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace BradescoScanner.Native;

public sealed record MemoryMatch(string Pattern, ulong Address, bool Wide);

public static class ProcessMemoryReader
{
    private const uint ProcessVmRead = 0x0010;
    private const uint ProcessQueryInformation = 0x0400;
    private const uint MemCommit = 0x1000;
    private const uint PageNoAccess = 0x01;
    private const uint PageGuard = 0x100;
    private const uint MemPrivate = 0x20000;

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryInfo
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public nuint RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inheritHandle, int processId);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nuint VirtualQueryEx(SafeProcessHandle handle, IntPtr address,
        out MemoryInfo info, nuint infoSize);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadProcessMemory(SafeProcessHandle handle, IntPtr address,
        [Out] byte[] buffer, nuint size, out nuint bytesRead);

    public static (IReadOnlyList<MemoryMatch> Matches, int PrivateExecutableRegions, long BytesRead) Scan(
        int processId, IEnumerable<string> keywords, CancellationToken ct, long maxBytes = 64L * 1024 * 1024)
    {
        using var handle = OpenProcess(ProcessVmRead | ProcessQueryInformation, false, processId);
        if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        var patterns = keywords.SelectMany(s => new[]
        {
            (Name: s, Bytes: System.Text.Encoding.UTF8.GetBytes(s), Wide: false),
            (Name: s, Bytes: System.Text.Encoding.Unicode.GetBytes(s), Wide: true)
        }).ToArray();
        var matches = new List<MemoryMatch>();
        int privateExecutable = 0;
        long total = 0;
        ulong address = 0;
        var chunk = new byte[4 * 1024 * 1024 + 512];
        int overlap = patterns.Max(p => p.Bytes.Length) - 1;
        int regions = 0;

        while (address < 0x00007FFFFFFF0000UL && total < maxBytes && regions++ < 20000)
        {
            ct.ThrowIfCancellationRequested();
            if (VirtualQueryEx(handle, unchecked((IntPtr)(long)address), out var info,
                    (nuint)Marshal.SizeOf<MemoryInfo>()) == 0) break;
            ulong start = (ulong)info.BaseAddress.ToInt64();
            ulong length = (ulong)info.RegionSize;
            ulong next = start + length;
            if (next <= address) break;
            address = next;

            bool accessible = info.State == MemCommit && (info.Protect & (PageNoAccess | PageGuard)) == 0;
            if (!accessible) continue;
            if (info.Type == MemPrivate && (info.Protect & 0xF0) != 0) privateExecutable++;

            for (ulong offset = 0; offset < length && total < maxBytes;)
            {
                ct.ThrowIfCancellationRequested();
                int wanted = (int)Math.Min((ulong)(chunk.Length - 512),
                    Math.Min(length - offset, (ulong)(maxBytes - total)));
                if (wanted == 0) break;
                if (!ReadProcessMemory(handle, unchecked((IntPtr)(long)(start + offset)), chunk,
                        (nuint)wanted, out var read) || read == 0)
                {
                    // Não tentar regiões inacessíveis indefinidamente.
                    offset += (ulong)wanted;
                    continue;
                }
                int n = (int)read;
                // Blocos se sobrepõem para localizar strings que cruzam seus limites.
                foreach (var pattern in patterns)
                {
                    int found = 0;
                    while ((found = BoyerMooreHorspool(chunk.AsSpan(0, n), pattern.Bytes, found)) >= 0)
                    {
                        if (matches.Count < 128 && !matches.Any(m => m.Pattern == pattern.Name && m.Wide == pattern.Wide))
                            matches.Add(new MemoryMatch(pattern.Name, start + offset + (ulong)found, pattern.Wide));
                        found += pattern.Bytes.Length;
                    }
                }
                total += n;
                offset += (ulong)Math.Max(1, wanted - (offset + (ulong)wanted < length ? overlap : 0));
            }
        }
        return (matches, privateExecutable, total);
    }

    // Boyer–Moore–Horspool, com comparação sem diferenciação de maiúsculas ASCII.
    private static int BoyerMooreHorspool(ReadOnlySpan<byte> data, ReadOnlySpan<byte> pattern, int from)
    {
        int m = pattern.Length;
        if (m == 0 || from + m > data.Length) return -1;
        Span<int> shifts = stackalloc int[256];
        shifts.Fill(m);
        for (int i = 0; i < m - 1; i++)
            shifts[Lower(pattern[i])] = m - 1 - i;
        int pos = from;
        while (pos <= data.Length - m)
        {
            int j = m - 1;
            while (j >= 0 && Lower(data[pos + j]) == Lower(pattern[j])) j--;
            if (j < 0) return pos;
            pos += shifts[Lower(data[pos + m - 1])];
        }
        return -1;
    }

    private static byte Lower(byte c) => c is >= 65 and <= 90 ? (byte)(c + 32) : c;
}
