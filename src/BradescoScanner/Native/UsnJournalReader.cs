using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace BradescoScanner.Native;

public sealed record UsnEntry(DateTimeOffset When, string Name, uint Reason, long Usn, uint Attributes);

public static class UsnJournalReader
{
    private const uint GenericRead = 0x80000000;
    private const uint ShareReadWrite = 3;
    private const uint OpenExisting = 3;
    private const uint QueryJournal = 0x000900F4;
    private const uint ReadJournal = 0x000900BB;

    [StructLayout(LayoutKind.Sequential)]
    private struct UsnJournalData
    {
        public ulong JournalId;
        public long FirstUsn, NextUsn, LowestValidUsn, MaxUsn;
        public ulong MaximumSize, AllocationDelta;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ReadData
    {
        public long StartUsn;
        public uint ReasonMask;
        public uint ReturnOnlyOnClose;
        public ulong Timeout;
        public ulong BytesToWaitFor;
        public ulong JournalId;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string fileName, uint desiredAccess,
        uint shareMode, IntPtr securityAttributes, uint creationDisposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", EntryPoint = "DeviceIoControl", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryIo(SafeFileHandle handle, uint control, IntPtr input,
        uint inputSize, out UsnJournalData output, uint outputSize, out uint bytes, IntPtr overlapped);

    [DllImport("kernel32.dll", EntryPoint = "DeviceIoControl", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadIo(SafeFileHandle handle, uint control, ref ReadData input,
        uint inputSize, [Out] byte[] output, uint outputSize, out uint bytes, IntPtr overlapped);

    public static (ulong JournalId, long NextUsn, IReadOnlyList<UsnEntry> Entries) ReadRecent(
        char drive, DateTimeOffset since, CancellationToken cancellationToken, int maxBatches = 24)
    {
        using var handle = CreateFile($@"\\.\{char.ToUpperInvariant(drive)}:", GenericRead,
            ShareReadWrite, IntPtr.Zero, OpenExisting, 0, IntPtr.Zero);
        if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        if (!QueryIo(handle, QueryJournal, IntPtr.Zero, 0, out var meta,
                (uint)Marshal.SizeOf<UsnJournalData>(), out _, IntPtr.Zero))
            throw new Win32Exception(Marshal.GetLastWin32Error());

        var items = new List<UsnEntry>();
        // USN é uma posição lógica no journal. Começar perto do fim limita o custo.
        long start = Math.Max(meta.FirstUsn, meta.NextUsn - 48L * 1024 * 1024);
        var request = new ReadData
        {
            StartUsn = start, ReasonMask = 0xFFFFFFFF, ReturnOnlyOnClose = 0,
            Timeout = 0, BytesToWaitFor = 0, JournalId = meta.JournalId
        };
        var buffer = new byte[1024 * 1024];
        for (int batch = 0; batch < maxBatches; batch++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!ReadIo(handle, ReadJournal, ref request, (uint)Marshal.SizeOf<ReadData>(), buffer,
                    (uint)buffer.Length, out uint count, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if (count <= 8) break;

            long next = BinaryPrimitives.ReadInt64LittleEndian(buffer.AsSpan(0, 8));
            int offset = 8;
            while (offset + 60 <= count)
            {
                var span = buffer.AsSpan(offset);
                uint length = BinaryPrimitives.ReadUInt32LittleEndian(span);
                if (length < 60 || offset + length > count) break;
                ushort major = BinaryPrimitives.ReadUInt16LittleEndian(span[4..]);
                if (major is 2 or 3)
                {
                    int offsetUsn = major == 2 ? 24 : 40;
                    int offsetDate = major == 2 ? 32 : 48;
                    int offsetReason = major == 2 ? 40 : 56;
                    int offsetLength = major == 2 ? 56 : 72;
                    int offsetName = major == 2 ? 58 : 74;
                    if (length < (major == 2 ? 60u : 76u)) { offset += (int)length; continue; }
                    long usn = BinaryPrimitives.ReadInt64LittleEndian(span[offsetUsn..]);
                    long fileTime = BinaryPrimitives.ReadInt64LittleEndian(span[offsetDate..]);
                    uint reason = BinaryPrimitives.ReadUInt32LittleEndian(span[offsetReason..]);
                    uint attributes = BinaryPrimitives.ReadUInt32LittleEndian(span[(major == 2 ? 52 : 68)..]);
                    ushort nameBytes = BinaryPrimitives.ReadUInt16LittleEndian(span[offsetLength..]);
                    ushort nameOffset = BinaryPrimitives.ReadUInt16LittleEndian(span[offsetName..]);
                    if (nameOffset >= (major == 2 ? 60 : 76) && nameOffset + nameBytes <= length && fileTime > 0)
                    {
                        try
                        {
                            var when = new DateTimeOffset(DateTime.FromFileTimeUtc(fileTime));
                            if (when >= since)
                            {
                                string name = System.Text.Encoding.Unicode.GetString(span.Slice(nameOffset, nameBytes));
                                items.Add(new UsnEntry(when, name, reason, usn, attributes));
                            }
                        }
                        catch (ArgumentOutOfRangeException) { /* Registro inválido: ignora. */ }
                    }
                }
                offset += (int)length;
            }
            if (next <= request.StartUsn || next >= meta.NextUsn) break;
            request.StartUsn = next;
        }
        return (meta.JournalId, meta.NextUsn, items);
    }
}
