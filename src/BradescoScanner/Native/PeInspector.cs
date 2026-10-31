using System.Reflection.PortableExecutable;

namespace BradescoScanner.Native;

public sealed record PeSectionSignal(string Section, double Entropy, int RawSize, bool KnownPackerName);

public static class PeInspector
{
    private static readonly string[] Packers =
        [".vmp", ".themida", ".enigma", ".packed", "upx", "aspack"];

    public static IReadOnlyList<PeSectionSignal> Analyze(string path)
    {
        var output = new List<PeSectionSignal>();
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.SequentialScan);
        using var pe = new PEReader(stream, PEStreamOptions.LeaveOpen);
        if (pe.PEHeaders.PEHeader is null) return output;
        foreach (var section in pe.PEHeaders.SectionHeaders.Take(96))
        {
            if (section.PointerToRawData < 0 || section.SizeOfRawData < 4 ||
                (long)section.PointerToRawData + section.SizeOfRawData > stream.Length) continue;
            int sample = Math.Min(65536, section.SizeOfRawData);
            var buffer = new byte[sample];
            stream.Position = section.PointerToRawData;
            int read = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            double entropy = Entropy(buffer.AsSpan(0, read));
            bool packer = Packers.Any(x => section.Name.Contains(x, StringComparison.OrdinalIgnoreCase));
            if (packer || (entropy >= 7.6 && read >= 4096))
                output.Add(new PeSectionSignal(section.Name, entropy, section.SizeOfRawData, packer));
        }
        return output;
    }

    private static double Entropy(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 0) return 0;
        Span<int> count = stackalloc int[256];
        count.Clear();
        foreach (byte b in bytes) count[b]++;
        double h = 0;
        foreach (int n in count)
        {
            if (n == 0) continue;
            double p = (double)n / bytes.Length;
            h -= p * Math.Log2(p);
        }
        return h;
    }
}
