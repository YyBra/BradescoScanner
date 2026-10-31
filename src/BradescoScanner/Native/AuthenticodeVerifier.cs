using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace BradescoScanner.Native;

public static class AuthenticodeVerifier
{
    private static readonly Guid VerifyV2 = new("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FileInfo
    {
        public uint Size;
        [MarshalAs(UnmanagedType.LPWStr)] public string FilePath;
        public IntPtr File;
        public IntPtr KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint Size;
        public IntPtr PolicyCallbackData;
        public IntPtr SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public IntPtr FileInfo;
        public uint StateAction;
        public IntPtr StateData;
        public IntPtr UrlReference;
        public uint ProviderFlags;
        public uint UiContext;
        public IntPtr SignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, PreserveSig = true)]
    private static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref TrustData data);

    public static (bool Trusted, string Subject) Check(string path)
    {
        var file = new FileInfo
        {
            Size = (uint)Marshal.SizeOf<FileInfo>(),
            FilePath = path,
            File = IntPtr.Zero,
            KnownSubject = IntPtr.Zero
        };
        IntPtr pointer = Marshal.AllocHGlobal(Marshal.SizeOf<FileInfo>());
        try
        {
            Marshal.StructureToPtr(file, pointer, false);
            var trust = new TrustData
            {
                Size = (uint)Marshal.SizeOf<TrustData>(),
                UiChoice = 2, // WTD_UI_NONE
                RevocationChecks = 0,
                UnionChoice = 1, // WTD_CHOICE_FILE
                FileInfo = pointer,
                StateAction = 0, // WTD_STATEACTION_IGNORE
                ProviderFlags = 0x1000 // WTD_CACHE_ONLY_URL_RETRIEVAL: não buscar na rede
            };
            Guid action = VerifyV2;
            if (WinVerifyTrust(IntPtr.Zero, ref action, ref trust) != 0) return (false, "");
            string subject = "";
            try
            {
                using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
                subject = cert.Subject;
            }
            catch (System.Security.Cryptography.CryptographicException) { /* Pode ser assinatura de catálogo. */ }
            return (true, subject);
        }
        finally
        {
            Marshal.DestroyStructure<FileInfo>(pointer);
            Marshal.FreeHGlobal(pointer);
        }
    }

    public static bool IsExpectedPublisher(string path)
    {
        try
        {
            var (trusted, subject) = Check(path);
            return trusted && (subject.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) ||
                               subject.Contains("Discord", StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or
            System.Security.Cryptography.CryptographicException) { return false; }
    }
}
