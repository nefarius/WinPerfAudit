using System.Runtime.InteropServices;

namespace WinPerfAudit.Native;

internal static partial class NtDll
{
    public const int SystemPoolTagInformation = 22;
    public const int SystemVerifierInformation = 51;
    public const int STATUS_INFO_LENGTH_MISMATCH = unchecked((int)0xC0000004);

    [StructLayout(LayoutKind.Sequential)]
    public unsafe struct SYSTEM_POOLTAG
    {
        public fixed byte Tag[4];
        public uint PagedAllocs;
        public uint PagedFrees;
        public nuint PagedUsed;
        public uint NonPagedAllocs;
        public uint NonPagedFrees;
        public nuint NonPagedUsed;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SYSTEM_VERIFIER_INFORMATION_HEADER
    {
        public uint NextEntryOffset;
        public uint Level;
        public uint RuleClasses0;
        public uint RuleClasses1;
        public uint TriageContext;
        public uint AreAllDriversBeingVerified;
        // Followed by UNICODE_STRING DriverName and counters
    }

    [LibraryImport("ntdll.dll")]
    public static partial int NtQuerySystemInformation(
        int SystemInformationClass,
        IntPtr SystemInformation,
        uint SystemInformationLength,
        out uint ReturnLength);
}
