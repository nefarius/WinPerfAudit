using System.Runtime.InteropServices;

namespace WinPerfAudit.Windows.Native;

internal static partial class NtDll
{
    public const int ProcessBasicInformation = 0;
    public const int SystemPoolTagInformation = 22;
    public const int SystemVerifierInformation = 51;
    public const int STATUS_INFO_LENGTH_MISMATCH = unchecked((int)0xC0000004);

    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_BASIC_INFORMATION
    {
        public int ExitStatus;
        public IntPtr PebBaseAddress;
        public nuint AffinityMask;
        public int BasePriority;
        public nuint UniqueProcessId;
        public nuint InheritedFromUniqueProcessId;
    }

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

    [LibraryImport("ntdll.dll")]
    public static partial int NtQueryInformationProcess(
        IntPtr ProcessHandle,
        int ProcessInformationClass,
        out PROCESS_BASIC_INFORMATION ProcessInformation,
        uint ProcessInformationLength,
        out uint ReturnLength);
}
