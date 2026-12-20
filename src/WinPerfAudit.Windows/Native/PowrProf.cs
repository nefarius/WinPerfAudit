using System.Runtime.InteropServices;

namespace WinPerfAudit.Windows.Native;

internal static partial class PowrProf
{
    public const int ProcessorInformation = 11;

    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESSOR_POWER_INFORMATION
    {
        public uint Number;
        public uint MaxMhz;
        public uint CurrentMhz;
        public uint MhzLimit;
        public uint MaxIdleState;
        public uint CurrentIdleState;
    }

    [LibraryImport("powrprof.dll")]
    public static partial int CallNtPowerInformation(
        int InformationLevel,
        IntPtr InputBuffer,
        uint InputBufferLength,
        IntPtr OutputBuffer,
        uint OutputBufferLength);
}
