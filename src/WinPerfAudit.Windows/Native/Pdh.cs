using System.Runtime.InteropServices;

namespace WinPerfAudit.Windows.Native;

internal static partial class Pdh
{
    public const uint PDH_FMT_DOUBLE = 0x00000200;
    public const uint PDH_FMT_NOCAP100 = 0x00008000;
    public const uint ERROR_SUCCESS = 0;
    public const uint PDH_CSTATUS_VALID_DATA = 0;
    public const uint PDH_CSTATUS_NEW_DATA = 1;

    public static bool IsValidSample(in PDH_FMT_COUNTERVALUE val) =>
        (val.CStatus is PDH_CSTATUS_VALID_DATA or PDH_CSTATUS_NEW_DATA)
        && !double.IsNaN(val.DoubleValue)
        && !double.IsInfinity(val.DoubleValue);

    [StructLayout(LayoutKind.Sequential)]
    public struct PDH_FMT_COUNTERVALUE
    {
        public uint CStatus;
        public double DoubleValue;
    }

    [LibraryImport("pdh.dll", StringMarshalling = StringMarshalling.Utf16)]
    public static partial uint PdhOpenQueryW(string? szDataSource, nuint dwUserData, out IntPtr phQuery);

    [LibraryImport("pdh.dll", StringMarshalling = StringMarshalling.Utf16)]
    public static partial uint PdhAddEnglishCounterW(IntPtr hQuery, string szFullCounterPath, nuint dwUserData, out IntPtr phCounter);

    [LibraryImport("pdh.dll")]
    public static partial uint PdhCollectQueryData(IntPtr hQuery);

    [LibraryImport("pdh.dll")]
    public static partial uint PdhGetFormattedCounterValue(IntPtr hCounter, uint dwFormat, out uint lpdwType, out PDH_FMT_COUNTERVALUE pValue);

    [LibraryImport("pdh.dll")]
    public static partial uint PdhCloseQuery(IntPtr hQuery);
}
