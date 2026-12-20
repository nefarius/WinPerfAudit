using System.Runtime.InteropServices;

namespace WinPerfAudit.Windows.Native;

internal static partial class WevtApi
{
    public const uint EvtQueryChannelPath = 0x1;
    public const uint EvtQueryReverseDirection = 0x200;
    public const uint EvtRenderEventXml = 1;
    public const int ERROR_INSUFFICIENT_BUFFER = 122;
    public const int WAIT_TIMEOUT = 258;
    public const int ERROR_NO_MORE_ITEMS = 259;
    public const int ERROR_TIMEOUT = 1460;

    [LibraryImport("wevtapi.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    public static partial IntPtr EvtQuery(
        IntPtr Session,
        string Path,
        string Query,
        uint Flags);

    [LibraryImport("wevtapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static unsafe partial bool EvtNext(
        IntPtr ResultSet,
        uint EventArraySize,
        IntPtr* EventArray,
        uint Timeout,
        uint Flags,
        out uint Returned);

    [LibraryImport("wevtapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool EvtRender(
        IntPtr Context,
        IntPtr Fragment,
        uint Flags,
        uint BufferSize,
        IntPtr Buffer,
        out uint BufferUsed,
        out uint PropertyCount);

    [LibraryImport("wevtapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool EvtClose(IntPtr Object);
}
