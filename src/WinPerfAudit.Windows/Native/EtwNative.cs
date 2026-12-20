using System.Runtime.InteropServices;

namespace WinPerfAudit.Windows.Native;

internal static partial class EtwNative
{
    public const uint ERROR_SUCCESS = 0;
    public const uint ERROR_INSUFFICIENT_BUFFER = 122;
    public const uint ERROR_MORE_DATA = 234;
    public const uint WNODE_FLAG_TRACED_GUID = 0x00020000;

    public const int TraceGuidQueryList = 0;
    public const int TraceGuidQueryInfo = 1;

    [StructLayout(LayoutKind.Sequential)]
    public struct WNODE_HEADER
    {
        public uint BufferSize;
        public uint ProviderId;
        public ulong HistoricalContext;
        public long TimeStamp;
        public Guid Guid;
        public uint ClientContext;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct EVENT_TRACE_PROPERTIES
    {
        public WNODE_HEADER Wnode;
        public uint BufferSize;
        public uint MinimumBuffers;
        public uint MaximumBuffers;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint FlushTimer;
        public uint EnableFlags;
        public int AgeLimit;
        public uint NumberOfBuffers;
        public uint FreeBuffers;
        public uint EventsLost;
        public uint BuffersWritten;
        public uint LogBuffersLost;
        public uint RealTimeBuffersLost;
        public IntPtr LoggerThreadId;
        public uint LogFileNameOffset;
        public uint LoggerNameOffset;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct TRACE_GUID_INFO
    {
        public uint InstanceCount;
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct TRACE_PROVIDER_INSTANCE_INFO
    {
        public uint NextOffset;
        public uint EnableCount;
        public uint Pid;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct TRACE_ENABLE_INFO
    {
        public uint IsEnabled;
        public byte Level;
        public byte Reserved1;
        public ushort LoggerId;
        public uint EnableProperty;
        public uint Reserved2;
        public ulong MatchAnyKeyword;
        public ulong MatchAllKeyword;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PROVIDER_ENUMERATION_INFO
    {
        public uint NumberOfProviders;
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct TRACE_PROVIDER_INFO
    {
        public Guid ProviderGuid;
        public uint SchemaSource;
        public uint ProviderNameOffset;
    }

    [LibraryImport("advapi32.dll")]
    public static unsafe partial uint QueryAllTracesW(
        IntPtr* PropertyArray,
        uint PropertyArrayCount,
        out uint LoggerCount);

    [LibraryImport("advapi32.dll")]
    public static partial uint EnumerateTraceGuidsEx(
        int TraceQueryInfoClass,
        IntPtr InBuffer,
        uint InBufferSize,
        IntPtr OutBuffer,
        uint OutBufferSize,
        out uint ReturnLength);

    [LibraryImport("tdh.dll")]
    public static partial uint TdhEnumerateProviders(
        IntPtr pBuffer,
        ref uint pBufferSize);
}
