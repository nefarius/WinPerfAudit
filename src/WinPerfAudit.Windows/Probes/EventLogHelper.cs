using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Xml.Linq;
using WinPerfAudit.Windows.Native;

namespace WinPerfAudit.Windows.Probes;

[SupportedOSPlatform("windows")]
internal static class EventLogHelper
{
    public sealed record RawEvent(DateTimeOffset TimestampUtc, int EventId, string ProviderName, string RawXml);

    public sealed record QueryResult(
        IReadOnlyList<RawEvent> Events,
        bool Succeeded,
        bool Incomplete,
        string? Error);

    public static unsafe QueryResult QueryRecent(string channel, string xpathQuery, int maxEvents = 50)
    {
        var results = new List<RawEvent>();
        var hQuery = WevtApi.EvtQuery(
            IntPtr.Zero,
            channel,
            xpathQuery,
            WevtApi.EvtQueryChannelPath | WevtApi.EvtQueryReverseDirection);

        if (hQuery == IntPtr.Zero)
        {
            int err = Marshal.GetLastPInvokeError();
            return new QueryResult([], Succeeded: false, Incomplete: false, $"EvtQuery('{channel}') failed (Win32 {err})");
        }

        string? error = null;
        int dropped = 0;

        try
        {
            const int batchSize = 16;
            IntPtr* handles = stackalloc IntPtr[batchSize];

            while (results.Count < maxEvents)
            {
                if (!WevtApi.EvtNext(hQuery, batchSize, handles, 2000, 0, out uint returned))
                {
                    int err = Marshal.GetLastPInvokeError();
                    for (uint i = 0; i < returned; i++)
                        WevtApi.EvtClose(handles[i]);

                    if (err is WevtApi.ERROR_NO_MORE_ITEMS)
                        break;

                    error = $"EvtNext('{channel}') failed (Win32 {err})";
                    break;
                }

                if (returned == 0)
                    break;

                for (int i = 0; i < returned; i++)
                {
                    try
                    {
                        if (results.Count >= maxEvents)
                            continue;

                        var xml = RenderXml(handles[i]);
                        if (string.IsNullOrEmpty(xml))
                        {
                            dropped++;
                            error ??= $"EvtRender('{channel}') failed for one or more matching events";
                            continue;
                        }

                        var parsed = ParseBasic(xml);
                        if (parsed is null)
                        {
                            dropped++;
                            error ??= $"Failed to parse one or more matching events from '{channel}'";
                            continue;
                        }

                        results.Add(parsed);
                    }
                    finally
                    {
                        WevtApi.EvtClose(handles[i]);
                    }
                }
            }
        }
        finally
        {
            WevtApi.EvtClose(hQuery);
        }

        bool failed = results.Count == 0 && (dropped > 0 || error is not null);
        bool incomplete = dropped > 0 || (error is not null && results.Count > 0);
        bool succeeded = !failed && (error is null || incomplete);
        return new QueryResult(results, succeeded, incomplete, error);
    }

    private static string? RenderXml(IntPtr hEvent)
    {
        WevtApi.EvtRender(IntPtr.Zero, hEvent, WevtApi.EvtRenderEventXml, 0, IntPtr.Zero, out uint needed, out _);
        int err = Marshal.GetLastPInvokeError();
        if (needed == 0 || err != WevtApi.ERROR_INSUFFICIENT_BUFFER)
            return null;

        IntPtr buf = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!WevtApi.EvtRender(IntPtr.Zero, hEvent, WevtApi.EvtRenderEventXml, needed, buf, out _, out _))
                return null;
            return Marshal.PtrToStringUni(buf);
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static RawEvent? ParseBasic(string xml)
    {
        try
        {
            var doc = XDocument.Parse(xml);
            var ns = doc.Root?.Name.Namespace ?? XNamespace.None;
            var sys = doc.Root?.Element(ns + "System");
            if (sys is null)
                return null;

            var eventIdStr = sys.Element(ns + "EventID")?.Value;
            int.TryParse(eventIdStr, out int eventId);

            var provider = sys.Element(ns + "Provider")?.Attribute("Name")?.Value ?? "";
            var timeStr = sys.Element(ns + "TimeCreated")?.Attribute("SystemTime")?.Value;
            DateTimeOffset.TryParse(timeStr, out var ts);

            return new RawEvent(ts, eventId, provider, xml);
        }
        catch
        {
            return null;
        }
    }
}
