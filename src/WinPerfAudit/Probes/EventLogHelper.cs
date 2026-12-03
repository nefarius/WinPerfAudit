using System.Runtime.InteropServices;
using System.Xml.Linq;
using WinPerfAudit.Native;

namespace WinPerfAudit.Probes;

internal static class EventLogHelper
{
    public sealed record RawEvent(DateTimeOffset TimestampUtc, int EventId, string ProviderName, string RawXml);

    public static unsafe List<RawEvent> QueryRecent(string channel, string xpathQuery, int maxEvents = 50)
    {
        var results = new List<RawEvent>();
        var hQuery = WevtApi.EvtQuery(
            IntPtr.Zero,
            channel,
            xpathQuery,
            WevtApi.EvtQueryChannelPath | WevtApi.EvtQueryReverseDirection);

        if (hQuery == IntPtr.Zero)
            return results;

        try
        {
            const int batchSize = 16;
            IntPtr* handles = stackalloc IntPtr[batchSize];

            while (results.Count < maxEvents)
            {
                if (!WevtApi.EvtNext(hQuery, batchSize, handles, 2000, 0, out uint returned) || returned == 0)
                    break;

                for (int i = 0; i < returned; i++)
                {
                    try
                    {
                        if (results.Count < maxEvents)
                        {
                            var xml = RenderXml(handles[i]);
                            if (!string.IsNullOrEmpty(xml))
                            {
                                var parsed = ParseBasic(xml);
                                if (parsed is not null)
                                    results.Add(parsed);
                            }
                        }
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

        return results;
    }

    private static string? RenderXml(IntPtr hEvent)
    {
        WevtApi.EvtRender(IntPtr.Zero, hEvent, WevtApi.EvtRenderEventXml, 0, IntPtr.Zero, out uint needed, out _);
        if (needed == 0 || Marshal.GetLastWin32Error() != WevtApi.ERROR_INSUFFICIENT_BUFFER)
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
