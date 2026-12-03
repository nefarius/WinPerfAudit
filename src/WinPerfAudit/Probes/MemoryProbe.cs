using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Xml.Linq;
using Microsoft.Win32;
using WinPerfAudit.Core.Models;
using WinPerfAudit.Native;

namespace WinPerfAudit.Probes;

[SupportedOSPlatform("windows")]
internal static class MemoryProbe
{
    public static MemoryData Collect(List<string> warnings)
    {
        double totalPhysMiB = 0;
        double availPhysMiB = 0;
        double commitUsedMiB = 0;
        double commitLimitMiB = 0;
        double activePagefileMiB = 0;

        var ms = new Kernel32.MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf<Kernel32.MEMORYSTATUSEX>() };
        if (Kernel32.GlobalMemoryStatusEx(ref ms))
        {
            totalPhysMiB = ms.ullTotalPhys / (1024.0 * 1024.0);
            availPhysMiB = ms.ullAvailPhys / (1024.0 * 1024.0);
            commitLimitMiB = ms.ullTotalPageFile / (1024.0 * 1024.0);
            commitUsedMiB = (ms.ullTotalPageFile - ms.ullAvailPageFile) / (1024.0 * 1024.0);
            activePagefileMiB = Math.Max(0, commitLimitMiB - totalPhysMiB);
        }

        var pi = new PsApi.PERFORMANCE_INFORMATION { cb = (uint)Marshal.SizeOf<PsApi.PERFORMANCE_INFORMATION>() };
        if (PsApi.GetPerformanceInfo(ref pi, pi.cb) && pi.PageSize > 0)
        {
            double pageMiB = pi.PageSize / (1024.0 * 1024.0);
            totalPhysMiB = pi.PhysicalTotal * pageMiB;
            availPhysMiB = pi.PhysicalAvailable * pageMiB;
            commitUsedMiB = pi.CommitTotal * pageMiB;
            commitLimitMiB = pi.CommitLimit * pageMiB;
            activePagefileMiB = Math.Max(0, commitLimitMiB - totalPhysMiB);
        }

        bool autoManaged = false;
        var configuredPagingFiles = new List<string>();
        try
        {
            using var mm = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management");
            if (mm is not null)
            {
                if (mm.GetValue("PagingFiles") is string[] pf)
                    configuredPagingFiles.AddRange(pf.Where(x => !string.IsNullOrWhiteSpace(x)));
                // AutomaticManagedPagefile is stored in PagefileOnOsVolume / PagingFiles containing "?:\pagefile.sys"
                autoManaged = configuredPagingFiles.Any(p => p.StartsWith(@"?:\pagefile.sys", StringComparison.OrdinalIgnoreCase));
            }
        }
        catch (Exception ex)
        {
            warnings.Add($"Failed reading PagingFiles registry key: {ex.Message}");
        }

        double memCompWsMiB = 0;
        try
        {
            foreach (var p in Process.GetProcessesByName("Memory Compression"))
            {
                using (p)
                {
                    memCompWsMiB += p.WorkingSet64 / (1024.0 * 1024.0);
                }
            }
        }
        catch
        {
            // Ignore access errors
        }

        var recentEvents = new List<OomEventSummary>();
        int oom2004Count = 0;
        int commitCrashCount = 0;

        try
        {
            // Last 7 days = 604800000 ms
            var oomEvents = EventLogHelper.QueryRecent(
                "System",
                "*[System[Provider[@Name='Microsoft-Windows-Resource-Exhaustion-Detector'] and EventID=2004 and TimeCreated[timediff(@SystemTime) <= 604800000]]]",
                maxEvents: 30);
            oom2004Count = oomEvents.Count;
            foreach (var e in oomEvents.Take(6))
            {
                recentEvents.Add(new OomEventSummary(e.TimestampUtc, e.EventId, e.ProviderName, ExtractOomSummary(e.RawXml)));
            }

            var appCrashes = EventLogHelper.QueryRecent(
                "Application",
                "*[System[Provider[@Name='Application Error'] and EventID=1000 and TimeCreated[timediff(@SystemTime) <= 604800000]]]",
                maxEvents: 50);
            foreach (var e in appCrashes)
            {
                if (e.RawXml.Contains("c00001ad", StringComparison.OrdinalIgnoreCase))
                {
                    commitCrashCount++;
                    if (recentEvents.Count < 10)
                        recentEvents.Add(new OomEventSummary(e.TimestampUtc, e.EventId, "Application Error (0xc00001ad)", ExtractAppCrashSummary(e.RawXml)));
                }
            }
        }
        catch (Exception ex)
        {
            warnings.Add($"Event log OOM scan failed: {ex.Message}");
        }

        return new MemoryData
        {
            TotalPhysicalMiB = Math.Round(totalPhysMiB, 1),
            AvailablePhysicalMiB = Math.Round(availPhysMiB, 1),
            CommitUsedMiB = Math.Round(commitUsedMiB, 1),
            CommitLimitMiB = Math.Round(commitLimitMiB, 1),
            AutomaticManagedPagefile = autoManaged,
            ConfiguredPagingFiles = configuredPagingFiles,
            ActivePagefileSizeMiB = Math.Round(activePagefileMiB, 1),
            MemoryCompressionWorkingSetMiB = Math.Round(memCompWsMiB, 1),
            OomEvent2004Count7Days = oom2004Count,
            CommitCrashCount7Days = commitCrashCount,
            RecentOomEvents = recentEvents.OrderByDescending(e => e.TimestampUtc).ToList()
        };
    }

    private static string ExtractOomSummary(string xml)
    {
        try
        {
            var doc = XDocument.Parse(xml);
            var ns = doc.Root?.Name.Namespace ?? XNamespace.None;
            var eventData = doc.Descendants().Where(x => x.Name.LocalName == "ResourceExhaustionMemoryInfo").FirstOrDefault();
            if (eventData is not null)
                return "Low virtual memory condition detected (Event 2004)";
            var dataVals = doc.Descendants(ns + "Data").Take(4).Select(d => $"{d.Attribute("Name")?.Value}={d.Value}").ToList();
            return dataVals.Count > 0 ? string.Join(", ", dataVals) : "Resource Exhaustion Detector Event 2004";
        }
        catch
        {
            return "Resource Exhaustion Detector Event 2004";
        }
    }

    private static string ExtractAppCrashSummary(string xml)
    {
        try
        {
            var doc = XDocument.Parse(xml);
            var ns = doc.Root?.Name.Namespace ?? XNamespace.None;
            var appName = doc.Descendants(ns + "Data").FirstOrDefault()?.Value ?? "Unknown app";
            return $"{appName} crashed with STATUS_COMMITMENT_LIMIT (0xc00001ad)";
        }
        catch
        {
            return "Application crash with 0xc00001ad";
        }
    }
}
