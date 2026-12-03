using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;
using WinPerfAudit.Core.Models;
using WinPerfAudit.Native;

namespace WinPerfAudit.Probes;

[SupportedOSPlatform("windows")]
internal static class CpuBoostProbe
{
    public static unsafe CpuBoostAuditData Collect(bool runActiveBoostTest, List<string> warnings)
    {
        int event37Count = 0;
        try
        {
            var events = EventLogHelper.QueryRecent(
                "System",
                "*[System[Provider[@Name='Microsoft-Windows-Kernel-Processor-Power'] and EventID=37 and TimeCreated[timediff(@SystemTime) <= 604800000]]]",
                maxEvents: 100);
            event37Count = events.Count;
        }
        catch (Exception ex)
        {
            warnings.Add($"Failed querying Kernel-Processor-Power Event 37: {ex.Message}");
        }

        if (!runActiveBoostTest)
        {
            return new CpuBoostAuditData
            {
                ActiveProbeExecuted = false,
                KernelProcessorPowerEvent37Count7Days = event37Count
            };
        }

        double nominalMHz = ReadNominalMHz();
        var cpuSets = EnumerateCpuSets();
        if (cpuSets.Count == 0)
        {
            warnings.Add("GetSystemCpuSetInformation returned no CPU sets; skipping active boost verification.");
            return new CpuBoostAuditData
            {
                ActiveProbeExecuted = false,
                KernelProcessorPowerEvent37Count7Days = event37Count
            };
        }

        var classes = cpuSets
            .GroupBy(c => c.EfficiencyClass)
            .OrderByDescending(g => g.Key)
            .ToList();

        var results = new List<EfficiencyClassBoostResult>();
        double? minIdleLimit = null;

        for (int idx = 0; idx < classes.Count; idx++)
        {
            var grp = classes[idx];
            var rep = grp.First();
            string label = classes.Count == 1
                ? "All Cores"
                : idx == 0 ? $"P-Core (Class {grp.Key})"
                : idx == classes.Count - 1 && classes.Count >= 3 ? $"LP E-Core (Class {grp.Key})"
                : $"E-Core (Class {grp.Key})";

            var (idleLimit, loadedPerf) = MeasurePinnedCore(rep.Id, rep.Group, rep.LogicalProcessorIndex);
            if (idleLimit > 0 && (minIdleLimit is null || idleLimit < minIdleLimit.Value))
                minIdleLimit = idleLimit;

            double estMHz = nominalMHz * (loadedPerf / 100.0);
            // Consider boost verified if loaded performance >= 65% of nominal (LP E-cores typically run ~70-85% of P-core nominal)
            bool boostOk = loadedPerf >= 65.0;

            results.Add(new EfficiencyClassBoostResult
            {
                EfficiencyClass = grp.Key,
                Label = label,
                LogicalCoreCount = grp.Count(),
                TestedCoreIndex = rep.LogicalProcessorIndex,
                IdlePerfLimitPercent = Math.Round(idleLimit, 1),
                LoadedPerfPercent = Math.Round(loadedPerf, 1),
                EstimatedLoadedMHz = Math.Round(estMHz, 0),
                NominalMHz = Math.Round(nominalMHz, 0),
                BoostVerified = boostOk
            });
        }

        return new CpuBoostAuditData
        {
            ActiveProbeExecuted = true,
            KernelProcessorPowerEvent37Count7Days = event37Count,
            MinReportedIdlePerfLimitPercent = minIdleLimit,
            Classes = results
        };
    }

    private static unsafe List<Kernel32.SYSTEM_CPU_SET_INFORMATION_HEADER> EnumerateCpuSets()
    {
        var list = new List<Kernel32.SYSTEM_CPU_SET_INFORMATION_HEADER>();
        Kernel32.GetSystemCpuSetInformation(IntPtr.Zero, 0, out uint needed, IntPtr.Zero, 0);
        if (needed == 0)
            return list;

        IntPtr buf = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!Kernel32.GetSystemCpuSetInformation(buf, needed, out uint actual, IntPtr.Zero, 0))
                return list;

            uint offset = 0;
            while (offset + (uint)sizeof(Kernel32.SYSTEM_CPU_SET_INFORMATION_HEADER) <= actual)
            {
                var item = *(Kernel32.SYSTEM_CPU_SET_INFORMATION_HEADER*)(buf + (int)offset);
                if (item.Size == 0)
                    break;
                if (item.Type == 0)
                    list.Add(item);
                offset += item.Size;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }

        return list;
    }

    private static (double IdleLimitPct, double LoadedPerfPct) MeasurePinnedCore(uint cpuSetId, ushort group, byte lpIndex)
    {
        string instance = $"{group},{lpIndex}";
        double idleLimit = 0;
        double maxLoadedPerf = 0;

        if (Pdh.PdhOpenQueryW(null, 0, out IntPtr hQuery) != Pdh.ERROR_SUCCESS)
            return (0, 0);

        try
        {
            bool hasPerf = Pdh.PdhAddEnglishCounterW(hQuery, $@"\Processor Information({instance})\% Processor Performance", 0, out IntPtr hPerf) == Pdh.ERROR_SUCCESS;
            bool hasLimit = Pdh.PdhAddEnglishCounterW(hQuery, $@"\Processor Information({instance})\% Performance Limit", 0, out IntPtr hLimit) == Pdh.ERROR_SUCCESS;
            if (!hasPerf)
                return (0, 0);

            Pdh.PdhCollectQueryData(hQuery);
            Thread.Sleep(250);
            Pdh.PdhCollectQueryData(hQuery);

            if (hasLimit && Pdh.PdhGetFormattedCounterValue(hLimit, Pdh.PDH_FMT_DOUBLE, out _, out var limVal) == Pdh.ERROR_SUCCESS)
                idleLimit = limVal.DoubleValue;

            using var cts = new CancellationTokenSource();
            var spinner = new Thread(() =>
            {
                uint id = cpuSetId;
                Kernel32.SetThreadSelectedCpuSets(Kernel32.GetCurrentThread(), ref id, 1);
                double x = 1.0001;
                while (!cts.IsCancellationRequested)
                {
                    for (int k = 0; k < 50_000; k++)
                        x = Math.Sqrt(x * x + 1.0);
                }
                GC.KeepAlive(x);
            })
            {
                IsBackground = true
            };

            spinner.Start();
            try
            {
                // Sample for ~2 seconds while pinned thread saturates the core
                for (int i = 0; i < 6; i++)
                {
                    Thread.Sleep(350);
                    Pdh.PdhCollectQueryData(hQuery);
                    if (Pdh.PdhGetFormattedCounterValue(hPerf, Pdh.PDH_FMT_DOUBLE | Pdh.PDH_FMT_NOCAP100, out _, out var val) == Pdh.ERROR_SUCCESS
                        && val.CStatus == 0)
                    {
                        if (val.DoubleValue > maxLoadedPerf)
                            maxLoadedPerf = val.DoubleValue;
                    }
                }
            }
            finally
            {
                cts.Cancel();
                spinner.Join(1000);
            }
        }
        finally
        {
            Pdh.PdhCloseQuery(hQuery);
        }

        return (idleLimit, maxLoadedPerf);
    }

    private static double ReadNominalMHz()
    {
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0");
            if (k?.GetValue("~MHz") is int mhz && mhz > 0)
                return mhz;
        }
        catch { }
        return 2500.0;
    }
}
