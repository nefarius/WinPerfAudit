using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;
using WinPerfAudit.Core.Analysis;
using WinPerfAudit.Core.Models;
using WinPerfAudit.Native;

namespace WinPerfAudit.Probes;

[SupportedOSPlatform("windows")]
internal static class CpuBoostProbe
{
    private readonly record struct PinMeasureResult(bool Available, double IdleLimitPct, double LoadedPerfPct, string? Error);

    public static unsafe CpuBoostAuditData Collect(bool runActiveBoostTest, List<string> warnings)
    {
        int event37Count = 0;
        try
        {
            var events = EventLogHelper.QueryRecent(
                "System",
                "*[System[Provider[@Name='Microsoft-Windows-Kernel-Processor-Power'] and EventID=37 and TimeCreated[timediff(@SystemTime) <= 604800000]]]",
                maxEvents: 100);
            if (!events.Succeeded)
                warnings.Add($"Failed querying Kernel-Processor-Power Event 37: {events.Error}");
            else if (events.Incomplete)
                warnings.Add($"Kernel-Processor-Power Event 37 scan was partial: {events.Error}");
            event37Count = events.Events.Count;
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
            string label = classes.Count == 1
                ? "All Cores"
                : idx == 0 ? $"P-Core (Class {grp.Key})"
                : idx == classes.Count - 1 && classes.Count >= 3 ? $"LP E-Core (Class {grp.Key})"
                : $"E-Core (Class {grp.Key})";

            PinMeasureResult? measured = null;
            Kernel32.SYSTEM_CPU_SET_INFORMATION_HEADER? used = null;
            string? lastError = null;
            const int maxAttemptsPerClass = 4;
            int attempts = 0;
            foreach (var candidate in grp)
            {
                if (!IsInsideProcessAffinity(candidate))
                    continue;
                if (attempts >= maxAttemptsPerClass)
                    break;

                attempts++;
                var attempt = MeasurePinnedCore(candidate.Id, candidate.Group, candidate.LogicalProcessorIndex);
                if (attempt.Available)
                {
                    measured = attempt;
                    used = candidate;
                    break;
                }

                lastError = attempt.Error;
            }

            if (measured is null || used is null)
            {
                warnings.Add($"CPU boost probe for {label} unavailable: {lastError ?? "no eligible logical processor"}");
                results.Add(new EfficiencyClassBoostResult
                {
                    EfficiencyClass = grp.Key,
                    Label = label,
                    LogicalCoreCount = grp.Count(),
                    TestedCoreIndex = grp.First().LogicalProcessorIndex,
                    NominalMHz = Math.Round(nominalMHz, 0),
                    MeasurementAvailable = false,
                    BoostVerified = false
                });
                continue;
            }

            var measure = measured.Value;
            var rep = used.Value;
            if (measure.IdleLimitPct > 0 && (minIdleLimit is null || measure.IdleLimitPct < minIdleLimit.Value))
                minIdleLimit = measure.IdleLimitPct;

            double estMHz = nominalMHz * (measure.LoadedPerfPct / 100.0);
            bool boostOk = CpuBoostPolicy.IsBoostVerified(measure.LoadedPerfPct, idx, classes.Count);

            results.Add(new EfficiencyClassBoostResult
            {
                EfficiencyClass = grp.Key,
                Label = label,
                LogicalCoreCount = grp.Count(),
                TestedCoreIndex = rep.LogicalProcessorIndex,
                IdlePerfLimitPercent = Math.Round(measure.IdleLimitPct, 1),
                LoadedPerfPercent = Math.Round(measure.LoadedPerfPct, 1),
                EstimatedLoadedMHz = Math.Round(estMHz, 0),
                NominalMHz = Math.Round(nominalMHz, 0),
                MeasurementAvailable = true,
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

    private static PinMeasureResult MeasurePinnedCore(uint cpuSetId, ushort group, byte lpIndex)
    {
        string instance = $"{group},{lpIndex}";

        if (Pdh.PdhOpenQueryW(null, 0, out IntPtr hQuery) != Pdh.ERROR_SUCCESS)
            return new PinMeasureResult(false, 0, 0, $"PdhOpenQueryW failed for Processor Information({instance})");

        try
        {
            bool hasPerf = Pdh.PdhAddEnglishCounterW(hQuery, $@"\Processor Information({instance})\% Processor Performance", 0, out IntPtr hPerf) == Pdh.ERROR_SUCCESS;
            bool hasLimit = Pdh.PdhAddEnglishCounterW(hQuery, $@"\Processor Information({instance})\% Performance Limit", 0, out IntPtr hLimit) == Pdh.ERROR_SUCCESS;
            if (!hasPerf)
                return new PinMeasureResult(false, 0, 0, $"% Processor Performance counter unavailable for {instance}");

            Pdh.PdhCollectQueryData(hQuery);
            Thread.Sleep(250);
            Pdh.PdhCollectQueryData(hQuery);

            double idleLimit = 0;
            if (hasLimit && Pdh.PdhGetFormattedCounterValue(hLimit, Pdh.PDH_FMT_DOUBLE, out _, out var limVal) == Pdh.ERROR_SUCCESS
                && Pdh.IsValidSample(in limVal))
            {
                idleLimit = limVal.DoubleValue;
            }

            int placedGroup = -1;
            int placedNumber = -1;
            int pinState = 0; // 0 = pending, 1 = placed, -1 = failed
            using var cts = new CancellationTokenSource();
            var spinner = new Thread(() =>
            {
                uint id = cpuSetId;
                if (!Kernel32.SetThreadSelectedCpuSets(Kernel32.GetCurrentThread(), ref id, 1))
                {
                    Volatile.Write(ref pinState, -1);
                    return;
                }

                uint assigned = 0;
                if (!Kernel32.GetThreadSelectedCpuSets(Kernel32.GetCurrentThread(), ref assigned, 1, out uint returned)
                    || returned == 0
                    || assigned != cpuSetId)
                {
                    Volatile.Write(ref pinState, -1);
                    return;
                }

                var sw = Stopwatch.StartNew();
                Kernel32.PROCESSOR_NUMBER pn;
                do
                {
                    Thread.SpinWait(50_000);
                    Kernel32.GetCurrentProcessorNumberEx(out pn);
                    if (pn.Group == group && pn.Number == lpIndex)
                    {
                        Volatile.Write(ref placedGroup, pn.Group);
                        Volatile.Write(ref placedNumber, pn.Number);
                        Volatile.Write(ref pinState, 1);
                        break;
                    }
                } while (sw.ElapsedMilliseconds < 250 && !cts.IsCancellationRequested);

                if (Volatile.Read(ref pinState) != 1)
                {
                    Volatile.Write(ref pinState, -1);
                    return;
                }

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
                var wait = Stopwatch.StartNew();
                while (Volatile.Read(ref pinState) == 0 && wait.ElapsedMilliseconds < 750)
                    Thread.Sleep(10);

                if (Volatile.Read(ref pinState) != 1)
                    return new PinMeasureResult(false, 0, 0, $"Could not pin worker to CPU set {cpuSetId} (group {group} LP {lpIndex})");

                // Discard the idle-to-load interval; only subsequent samples are loaded measurements.
                if (Pdh.PdhCollectQueryData(hQuery) != Pdh.ERROR_SUCCESS)
                    return new PinMeasureResult(false, idleLimit, 0, $"Could not arm loaded PDH baseline for {instance}");

                double maxLoadedPerf = 0;
                bool sawSample = false;
                for (int i = 0; i < 6; i++)
                {
                    Thread.Sleep(350);
                    if (Pdh.PdhCollectQueryData(hQuery) != Pdh.ERROR_SUCCESS)
                        continue;
                    if (Pdh.PdhGetFormattedCounterValue(hPerf, Pdh.PDH_FMT_DOUBLE | Pdh.PDH_FMT_NOCAP100, out _, out var val) == Pdh.ERROR_SUCCESS
                        && Pdh.IsValidSample(in val))
                    {
                        sawSample = true;
                        if (val.DoubleValue > maxLoadedPerf)
                            maxLoadedPerf = val.DoubleValue;
                    }
                }

                if (!sawSample)
                    return new PinMeasureResult(false, idleLimit, 0, $"No valid % Processor Performance samples for {instance}");

                return new PinMeasureResult(true, idleLimit, maxLoadedPerf, null);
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
    }

    private static bool IsInsideProcessAffinity(in Kernel32.SYSTEM_CPU_SET_INFORMATION_HEADER cpuSet)
    {
        if (!Kernel32.GetProcessAffinityMask(Kernel32.GetCurrentProcess(), out nuint processMask, out _)
            || processMask == 0
            || cpuSet.Group != 0
            || cpuSet.LogicalProcessorIndex >= (byte)(nuint.Size * 8))
        {
            return true;
        }

        nuint bit = (nuint)1 << cpuSet.LogicalProcessorIndex;
        return (processMask & bit) != 0;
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
