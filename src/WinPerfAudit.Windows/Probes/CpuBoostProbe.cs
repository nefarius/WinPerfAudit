using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;
using WinPerfAudit.Core.Analysis;
using WinPerfAudit.Core.Models;
using WinPerfAudit.Windows.Native;

namespace WinPerfAudit.Windows.Probes;

[SupportedOSPlatform("windows")]
internal static class CpuBoostProbe
{
    private readonly record struct PinMeasureResult(bool Available, double IdleLimitPct, double LoadedPerfPct, string? Error);

    public static unsafe CpuBoostAuditData Collect(
        bool runActiveBoostTest,
        List<string> warnings,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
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

        double fallbackNominalMHz = ReadNominalMHz();
        var group0MaxMhzByLp = ReadGroup0MaxMhzByLp();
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
            .Select(c => new CpuBoostCandidate(c.Id, c.Group, c.LogicalProcessorIndex, c.EfficiencyClass, c.SchedulingClass, c.IsParked))
            .GroupBy(c => c.EfficiencyClass)
            .OrderByDescending(g => g.Key)
            .ToList();

        var results = new List<EfficiencyClassBoostResult>();
        double? minIdleLimit = null;

        for (int idx = 0; idx < classes.Count; idx++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var grp = classes[idx];
            var orderedCandidates = CpuBoostPolicy.OrderCandidatesForBoostProbe(grp);
            string label = classes.Count == 1
                ? "All Cores"
                : idx == 0 ? $"P-Core (Class {grp.Key})"
                : idx == classes.Count - 1 && classes.Count >= 3 ? $"LP E-Core (Class {grp.Key})"
                : $"E-Core (Class {grp.Key})";

            PinMeasureResult? measured = null;
            CpuBoostCandidate? used = null;
            string? lastError = null;
            const int maxAttemptsPerClass = 4;
            int attempts = 0;
            foreach (var candidate in orderedCandidates)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!IsInsideProcessAffinity(candidate))
                    continue;
                if (attempts >= maxAttemptsPerClass)
                    break;

                attempts++;
                var attempt = MeasurePinnedCore(candidate.Group, candidate.LogicalProcessorIndex, cancellationToken);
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
                var first = orderedCandidates[0];
                double coreNominalMHz = CpuBoostPolicy.ResolveCoreNominalMHz(first.Group, first.LogicalProcessorIndex, group0MaxMhzByLp, fallbackNominalMHz);
                warnings.Add($"CPU boost probe for {label} unavailable: {lastError ?? "no eligible logical processor"}");
                results.Add(new EfficiencyClassBoostResult
                {
                    EfficiencyClass = grp.Key,
                    Label = label,
                    LogicalCoreCount = orderedCandidates.Count,
                    TestedCoreIndex = first.LogicalProcessorIndex,
                    NominalMHz = Math.Round(coreNominalMHz, 0),
                    MeasurementAvailable = false,
                    BoostVerified = false
                });
                continue;
            }

            var measure = measured.Value;
            var rep = used.Value;
            double repNominalMHz = CpuBoostPolicy.ResolveCoreNominalMHz(rep.Group, rep.LogicalProcessorIndex, group0MaxMhzByLp, fallbackNominalMHz);
            if (measure.IdleLimitPct > 0 && (minIdleLimit is null || measure.IdleLimitPct < minIdleLimit.Value))
                minIdleLimit = measure.IdleLimitPct;

            double estMHz = repNominalMHz * (measure.LoadedPerfPct / 100.0);
            bool boostOk = CpuBoostPolicy.IsBoostVerified(measure.LoadedPerfPct, idx, classes.Count);

            results.Add(new EfficiencyClassBoostResult
            {
                EfficiencyClass = grp.Key,
                Label = label,
                LogicalCoreCount = orderedCandidates.Count,
                TestedCoreIndex = rep.LogicalProcessorIndex,
                IdlePerfLimitPercent = Math.Round(measure.IdleLimitPct, 1),
                LoadedPerfPercent = Math.Round(measure.LoadedPerfPct, 1),
                EstimatedLoadedMHz = Math.Round(estMHz, 0),
                NominalMHz = Math.Round(repNominalMHz, 0),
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

    private static unsafe PinMeasureResult MeasurePinnedCore(ushort group, byte lpIndex, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (lpIndex >= (byte)(nuint.Size * 8))
            return new PinMeasureResult(false, 0, 0, $"Logical processor index {lpIndex} exceeds native affinity mask width ({nuint.Size * 8} bits)");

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
            WaitOrCancel(cancellationToken, 250);
            Pdh.PdhCollectQueryData(hQuery);

            double idleLimit = 0;
            if (hasLimit && Pdh.PdhGetFormattedCounterValue(hLimit, Pdh.PDH_FMT_DOUBLE, out _, out var limVal) == Pdh.ERROR_SUCCESS
                && Pdh.IsValidSample(in limVal))
            {
                idleLimit = limVal.DoubleValue;
            }

            int pinState = 0; // 0 = pending, 1 = placed, -1 = failed
            int pinErrorCode = 0;
            int pinFailureReason = 0; // 1 = throttling opt-out, 2 = affinity, 3 = placement timeout
            using var cts = new CancellationTokenSource();
            var spinner = new Thread(() =>
            {
                IntPtr threadHandle = Kernel32.GetCurrentThread();

                // Opt the measurement spinner out of Windows EcoQoS/power throttling so
                // background or E-core-pinned threads measure true silicon boost capability.
                var throttling = new Kernel32.THREAD_POWER_THROTTLING_STATE
                {
                    Version = Kernel32.THREAD_POWER_THROTTLING_CURRENT_VERSION,
                    ControlMask = Kernel32.THREAD_POWER_THROTTLING_EXECUTION_SPEED,
                    StateMask = 0
                };
                if (!Kernel32.SetThreadInformation(
                        threadHandle,
                        Kernel32.ThreadPowerThrottling,
                        in throttling,
                        (uint)sizeof(Kernel32.THREAD_POWER_THROTTLING_STATE)))
                {
                    Volatile.Write(ref pinFailureReason, 1);
                    Volatile.Write(ref pinErrorCode, Marshal.GetLastWin32Error());
                    Volatile.Write(ref pinState, -1);
                    return;
                }

                // Use hard per-group affinity instead of soft CPU Sets so Windows unparks
                // idle E-cores / LP E-cores instead of keeping the spinner on an unparked P-core.
                var targetAffinity = new Kernel32.GROUP_AFFINITY
                {
                    Group = group,
                    Mask = (nuint)1 << lpIndex
                };
                if (!Kernel32.SetThreadGroupAffinity(threadHandle, in targetAffinity, out var previousAffinity))
                {
                    Volatile.Write(ref pinFailureReason, 2);
                    Volatile.Write(ref pinErrorCode, Marshal.GetLastWin32Error());
                    Volatile.Write(ref pinState, -1);
                    return;
                }

                try
                {
                    var sw = Stopwatch.StartNew();
                    Kernel32.PROCESSOR_NUMBER pn;
                    do
                    {
                        Kernel32.GetCurrentProcessorNumberEx(out pn);
                        if (pn.Group == group && pn.Number == lpIndex)
                        {
                            Volatile.Write(ref pinState, 1);
                            break;
                        }
                        Thread.Yield();
                    } while (sw.ElapsedMilliseconds < 250 && !cts.IsCancellationRequested);

                    if (Volatile.Read(ref pinState) != 1)
                    {
                        Volatile.Write(ref pinFailureReason, 3);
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
                }
                finally
                {
                    Kernel32.SetThreadGroupAffinity(threadHandle, in previousAffinity, out _);
                }
            })
            {
                IsBackground = true
            };

            spinner.Start();
            try
            {
                var wait = Stopwatch.StartNew();
                while (Volatile.Read(ref pinState) == 0 && wait.ElapsedMilliseconds < 750)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    Thread.Sleep(10);
                }

                if (Volatile.Read(ref pinState) != 1)
                {
                    int err = Volatile.Read(ref pinErrorCode);
                    string reason = Volatile.Read(ref pinFailureReason) switch
                    {
                        1 => err != 0
                            ? $"SetThreadInformation(ThreadPowerThrottling) failed for group {group} LP {lpIndex} (Win32 error {err})"
                            : $"SetThreadInformation(ThreadPowerThrottling) failed for group {group} LP {lpIndex}",
                        2 => err != 0
                            ? $"SetThreadGroupAffinity failed for group {group} LP {lpIndex} (Win32 error {err})"
                            : $"SetThreadGroupAffinity failed for group {group} LP {lpIndex}",
                        3 => $"Could not pin worker to group {group} LP {lpIndex}",
                        _ => $"Could not pin worker to group {group} LP {lpIndex}"
                    };
                    return new PinMeasureResult(false, 0, 0, reason);
                }

                // Discard the idle-to-load interval; only subsequent samples are loaded measurements.
                if (Pdh.PdhCollectQueryData(hQuery) != Pdh.ERROR_SUCCESS)
                    return new PinMeasureResult(false, idleLimit, 0, $"Could not arm loaded PDH baseline for {instance}");

                double maxLoadedPerf = 0;
                bool sawSample = false;
                for (int i = 0; i < 6; i++)
                {
                    WaitOrCancel(cancellationToken, 350);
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

    private static void WaitOrCancel(CancellationToken cancellationToken, int milliseconds)
    {
        if (cancellationToken.WaitHandle.WaitOne(milliseconds))
            cancellationToken.ThrowIfCancellationRequested();
    }

    private static bool IsInsideProcessAffinity(in CpuBoostCandidate cpuSet)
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

    private static unsafe Dictionary<uint, uint> ReadGroup0MaxMhzByLp()
    {
        var map = new Dictionary<uint, uint>();
        // CallNtPowerInformation(ProcessorInformation) queries the calling process's active
        // processor group, so only map directly to group 0 on single-group systems.
        if (Kernel32.GetActiveProcessorGroupCount() != 1)
            return map;

        uint lpCount = Kernel32.GetActiveProcessorCount(0);
        if (lpCount == 0 || lpCount > 64)
            return map;

        int entrySize = sizeof(PowrProf.PROCESSOR_POWER_INFORMATION);
        uint byteLen = (uint)(lpCount * (uint)entrySize);
        IntPtr buf = Marshal.AllocHGlobal((int)byteLen);
        try
        {
            if (PowrProf.CallNtPowerInformation(PowrProf.ProcessorInformation, IntPtr.Zero, 0, buf, byteLen) != 0)
                return map;

            var entries = (PowrProf.PROCESSOR_POWER_INFORMATION*)buf;
            for (uint i = 0; i < lpCount; i++)
            {
                if (entries[i].MaxMhz > 0)
                    map[entries[i].Number] = entries[i].MaxMhz;
            }
        }
        catch
        {
            // Fall back cleanly to registry ~MHz
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }

        return map;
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
