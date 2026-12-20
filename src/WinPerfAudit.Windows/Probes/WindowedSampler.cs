using System.Diagnostics;
using System.Runtime.InteropServices;
using WinPerfAudit.Core.Analysis;
using WinPerfAudit.Core.Models;
using WinPerfAudit.Windows.Native;

namespace WinPerfAudit.Windows.Probes;

internal static class WindowedSampler
{
    private sealed record RawEtwSession(
        string Name,
        uint LoggerId,
        uint BufferSizeKB,
        uint BuffersWritten,
        uint EventsLost,
        uint LogFileMode,
        uint NumberOfBuffers,
        uint FlushTimer);

    private sealed record RawProcSample(
        int Pid,
        string Name,
        long CreationTimeTicks,
        TimeSpan TotalCpu,
        long PrivateBytes,
        long WorkingSet,
        int Threads,
        int Handles,
        ulong IoOtherOps,
        ulong IoOtherBytes,
        ulong IoRwOps);

    public static (PerfCountersData Perf, EtwAuditData Etw, ProcessAuditData Procs) Collect(
        int durationSeconds,
        List<string> warnings,
        CancellationToken cancellationToken = default,
        Action<int>? onSampleTick = null)
    {
        durationSeconds = Math.Clamp(durationSeconds, 2, 60);
        cancellationToken.ThrowIfCancellationRequested();

        // Open PDH query & add all English counters
        var pdhCounters = new Dictionary<string, (IntPtr Handle, List<double> Values)>();
        IntPtr hQuery = IntPtr.Zero;

        string[] counterPaths =
        [
            @"\Processor Information(_Total)\% Processor Time",
            @"\Processor Information(_Total)\% Privileged Time",
            @"\Processor Information(_Total)\% DPC Time",
            @"\Processor Information(_Total)\% Interrupt Time",
            @"\System\Context Switches/sec",
            @"\System\Processor Queue Length",
            @"\Memory\Page Faults/sec",
            @"\Memory\Transition Faults/sec",
            @"\Memory\Page Reads/sec",
            @"\Memory\Pages/sec",
            @"\PhysicalDisk(_Total)\Avg. Disk sec/Read",
            @"\PhysicalDisk(_Total)\Avg. Disk sec/Write",
            @"\PhysicalDisk(_Total)\Current Disk Queue Length"
        ];

        bool pdhOk = Pdh.PdhOpenQueryW(null, 0, out hQuery) == Pdh.ERROR_SUCCESS;
        if (pdhOk)
        {
            foreach (var path in counterPaths)
            {
                if (Pdh.PdhAddEnglishCounterW(hQuery, path, 0, out IntPtr hc) == Pdh.ERROR_SUCCESS)
                    pdhCounters[path] = (hc, new List<double>());
            }
            // Prime PDH rate counters
            Pdh.PdhCollectQueryData(hQuery);
        }
        else
        {
            warnings.Add("PdhOpenQueryW failed; performance counters will be empty.");
        }

        try
        {
            // Capture t0 snapshots
            int selfPid = Environment.ProcessId;
            var excludedObservers = ProcessObserverFilter.ResolveExcludedObservers(selfPid, QueryProcessAncestryNode);
            var sw = Stopwatch.StartNew();
            var etwStart = QueryAllEtwSessions(warnings, out bool etwStartOk);
            var procStart = CaptureProcesses();

            int steps = durationSeconds * 2; // 500ms interval
            int lastReportedSecond = durationSeconds;
            onSampleTick?.Invoke(durationSeconds);
            for (int i = 0; i < steps; i++)
            {
                if (cancellationToken.WaitHandle.WaitOne(500))
                    cancellationToken.ThrowIfCancellationRequested();

                int remaining = Math.Max(0, durationSeconds - (int)Math.Floor(sw.Elapsed.TotalSeconds));
                if (remaining != lastReportedSecond)
                {
                    lastReportedSecond = remaining;
                    onSampleTick?.Invoke(remaining);
                }

                if (!pdhOk)
                    continue;

                if (Pdh.PdhCollectQueryData(hQuery) == Pdh.ERROR_SUCCESS)
                {
                    foreach (var kv in pdhCounters)
                    {
                        if (Pdh.PdhGetFormattedCounterValue(kv.Value.Handle, Pdh.PDH_FMT_DOUBLE, out _, out var val) == Pdh.ERROR_SUCCESS
                            && Pdh.IsValidSample(in val))
                        {
                            kv.Value.Values.Add(val.DoubleValue);
                        }
                    }
                }
            }

            // Capture t1 snapshots
            var etwEnd = QueryAllEtwSessions(warnings, out bool etwEndOk);
            var procEnd = CaptureProcesses();
            sw.Stop();
            double elapsedSec = Math.Max(0.5, sw.Elapsed.TotalSeconds);

            var perfData = BuildPerfCounters(pdhCounters);
            var etwData = BuildEtwAudit(etwStart, etwEnd, elapsedSec, warnings, etwStartOk && etwEndOk);
            var procData = BuildProcessAudit(procStart, procEnd, elapsedSec, selfPid, excludedObservers);

            return (perfData, etwData, procData);
        }
        finally
        {
            if (hQuery != IntPtr.Zero)
                Pdh.PdhCloseQuery(hQuery);
        }
    }

    private static PerfCountersData BuildPerfCounters(Dictionary<string, (IntPtr Handle, List<double> Values)> map)
    {
        CounterStats Get(string key, double scale = 1.0)
        {
            if (!map.TryGetValue(key, out var entry) || entry.Values.Count == 0)
                return new CounterStats();

            var vals = entry.Values.Select(v => v * scale).OrderBy(v => v).ToList();
            return new CounterStats
            {
                Avg = Math.Round(vals.Average(), 3),
                P50 = Math.Round(vals[vals.Count / 2], 3),
                Max = Math.Round(vals[^1], 3),
                SampleCount = vals.Count
            };
        }

        return new PerfCountersData
        {
            ProcessorTimePercent = Get(@"\Processor Information(_Total)\% Processor Time"),
            PrivilegedTimePercent = Get(@"\Processor Information(_Total)\% Privileged Time"),
            DpcTimePercent = Get(@"\Processor Information(_Total)\% DPC Time"),
            InterruptTimePercent = Get(@"\Processor Information(_Total)\% Interrupt Time"),
            ContextSwitchesPerSec = Get(@"\System\Context Switches/sec"),
            ProcessorQueueLength = Get(@"\System\Processor Queue Length"),
            PageFaultsPerSec = Get(@"\Memory\Page Faults/sec"),
            TransitionFaultsPerSec = Get(@"\Memory\Transition Faults/sec"),
            PageReadsPerSec = Get(@"\Memory\Page Reads/sec"),
            PagesPerSec = Get(@"\Memory\Pages/sec"),
            DiskAvgReadMs = Get(@"\PhysicalDisk(_Total)\Avg. Disk sec/Read", 1000.0),
            DiskAvgWriteMs = Get(@"\PhysicalDisk(_Total)\Avg. Disk sec/Write", 1000.0),
            DiskQueueLength = Get(@"\PhysicalDisk(_Total)\Current Disk Queue Length")
        };
    }

    private static unsafe Dictionary<uint, RawEtwSession> QueryAllEtwSessions(List<string> warnings, out bool succeeded)
    {
        const int maxSessions = 128;
        int propsSize = sizeof(EtwNative.EVENT_TRACE_PROPERTIES);
        int nameBufBytes = 1024;
        int totalPerSession = propsSize + nameBufBytes * 2;

        var result = new Dictionary<uint, RawEtwSession>();
        succeeded = false;
        var ptrs = new IntPtr[maxSessions];

        try
        {
            for (int i = 0; i < maxSessions; i++)
            {
                IntPtr mem = Marshal.AllocHGlobal(totalPerSession);
                NativeMemory.Clear((void*)mem, (nuint)totalPerSession);
                var p = (EtwNative.EVENT_TRACE_PROPERTIES*)mem;
                p->Wnode.BufferSize = (uint)totalPerSession;
                p->Wnode.Flags = EtwNative.WNODE_FLAG_TRACED_GUID;
                p->LoggerNameOffset = (uint)propsSize;
                p->LogFileNameOffset = (uint)(propsSize + nameBufBytes);
                ptrs[i] = mem;
            }

            fixed (IntPtr* arrPtr = ptrs)
            {
                uint status = EtwNative.QueryAllTracesW(arrPtr, maxSessions, out uint count);
                if (status == EtwNative.ERROR_SUCCESS)
                {
                    succeeded = true;
                }
                else if (status == EtwNative.ERROR_MORE_DATA)
                {
                    warnings.Add($"QueryAllTracesW truncated at {maxSessions} session slots ({count} sessions reported). ETW coverage is incomplete.");
                }
                else
                {
                    warnings.Add($"QueryAllTracesW returned Win32 error {status} (elevated rights required for full ETW telemetry).");
                    return result;
                }

                for (uint i = 0; i < Math.Min(count, maxSessions); i++)
                {
                    var p = (EtwNative.EVENT_TRACE_PROPERTIES*)ptrs[i];
                    uint loggerId = (uint)(p->Wnode.HistoricalContext & 0xFFFF);
                    string name = p->LoggerNameOffset > 0
                        ? Marshal.PtrToStringUni(ptrs[i] + (int)p->LoggerNameOffset) ?? $"Logger-{loggerId}"
                        : $"Logger-{loggerId}";

                    result[loggerId] = new RawEtwSession(
                        name,
                        loggerId,
                        p->BufferSize,
                        p->BuffersWritten,
                        p->EventsLost,
                        p->LogFileMode,
                        p->NumberOfBuffers,
                        p->FlushTimer);
                }
            }
        }
        finally
        {
            for (int i = 0; i < maxSessions; i++)
            {
                if (ptrs[i] != IntPtr.Zero)
                    Marshal.FreeHGlobal(ptrs[i]);
            }
        }

        return result;
    }

    private static EtwAuditData BuildEtwAudit(
        Dictionary<uint, RawEtwSession> start,
        Dictionary<uint, RawEtwSession> end,
        double elapsedSec,
        List<string> warnings,
        bool enumerationSucceeded)
    {
        var providerNames = EnumerateProviderNames();
        var providersByLogger = EnumerateProviderSubscriptions(providerNames, warnings, out bool subscriptionsOk);

        var sessions = new List<EtwSessionInfo>();
        foreach (var kv in end)
        {
            var e = kv.Value;
            uint startBufs = start.TryGetValue(kv.Key, out var s) && string.Equals(s.Name, e.Name, StringComparison.OrdinalIgnoreCase)
                ? s.BuffersWritten
                : e.BuffersWritten;

            long deltaBufs = Math.Max(0L, (long)e.BuffersWritten - startBufs);
            double rateKB = Math.Round((deltaBufs * e.BufferSizeKB) / elapsedSec, 2);

            providersByLogger.TryGetValue(e.LoggerId, out var subs);

            sessions.Add(new EtwSessionInfo
            {
                Name = e.Name,
                LoggerId = e.LoggerId,
                BufferSizeKB = e.BufferSizeKB,
                NumberOfBuffers = e.NumberOfBuffers,
                FlushTimer = e.FlushTimer,
                BuffersWrittenStart = startBufs,
                BuffersWrittenEnd = e.BuffersWritten,
                LiveRateKBPerSec = rateKB,
                EventsLost = e.EventsLost,
                LogFileMode = e.LogFileMode,
                Providers = subs ?? []
            });
        }

        var ordered = sessions
            .OrderByDescending(x => x.LiveRateKBPerSec)
            .ThenByDescending(x => x.TotalWrittenMB)
            .ToList();

        return new EtwAuditData
        {
            TotalSessionCount = ordered.Count,
            TotalLiveRateKBPerSec = Math.Round(ordered.Sum(x => x.LiveRateKBPerSec), 2),
            EnumerationSucceeded = enumerationSucceeded && subscriptionsOk,
            Sessions = ordered
        };
    }

    private static unsafe Dictionary<Guid, string> EnumerateProviderNames()
    {
        var map = new Dictionary<Guid, string>();
        uint size = 0;
        uint status = EtwNative.TdhEnumerateProviders(IntPtr.Zero, ref size);
        if (status != EtwNative.ERROR_INSUFFICIENT_BUFFER || size == 0)
            return map;

        IntPtr buf = Marshal.AllocHGlobal((int)size);
        try
        {
            if (EtwNative.TdhEnumerateProviders(buf, ref size) != EtwNative.ERROR_SUCCESS)
                return map;

            var header = (EtwNative.PROVIDER_ENUMERATION_INFO*)buf;
            var entries = (EtwNative.TRACE_PROVIDER_INFO*)(buf + sizeof(EtwNative.PROVIDER_ENUMERATION_INFO));
            for (uint i = 0; i < header->NumberOfProviders; i++)
            {
                var entry = entries[i];
                if (entry.ProviderNameOffset > 0 && entry.ProviderNameOffset < size)
                {
                    var name = Marshal.PtrToStringUni(buf + (int)entry.ProviderNameOffset);
                    if (!string.IsNullOrWhiteSpace(name))
                        map[entry.ProviderGuid] = name;
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }

        return map;
    }

    private static unsafe Dictionary<uint, List<EtwProviderSubscription>> EnumerateProviderSubscriptions(
        Dictionary<Guid, string> providerNames,
        List<string> warnings,
        out bool succeeded)
    {
        var byLogger = new Dictionary<uint, List<EtwProviderSubscription>>();
        succeeded = false;
        bool complete = true;
        int guidFailures = 0;
        try
        {
            uint listSize = 0;
            uint st = EtwNative.EnumerateTraceGuidsEx(EtwNative.TraceGuidQueryList, IntPtr.Zero, 0, IntPtr.Zero, 0, out listSize);
            if (st != EtwNative.ERROR_INSUFFICIENT_BUFFER || listSize == 0)
            {
                warnings.Add($"EnumerateTraceGuidsEx list query failed (status {st}); ETW subscription coverage is incomplete.");
                return byLogger;
            }

            IntPtr listBuf = Marshal.AllocHGlobal((int)listSize);
            try
            {
                if (EtwNative.EnumerateTraceGuidsEx(EtwNative.TraceGuidQueryList, IntPtr.Zero, 0, listBuf, listSize, out listSize) != EtwNative.ERROR_SUCCESS)
                {
                    warnings.Add("EnumerateTraceGuidsEx list query failed; ETW subscription coverage is incomplete.");
                    return byLogger;
                }

                int guidCount = (int)(listSize / (uint)sizeof(Guid));
                var guids = (Guid*)listBuf;

                uint infoBufSize = 16384;
                IntPtr infoBuf = Marshal.AllocHGlobal((int)infoBufSize);
                try
                {
                    for (int i = 0; i < guidCount; i++)
                    {
                        Guid g = guids[i];
                        uint ret = EtwNative.EnumerateTraceGuidsEx(
                            EtwNative.TraceGuidQueryInfo,
                            (IntPtr)(&g),
                            (uint)sizeof(Guid),
                            infoBuf,
                            infoBufSize,
                            out uint needed);

                        if (ret == EtwNative.ERROR_INSUFFICIENT_BUFFER && needed > infoBufSize)
                        {
                            Marshal.FreeHGlobal(infoBuf);
                            infoBufSize = needed + 4096;
                            infoBuf = Marshal.AllocHGlobal((int)infoBufSize);
                            ret = EtwNative.EnumerateTraceGuidsEx(
                                EtwNative.TraceGuidQueryInfo,
                                (IntPtr)(&g),
                                (uint)sizeof(Guid),
                                infoBuf,
                                infoBufSize,
                                out needed);
                        }

                        if (ret != EtwNative.ERROR_SUCCESS || needed < (uint)sizeof(EtwNative.TRACE_GUID_INFO))
                        {
                            guidFailures++;
                            complete = false;
                            continue;
                        }

                        var guidInfo = (EtwNative.TRACE_GUID_INFO*)infoBuf;
                        if (guidInfo->InstanceCount == 0)
                            continue;

                        IntPtr bufEnd = infoBuf + (int)needed;
                        IntPtr instPtr = infoBuf + sizeof(EtwNative.TRACE_GUID_INFO);
                        for (uint instIdx = 0; instIdx < guidInfo->InstanceCount; instIdx++)
                        {
                            if (instPtr + sizeof(EtwNative.TRACE_PROVIDER_INSTANCE_INFO) > bufEnd)
                            {
                                complete = false;
                                break;
                            }
                            var inst = (EtwNative.TRACE_PROVIDER_INSTANCE_INFO*)instPtr;
                            if (inst->EnableCount > 0)
                            {
                                IntPtr enableBase = instPtr + sizeof(EtwNative.TRACE_PROVIDER_INSTANCE_INFO);
                                if (enableBase + (long)inst->EnableCount * sizeof(EtwNative.TRACE_ENABLE_INFO) > bufEnd)
                                {
                                    complete = false;
                                }
                                else
                                {
                                    var enablePtr = (EtwNative.TRACE_ENABLE_INFO*)enableBase;
                                    for (uint eIdx = 0; eIdx < inst->EnableCount; eIdx++)
                                    {
                                        var ei = enablePtr[eIdx];
                                        if (ei.IsEnabled == 0)
                                            continue;

                                        providerNames.TryGetValue(g, out var tdhName);
                                        string resolved = KnownCatalog.ResolveProviderName(g, tdhName);

                                        if (!byLogger.TryGetValue(ei.LoggerId, out var list))
                                        {
                                            list = new List<EtwProviderSubscription>();
                                            byLogger[ei.LoggerId] = list;
                                        }

                                        // Deduplicate same provider on same logger
                                        bool exists = false;
                                        foreach (var existing in list)
                                        {
                                            if (existing.ProviderId == g)
                                            {
                                                exists = true;
                                                break;
                                            }
                                        }
                                        if (!exists)
                                        {
                                            list.Add(new EtwProviderSubscription
                                            {
                                                ProviderId = g,
                                                ProviderName = resolved,
                                                Level = ei.Level,
                                                MatchAnyKeyword = ei.MatchAnyKeyword,
                                                MatchAllKeyword = ei.MatchAllKeyword
                                            });
                                        }
                                    }
                                }
                            }

                            if (inst->NextOffset == 0)
                                break;
                            instPtr += (int)inst->NextOffset;
                        }
                    }

                    if (guidFailures > 0)
                        warnings.Add($"EnumerateTraceGuidsEx info query failed for {guidFailures} provider GUID(s); ETW subscription coverage is incomplete.");
                    succeeded = complete;
                }
                finally
                {
                    Marshal.FreeHGlobal(infoBuf);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(listBuf);
            }
        }
        catch (Exception ex)
        {
            succeeded = false;
            warnings.Add($"ETW provider subscription enumeration failed: {ex.Message}");
        }

        // Order notable/high-volume providers first per logger
        foreach (var kv in byLogger)
        {
            kv.Value.Sort((a, b) =>
            {
                int hv = KnownCatalog.IsHighVolumeProvider(b.ProviderId, b.ProviderName)
                    .CompareTo(KnownCatalog.IsHighVolumeProvider(a.ProviderId, a.ProviderName));
                if (hv != 0) return hv;
                int lvl = b.Level.CompareTo(a.Level);
                return lvl != 0 ? lvl : string.Compare(a.ProviderName, b.ProviderName, StringComparison.OrdinalIgnoreCase);
            });
        }

        return byLogger;
    }

    private static Dictionary<int, RawProcSample> CaptureProcesses()
    {
        var map = new Dictionary<int, RawProcSample>();
        foreach (var proc in Process.GetProcesses())
        {
            using (proc)
            {
                try
                {
                    int pid = proc.Id;
                    string name = proc.ProcessName;
                    TimeSpan cpu = TimeSpan.Zero;
                    try { cpu = proc.TotalProcessorTime; } catch { }

                    long priv = 0, ws = 0;
                    int threads = 0, handles = 0;
                    try { priv = proc.PrivateMemorySize64; } catch { }
                    try { ws = proc.WorkingSet64; } catch { }
                    try { threads = proc.Threads.Count; } catch { }
                    try { handles = proc.HandleCount; } catch { }

                    ulong otherOps = 0, otherBytes = 0, rwOps = 0;
                    long creationTicks = 0;
                    if (pid > 4)
                    {
                        IntPtr hProc = Kernel32.OpenProcess(Kernel32.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                        if (hProc != IntPtr.Zero)
                        {
                            try
                            {
                                if (Kernel32.GetProcessIoCounters(hProc, out var io))
                                {
                                    otherOps = io.OtherOperationCount;
                                    otherBytes = io.OtherTransferCount;
                                    rwOps = io.ReadOperationCount + io.WriteOperationCount;
                                }

                                if (Kernel32.GetProcessTimes(hProc, out var ct, out _, out _, out _))
                                    creationTicks = ct.ToInt64();
                            }
                            finally
                            {
                                Kernel32.CloseHandle(hProc);
                            }
                        }
                    }

                    map[pid] = new RawProcSample(pid, name, creationTicks, cpu, priv, ws, threads, handles, otherOps, otherBytes, rwOps);
                }
                catch
                {
                    // Process exited during enumeration
                }
            }
        }
        return map;
    }

    private static unsafe ProcessAncestryNode? QueryProcessAncestryNode(int pid)
    {
        if (pid <= 4)
            return null;

        IntPtr hProc = Kernel32.OpenProcess(Kernel32.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc == IntPtr.Zero)
            return null;

        try
        {
            if (NtDll.NtQueryInformationProcess(
                    hProc,
                    NtDll.ProcessBasicInformation,
                    out var pbi,
                    (uint)sizeof(NtDll.PROCESS_BASIC_INFORMATION),
                    out _) != 0)
            {
                return null;
            }

            if (!Kernel32.GetProcessTimes(hProc, out var creationTime, out _, out _, out _))
                return null;

            long creationTicks = creationTime.ToInt64();
            if (creationTicks <= 0)
                return null;

            int parentPid = pbi.InheritedFromUniqueProcessId is > 0 and <= int.MaxValue
                ? (int)pbi.InheritedFromUniqueProcessId
                : 0;

            string name = "";
            const int bufferChars = 1024;
            uint len = bufferChars;
            char* buf = stackalloc char[bufferChars];
            if (Kernel32.QueryFullProcessImageNameW(hProc, 0, buf, ref len) && len > 0 && len <= bufferChars)
            {
                string fullPath = new string(buf, 0, (int)len);
                name = Path.GetFileNameWithoutExtension(fullPath);
            }

            return new ProcessAncestryNode(pid, parentPid, name, creationTicks);
        }
        finally
        {
            Kernel32.CloseHandle(hProc);
        }
    }

    private static ProcessAuditData BuildProcessAudit(
        Dictionary<int, RawProcSample> start,
        Dictionary<int, RawProcSample> end,
        double elapsedSec,
        int selfPid,
        IReadOnlyDictionary<int, long> excludedObservers)
    {
        int lpCount = Math.Max(1, Environment.ProcessorCount);
        var samples = new List<ProcessSample>(end.Count);

        foreach (var kv in end)
        {
            var e = kv.Value;
            double liveCpuPct = 0;
            double ioOtherOpsSec = 0;
            double ioOtherKBSec = 0;
            double ioRwOpsSec = 0;

            if (start.TryGetValue(kv.Key, out var s)
                && string.Equals(s.Name, e.Name, StringComparison.OrdinalIgnoreCase)
                && (s.CreationTimeTicks == 0 || e.CreationTimeTicks == 0 || s.CreationTimeTicks == e.CreationTimeTicks))
            {
                double deltaCpuSec = Math.Max(0, (e.TotalCpu - s.TotalCpu).TotalSeconds);
                liveCpuPct = (deltaCpuSec / (elapsedSec * lpCount)) * 100.0;

                if (e.IoOtherOps >= s.IoOtherOps)
                    ioOtherOpsSec = (e.IoOtherOps - s.IoOtherOps) / elapsedSec;
                if (e.IoOtherBytes >= s.IoOtherBytes)
                    ioOtherKBSec = ((e.IoOtherBytes - s.IoOtherBytes) / 1024.0) / elapsedSec;
                if (e.IoRwOps >= s.IoRwOps)
                    ioRwOpsSec = (e.IoRwOps - s.IoRwOps) / elapsedSec;
            }

            samples.Add(new ProcessSample
            {
                Pid = e.Pid,
                Name = e.Name,
                LiveCpuPercent = Math.Round(liveCpuPct, 3),
                CumulativeCpuSeconds = Math.Round(e.TotalCpu.TotalSeconds, 1),
                PrivateMemoryMiB = Math.Round(e.PrivateBytes / (1024.0 * 1024.0), 1),
                WorkingSetMiB = Math.Round(e.WorkingSet / (1024.0 * 1024.0), 1),
                Threads = e.Threads,
                Handles = e.Handles,
                IoOtherOpsPerSec = Math.Round(ioOtherOpsSec, 1),
                IoOtherKBPerSec = Math.Round(ioOtherKBSec, 1),
                IoReadWriteOpsPerSec = Math.Round(ioRwOpsSec, 1)
            });
        }

        var activeExcluded = ProcessObserverFilter.FilterActiveExcludedPids(
            selfPid,
            excludedObservers,
            pid => end.TryGetValue(pid, out var sample) ? sample.CreationTimeTicks : null);

        var reported = samples.Where(x => !activeExcluded.Contains(x.Pid)).ToList();
        var presentAtSampleEnd = end.Keys.ToHashSet();
        int launcherAncestorCount = ProcessObserverFilter.CountReportingLauncherAncestors(
            activeExcluded,
            selfPid,
            presentAtSampleEnd);

        return new ProcessAuditData
        {
            TotalProcessCount = samples.Count,
            TotalThreadCount = samples.Sum(x => x.Threads),
            TotalHandleCount = samples.Sum(x => x.Handles),
            ExcludedObserverPids = activeExcluded.OrderBy(p => p).ToList(),
            ObserverExclusionPolicy = ProcessObserverFilter.LauncherAncestorsExclusionPolicy,
            ObserverExclusionLauncherCount = launcherAncestorCount,
            TopByLiveCpu = reported.Where(x => x.Pid > 0).OrderByDescending(x => x.LiveCpuPercent).Take(12).ToList(),
            TopByIoOtherOps = reported.Where(x => x.Pid > 4).OrderByDescending(x => x.IoOtherOpsPerSec).Take(12).ToList(),
            TopByCumulativeCpu = reported.Where(x => x.Pid > 0).OrderByDescending(x => x.CumulativeCpuSeconds).Take(12).ToList(),
            TopByPrivateMemory = reported.Where(x => x.Pid > 0).OrderByDescending(x => x.PrivateMemoryMiB).Take(12).ToList()
        };
    }
}
