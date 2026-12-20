using System.Numerics;
using System.Text;
using WinPerfAudit.Core.Models;

namespace WinPerfAudit.Core.Analysis;

public static class RuleEngine
{
    /// <summary>
    /// Registry paging configuration suggests no pagefile, but live commit/pagefile size could not be measured.
    /// </summary>
    public static bool IsMem001EvaluationIncomplete(MemoryData mem) =>
        mem.PagingConfigurationAvailable
        && !mem.SystemCommitAvailable
        && !mem.AutomaticManagedPagefile
        && mem.ConfiguredPagingFiles.Count == 0;

    /// <summary>
    /// Observed paging registry configuration rules out a disabled pagefile (MEM-001), even without live commit metrics.
    /// </summary>
    public static bool Mem001RuledOutByRegistry(MemoryData mem) =>
        mem.PagingConfigurationAvailable
        && (mem.AutomaticManagedPagefile || mem.ConfiguredPagingFiles.Count > 0);

    public static AuditSnapshot Evaluate(AuditSnapshot snapshot)
    {
        var findings = new List<AuditFinding>();

        EvaluateDriverVerifier(snapshot, findings);
        EvaluateMemoryAndPagefile(snapshot, findings);
        EvaluateEtwSessions(snapshot, findings);
        EvaluateCpuAndInterrupts(snapshot, findings);
        EvaluateProcesses(snapshot, findings);
        EvaluateCpuBoost(snapshot, findings);
        EvaluateStorageAndPool(snapshot, findings);
        EvaluateSystemHygiene(snapshot, findings);

        var linked = LinkSymptomsToRootCauses(findings);
        var ordered = linked
            .OrderByDescending(f => f.Severity)
            .ThenBy(f => f.Id, StringComparer.Ordinal)
            .ToList();

        var score = ComputeHealthScore(ordered);

        return snapshot with
        {
            Findings = ordered,
            HealthScore = score
        };
    }

    internal static int ComputeHealthScore(IReadOnlyList<AuditFinding> findings)
    {
        int penalty = 0;
        foreach (var finding in findings)
        {
            penalty += finding.Severity switch
            {
                Severity.Critical => 25,
                Severity.High => 14,
                Severity.Medium => 7,
                Severity.Low => 3,
                _ => 0
            };
        }

        return Math.Clamp(100 - penalty, 0, 100);
    }

    private static void EvaluateDriverVerifier(AuditSnapshot s, List<AuditFinding> findings)
    {
        var dv = s.DriverVerifier;
        if (!dv.IsActive && !dv.RegistryConfigured)
            return;

        uint effectiveFlags = dv.LiveFlags != 0 ? dv.LiveFlags : dv.RegistryFlags;
        var decoded = dv.DecodedFlags.Count > 0 ? dv.DecodedFlags : VerifierFlagDecoder.Decode(effectiveFlags);
        bool severeFlags = VerifierFlagDecoder.HasSevereOverheadFlags(effectiveFlags);

        var evidence = new List<string>
        {
            $"Active: {dv.IsActive}, Registry configured: {dv.RegistryConfigured}",
            $"Flags: 0x{effectiveFlags:X8}" + (decoded.Count > 0 ? $" ({string.Join(", ", decoded.Select(d => d.Name))})" : ""),
            $"Verified drivers ({dv.VerifiedDrivers.Count}): {(dv.VerifiedDrivers.Count > 0 ? string.Join(", ", dv.VerifiedDrivers) : "(all or unspecified)")}"
        };

        if (dv.TrimCount is > 0)
            evidence.Add($"Verifier forced memory trims: {dv.TrimCount.Value:N0}");

        var viPool = s.KernelPool.TopNonPagedTags
            .Where(t => t.Tag.StartsWith("Vi", StringComparison.Ordinal))
            .Sum(t => t.NonPagedMiB);
        if (viPool > 1.0)
            evidence.Add($"Driver Verifier kernel pool overhead (Vi* tags): {viPool:F1} MiB Non-Paged");

        findings.Add(new AuditFinding
        {
            Id = "DV-001",
            Severity = dv.IsActive && severeFlags ? Severity.Critical : Severity.High,
            Category = "Driver Verifier",
            Title = dv.IsActive
                ? "Driver Verifier is actively enabled in the kernel"
                : "Driver Verifier is configured in the registry for next boot",
            Summary = dv.IsActive
                ? (severeFlags
                    ? "High-overhead Driver Verifier flags (such as Force IRQL Checking, Special Pool, Delay Fuzzing, or Force Pending I/O) are active. This causes massive kernel CPU burn, continuous page-fault storms, and system-wide stutter."
                    : "Driver Verifier is enabled. Unless you are actively stress-testing a kernel driver, leaving it enabled adds persistent kernel and memory overhead.")
                : "Driver Verifier settings are present in the registry for the next boot. Live kernel overhead was not confirmed; re-run elevated after reboot to verify whether these flags are active.",
            Evidence = evidence,
            RemediationSteps =
            [
                "Driver Verifier is a developer stress-test mode. It should not stay enabled for everyday use.",
                "Open Windows Terminal or Command Prompt as Administrator.",
                "Run the command below to turn Driver Verifier off.",
                "Save your work, then use Start -> Power -> Restart. Do not use Shut Down: Windows Fast Startup can skip a full kernel reset.",
                "After Restart, wait about two minutes with the desktop idle, then run winperf-audit again."
            ],
            RemediationCommands = ["verifier /reset"],
            RequiresAdmin = true,
            RequiresReboot = true
        });
    }

    private static void EvaluateMemoryAndPagefile(AuditSnapshot s, List<AuditFinding> findings)
    {
        var mem = s.Memory;

        if (mem.PagingConfigurationAvailable
            && mem.SystemCommitAvailable
            && !mem.AutomaticManagedPagefile
            && mem.ConfiguredPagingFiles.Count == 0
            && mem.ActivePagefileSizeMiB < 1.0)
        {
            findings.Add(new AuditFinding
            {
                Id = "MEM-001",
                Severity = Severity.Critical,
                Category = "Memory & Paging",
                Title = "Windows pagefile is completely disabled",
                Summary = "With no pagefile, the system commit limit equals physical RAM alone. Any memory spike can exhaust commit and crash DWM, browsers, or background services (0xc00001ad / Event ID 2004).",
                Evidence =
                [
                    "AutomaticManagedPagefile = false",
                    "Configured PagingFiles = []",
                    $"Current commit: {mem.CommitUsedMiB / 1024.0:F2} / {mem.CommitLimitMiB / 1024.0:F2} GiB ({mem.CommitPercent:F1}%)"
                ],
                RemediationSteps =
                [
                    "Windows still needs a pagefile even when the PC has plenty of RAM. The pagefile raises the commit limit so apps can reserve memory without crashing.",
                    "Press Win+R, type sysdm.cpl, and press Enter.",
                    "Open the Advanced tab, then under Performance click Settings.",
                    "Open the Advanced tab, then under Virtual memory click Change.",
                    "Check Automatically manage paging file size for all drives, click OK, and close the dialogs.",
                    "Save your work, then use Start -> Power -> Restart. Do not use Shut Down: Windows Fast Startup can skip a full kernel reset.",
                    "The optional PowerShell command below turns the same system-managed pagefile setting back on. Run it in an Administrator terminal, then Restart."
                ],
                RemediationCommands =
                [
                    PowerShellEncodedCommand("$cs = Get-CimInstance Win32_ComputerSystem; Set-CimInstance -InputObject $cs -Property @{ AutomaticManagedPagefile = $true }")
                ],
                RequiresAdmin = true,
                RequiresReboot = true
            });
        }

        bool highCommit = mem.SystemCommitAvailable && mem.CommitPercent >= 80.0;
        bool lowPhysical = mem.AvailablePhysicalMiB > 0 && mem.AvailablePhysicalMiB < 1536.0;
        if (highCommit || lowPhysical)
        {
            findings.Add(new AuditFinding
            {
                Id = "MEM-002",
                Severity = (mem.SystemCommitAvailable && mem.CommitPercent >= 85.0) || (lowPhysical && mem.AvailablePhysicalMiB < 512.0)
                    ? Severity.Critical
                    : Severity.High,
                Category = "Memory & Paging",
                Title = $"High idle memory pressure ({mem.CommitPercent:F1}% commit used)",
                Summary = "System commit or available physical memory has very little headroom at idle, increasing paging latency and OOM risk under normal workloads.",
                Evidence =
                [
                    $"Commit: {mem.CommitUsedMiB / 1024.0:F2} / {mem.CommitLimitMiB / 1024.0:F2} GiB ({mem.CommitPercent:F1}%)",
                    $"Available physical RAM: {mem.AvailablePhysicalMiB / 1024.0:F2} GiB / {mem.TotalPhysicalMiB / 1024.0:F2} GiB",
                    $"Memory Compression Working Set: {mem.MemoryCompressionWorkingSetMiB:F0} MiB"
                ],
                RemediationSteps =
                [
                    "If MEM-001 is also listed, restore the pagefile first, Restart, and run the audit again.",
                    "Open the HTML report's Processes tab and look at Top Processes by Private Memory.",
                    "Open Task Manager, then Startup apps, and disable launch-at-startup for heavy apps you do not need immediately.",
                    "Close unused browsers, games, and creative apps, then wait a minute and re-run the audit.",
                    "If idle memory stays high after closing extras, this PC may simply need more RAM for the workload you run."
                ]
            });
        }

        if (mem.OomEvent2004Count7Days > 0 || mem.CommitCrashCount7Days > 0)
        {
            var ev = new List<string>
            {
                $"Resource-Exhaustion-Detector (Event ID 2004) in last 7 days: {mem.OomEvent2004Count7Days}",
                $"Application commit-exhaustion crashes (0xc00001ad) in last 7 days: {mem.CommitCrashCount7Days}"
            };
            ev.AddRange(mem.RecentOomEvents.Take(4).Select(e => $"{e.TimestampUtc:yyyy-MM-dd HH:mm}Z [{e.Source} #{e.EventId}] {e.Summary}"));

            findings.Add(new AuditFinding
            {
                Id = "MEM-003",
                Severity = mem.OomEvent2004Count7Days >= 3 || mem.CommitCrashCount7Days > 0 ? Severity.High : Severity.Medium,
                Category = "Memory & Paging",
                Title = $"Recent virtual memory exhaustion events detected ({mem.OomEvent2004Count7Days} OOM warnings)",
                Summary = "Windows logged low-virtual-memory exhaustion events in the past 7 days, indicating processes hit the commit limit.",
                Evidence = ev,
                RemediationSteps =
                [
                    "If MEM-001 is also listed, restore the pagefile first. A disabled pagefile is a common cause of these events.",
                    "The optional command below lists the newest Event ID 2004 warnings. Read which process names Windows blamed for using the most memory.",
                    "Close or update those apps, disable unneeded Startup apps in Task Manager, and keep the pagefile system-managed.",
                    "After a Restart, these historical events can remain in the 7-day log even after the underlying problem is fixed. Confirm with a new idle audit and, if needed, wait for the 7-day window to pass."
                ],
                RemediationCommands =
                [
                    "wevtutil qe System /q:\"*[System[Provider[@Name='Microsoft-Windows-Resource-Exhaustion-Detector'] and EventID=2004]]\" /c:5 /rd:true /f:text"
                ]
            });
        }

        var pf = s.PerfCounters.PageFaultsPerSec.Avg;
        var tf = s.PerfCounters.TransitionFaultsPerSec.Avg;
        var pr = s.PerfCounters.PageReadsPerSec.Avg;
        if (pf >= 12000.0 || pr >= 100.0)
        {
            findings.Add(new AuditFinding
            {
                Id = "MEM-004",
                Severity = pf >= 25000.0 ? Severity.Critical : Severity.High,
                Category = "Memory & Paging",
                Title = $"Elevated idle page fault storm ({pf:N0} faults/sec)",
                Summary = "An idle Windows desktop should typically generate < 5,000 page faults/sec. Extreme transition fault rates usually point to Driver Verifier Force IRQL Checking or aggressive working-set trimming.",
                Evidence =
                [
                    $"Page Faults/sec: avg {pf:N0} (p50 {s.PerfCounters.PageFaultsPerSec.P50:N0}, max {s.PerfCounters.PageFaultsPerSec.Max:N0})",
                    $"Transition Faults/sec: avg {tf:N0} (p50 {s.PerfCounters.TransitionFaultsPerSec.P50:N0})",
                    $"Hard Page Reads/sec: avg {pr:F1}"
                ],
                RemediationSteps =
                [
                    "A page-fault storm at idle is usually a side effect, not a separate problem to chase first.",
                    "If DV-001 is listed, turn Driver Verifier off, Restart, and run the audit again before changing anything else.",
                    "Close memory-heavy apps and any leftover tracing or overlay tools, then re-check.",
                    "If the storm remains after root-cause findings are gone, look at busy processes in the HTML report and update chipset, storage, and GPU drivers."
                ]
            });
        }
    }

    private static void EvaluateEtwSessions(AuditSnapshot s, List<AuditFinding> findings)
    {
        foreach (var session in s.Etw.Sessions ?? [])
        {
            var badProviders = session.Providers.Where(IsOverSubscribedProvider).ToList();
            double buffersPerSec = session.BufferSizeKB > 0
                ? session.LiveRateKBPerSec / session.BufferSizeKB
                : 0;
            bool sustainedFlushRate = session.LiveRateKBPerSec >= 500.0 && buffersPerSec >= 8.0;
            bool runawayFlushRate = session.LiveRateKBPerSec >= 2000.0 && buffersPerSec >= 16.0;
            bool builtIn = KnownCatalog.IsBuiltInWindowsSession(session.Name);
            bool highRate = builtIn
                ? runawayFlushRate || (sustainedFlushRate && badProviders.Count > 0)
                : sustainedFlushRate;

            if (!highRate && badProviders.Count == 0)
                continue;

            var severity = session.LiveRateKBPerSec >= 2000.0 && (highRate || badProviders.Count > 0)
                ? Severity.Critical
                : (highRate || badProviders.Any(p => p.ProviderId == KnownCatalog.Win32kProvider || p.ProviderId == KnownCatalog.NtKernelTraceProvider))
                    ? Severity.High
                    : Severity.Medium;

            var evidence = new List<string>
            {
                $"Session: '{session.Name}' (LoggerId={session.LoggerId}, BufferSize={session.BufferSizeKB} KB, RealTime={session.IsRealTime})",
                $"Live idle throughput: {session.LiveRateKBPerSec:F1} KB/s ({session.LiveRateKBPerSec / 1024.0:F2} MB/s, +{session.DeltaBuffers} buffers, {buffersPerSec:F2} buffers/s)",
                $"Cumulative volume since start: {session.TotalWrittenMB:N1} MB ({session.BuffersWrittenEnd:N0} buffers, EventsLost={session.EventsLost})"
            };

            if (session.FlushTimer == 1)
                evidence.Add("Rate counts full flushed buffer capacity (flush timer 1s), not payload bytes.");

            if (session.NumberOfBuffers > 0)
                evidence.Add($"Allocated session buffers: {session.AllocatedBufferMiB:F2} MiB ({session.NumberOfBuffers} x {session.BufferSizeKB} KB)");

            foreach (var p in badProviders)
            {
                evidence.Add($"Over-subscribed provider: {p.ProviderName} (Level={p.Level}, KeywordsAny=0x{p.MatchAnyKeyword:X16})");
            }

            bool safeName = IsSafeEtwSessionName(session.Name);
            KnownCatalog.KnownTelemetrySessions.TryGetValue(session.Name, out var known);
            if (known is not null)
            {
                evidence.Add($"Known vendor telemetry owner: {known.Vendor}");
                evidence.Add($"Related services to inspect (verify ownership before changing start type): {string.Join(", ", known.RelatedServices)}");
            }

            var steps = new List<string>
            {
                "ETW sessions are background diagnostic recorders. A noisy recorder can keep the CPU and disk busy even when the desktop looks idle."
            };
            var remediation = new List<string>();

            if (safeName)
                remediation.Add($"logman query \"{session.Name}\" -ets");
            else
            {
                remediation.Add("logman query -ets");
                steps.Add("This session name contains characters that are unsafe to paste into a command, so the query below lists every recorder instead of naming this one.");
            }

            if (builtIn)
            {
                steps.Add("This is a built-in Windows recorder. Do not stop it and do not disable Windows services you do not recognize.");
                steps.Add("Close any leftover profiling, overlay, or debugging tools, Restart, and run the audit again. If the finding remains, keep the JSON snapshot for a later support request.");
            }
            else if (known is not null)
            {
                steps.AddRange(known.UserGuidance);
                foreach (var svc in known.RelatedServices)
                {
                    if (IsSafeEtwSessionName(svc))
                        remediation.Add($"sc.exe query \"{svc}\"");
                }
            }
            else if (safeName)
            {
                steps.Add($"Identify the app that owns '{session.Name}'. Search the session name on the web, or match it to a recently installed overlay, RGB, capture, or vendor utility.");
                steps.Add("Update or uninstall that app if you do not need it. Do not disable Windows services you do not recognize.");
                steps.Add("The optional stop command is temporary and lasts only until the next Restart. Prefer fixing or removing the owning app.");
                remediation.Add($"logman stop \"{session.Name}\" -ets");
            }
            else
            {
                steps.Add("Identify the owning app from the session list, then update or uninstall that app if you do not need it.");
                steps.Add("Do not disable Windows services you do not recognize.");
            }

            findings.Add(new AuditFinding
            {
                Id = $"ETW-SES-{SanitizeId(session.Name)}",
                Severity = severity,
                Category = "ETW Tracing",
                Title = highRate
                    ? $"Runaway idle ETW session '{session.Name}' ({session.LiveRateKBPerSec:F0} KB/s)"
                    : $"Over-subscribed kernel ETW session '{session.Name}'",
                Summary = badProviders.Count > 0
                    ? $"ETW session '{session.Name}' enables high-volume kernel provider(s) ({string.Join(", ", badProviders.Select(p => p.ProviderName))}) with verbose level or wildcard keywords, forcing continuous kernel event serialization even at idle."
                    : $"ETW session '{session.Name}' is streaming {session.LiveRateKBPerSec:F1} KB/s of trace buffers while the machine is idle ({session.TotalWrittenMB:N0} MB total).",
                Evidence = evidence,
                RemediationSteps = steps,
                RemediationCommands = remediation,
                RequiresAdmin = true
            });
        }

        var etwPool = s.KernelPool.TopNonPagedTags.FirstOrDefault(t => t.Tag == "EtwB");
        bool manySessions = s.Etw.TotalSessionCount >= 55;
        bool heavyPool = etwPool is not null && etwPool.NonPagedMiB >= 140.0;
        if (manySessions || heavyPool)
        {
            (string title, string summary) = (manySessions, heavyPool) switch
            {
                (true, true) => (
                    $"Elevated ETW session count and kernel buffer pool ({s.Etw.TotalSessionCount} sessions, {etwPool!.NonPagedMiB:F1} MiB EtwB)",
                    "A large number of concurrent ETW sessions and oversized session buffer allocations increase non-paged kernel memory (EtwB) usage and event dispatch overhead."),
                (true, false) => (
                    $"Elevated active ETW session count ({s.Etw.TotalSessionCount} sessions)",
                    "A large number of concurrent ETW sessions increases kernel event dispatch overhead and non-paged buffer pool (EtwB) pressure."),
                _ => (
                    $"Elevated ETW kernel buffer pool ({etwPool!.NonPagedMiB:F1} MiB EtwB)",
                    "Large ETW session buffer allocations are consuming elevated non-paged kernel memory (EtwB); inspect the top buffer allocations below.")
            };

            var evidence = new List<string>
            {
                $"Active ETW sessions: {s.Etw.TotalSessionCount}",
                $"Combined live ETW idle rate: {s.Etw.TotalLiveRateKBPerSec:F1} KB/s",
                etwPool is not null ? $"EtwB Non-Paged Pool: {etwPool.NonPagedMiB:F1} MiB" : "EtwB pool tag not in top list"
            };
            evidence.AddRange((s.Etw.Sessions ?? [])
                .Where(x => x.AllocatedBufferMiB > 0)
                .OrderByDescending(x => x.AllocatedBufferMiB)
                .Take(5)
                .Select(x => $"Top buffer allocation: '{x.Name}' {x.AllocatedBufferMiB:F2} MiB ({x.NumberOfBuffers} x {x.BufferSizeKB} KB)"));

            findings.Add(new AuditFinding
            {
                Id = "ETW-003",
                Severity = Severity.Low,
                Category = "ETW Tracing",
                Title = title,
                Summary = summary,
                Evidence = evidence,
                RemediationSteps =
                [
                    "A high recorder count is often leftover vendor or overlay software, not a Windows failure.",
                    "Fix any ETW-SES findings first. Those name the noisy recorders.",
                    "The optional command below lists active recorders. Do not stop built-in Windows sessions, and do not disable services you do not recognize.",
                    "Uninstall unused capture, overlay, RGB, or telemetry apps, Restart, and run the audit again."
                ],
                RemediationCommands = ["logman query -ets"],
                RequiresAdmin = true
            });
        }
    }

    private static bool IsOverSubscribedProvider(EtwProviderSubscription p)
    {
        if (!KnownCatalog.IsHighVolumeProvider(p.ProviderId, p.ProviderName))
            return false;

        const ulong channelMask = 0xFFFF_0000_0000_0000UL;
        ulong effective = GetEffectiveKeywordMask(p, out bool unrestrictedWildcard);

        if (unrestrictedWildcard)
            return true;

        if (effective == 0)
            return false;

        ulong lower48 = effective & ~channelMask;
        if (lower48 == 0)
            return false;

        return p.Level >= 5 && BitOperations.PopCount(lower48) >= 8;
    }

    private static ulong GetEffectiveKeywordMask(EtwProviderSubscription p, out bool unrestrictedWildcard)
    {
        unrestrictedWildcard = false;

        if (p.MatchAllKeyword == 0)
        {
            if (p.MatchAnyKeyword == 0 || p.MatchAnyKeyword == ulong.MaxValue)
            {
                unrestrictedWildcard = true;
                return p.MatchAnyKeyword;
            }

            return p.MatchAnyKeyword;
        }

        ulong matchAny = p.MatchAnyKeyword == 0 ? ulong.MaxValue : p.MatchAnyKeyword;
        if (matchAny == ulong.MaxValue)
            return p.MatchAllKeyword;

        if ((p.MatchAllKeyword & p.MatchAnyKeyword) == p.MatchAnyKeyword)
            return p.MatchAnyKeyword;

        return p.MatchAllKeyword & p.MatchAnyKeyword;
    }

    private static void EvaluateCpuAndInterrupts(AuditSnapshot s, List<AuditFinding> findings)
    {
        var priv = s.PerfCounters.PrivilegedTimePercent.Avg;
        var total = s.PerfCounters.ProcessorTimePercent.Avg;
        var dpc = s.PerfCounters.DpcTimePercent.Avg;
        var isr = s.PerfCounters.InterruptTimePercent.Avg;

        if (priv >= 5.0 || total >= 15.0 || (dpc + isr) >= 1.5)
        {
            var sev = (priv >= 10.0 || (dpc + isr) >= 4.0) ? Severity.Critical : Severity.High;
            findings.Add(new AuditFinding
            {
                Id = "CPU-001",
                Severity = sev,
                Category = "CPU & Kernel",
                Title = $"Elevated idle CPU / kernel overhead (Total {total:F1}%, Kernel {priv:F1}%)",
                Summary = "An idle desktop should normally sit below ~3% total CPU and < 1.5% kernel CPU. High kernel/DPC time points to a noisy driver, Driver Verifier, or heavy real-time ETW/filter activity.",
                Evidence =
                [
                    $"% Processor Time: avg {total:F2}% (p50 {s.PerfCounters.ProcessorTimePercent.P50:F2}%, max {s.PerfCounters.ProcessorTimePercent.Max:F2}%)",
                    $"% Privileged (Kernel) Time: avg {priv:F2}% (max {s.PerfCounters.PrivilegedTimePercent.Max:F2}%)",
                    $"% DPC Time: avg {dpc:F3}%, % Interrupt Time: avg {isr:F3}%"
                ],
                RemediationSteps =
                [
                    "Confirm the PC was truly idle during the scan: no game, stream, Windows Update, file copy, or antivirus scan.",
                    "If DV-001 or any ETW-SES finding is listed, fix those first, Restart, and run the audit again.",
                    "Check the HTML report for busy processes and close or update the owning apps.",
                    "If kernel, DPC, or interrupt time stays high with no noisy app, update GPU, network, audio, and chipset drivers from the PC or motherboard maker."
                ]
            });
        }

        var ctx = s.PerfCounters.ContextSwitchesPerSec.Avg;
        if (ctx >= 35000.0)
        {
            findings.Add(new AuditFinding
            {
                Id = "CPU-002",
                Severity = ctx >= 70000.0 ? Severity.High : Severity.Medium,
                Category = "CPU & Kernel",
                Title = $"High idle context switch rate ({ctx:N0} /sec)",
                Summary = "Excessive thread context switching at idle indicates tight polling loops, high-frequency timers, or busy kernel trace consumers.",
                Evidence =
                [
                    $"Context Switches/sec: avg {ctx:N0} (p50 {s.PerfCounters.ContextSwitchesPerSec.P50:N0}, max {s.PerfCounters.ContextSwitchesPerSec.Max:N0})",
                    $"Processor Queue Length: avg {s.PerfCounters.ProcessorQueueLength.Avg:F2}"
                ],
                RemediationSteps =
                [
                    "Confirm the PC was truly idle during the scan.",
                    "If DV-001, ETW-SES, or PROC findings are listed, fix those first, Restart, and run the audit again.",
                    "Close overlay, RGB, capture, and hardware-monitor tools that poll devices many times per second.",
                    "If the rate stays high after those apps are closed, update chipset and device drivers from the PC or motherboard maker."
                ]
            });
        }
    }

    private static void EvaluateProcesses(AuditSnapshot s, List<AuditFinding> findings)
    {
        var excludedPids = s.Processes.ExcludedObserverPids is { Count: > 0 }
            ? new HashSet<int>(s.Processes.ExcludedObserverPids)
            : null;

        bool IsEligible(ProcessSample p) =>
            p.Pid > 4 && (excludedPids is null || !excludedPids.Contains(p.Pid));

        foreach (var proc in (s.Processes.TopByIoOtherOps ?? []).Where(p => IsEligible(p) && p.IoOtherOpsPerSec >= 300.0).Take(5))
        {
            findings.Add(new AuditFinding
            {
                Id = $"PROC-IO-{SanitizeId(proc.Name)}",
                Severity = proc.IoOtherOpsPerSec >= 1000.0 ? Severity.High : Severity.Medium,
                Category = "Processes",
                Title = $"Busy-idle control I/O in '{proc.Name}' ({proc.IoOtherOpsPerSec:N0} ioOtherOps/sec)",
                Summary = $"Process '{proc.Name}' (PID {proc.Pid}) is continuously executing non-read/write I/O operations (IOCTLs, device queries, or real-time ETW/pipe polling) while the machine is idle.",
                Evidence =
                [
                    $"PID {proc.Pid} ({proc.Name}): {proc.IoOtherOpsPerSec:N0} ioOtherOps/sec ({proc.IoOtherKBPerSec:F1} KB/s)",
                    $"Live CPU: {proc.LiveCpuPercent:F2}%, Cumulative CPU: {proc.CumulativeCpuSeconds:F1} s, Threads: {proc.Threads}, Handles: {proc.Handles}",
                    $"Private Memory: {proc.PrivateMemoryMiB:F1} MiB"
                ],
                RemediationSteps =
                [
                    $"Open Task Manager, go to Details, find '{proc.Name}', right-click it, and choose Open file location to see which program owns it.",
                    "Common owners are RGB, fan, and peripheral suites such as iCUE, Armoury Crate, L-Connect, and MSI Center, plus overlays and hardware monitors.",
                    "Update that app, lower its polling or overlay rate, or turn off launch-at-startup in Task Manager -> Startup apps.",
                    "If you do not use the app, uninstall it from Settings -> Apps -> Installed apps, then Restart.",
                    "Advanced: Process Monitor filtered on this PID can show the polling loop. That step is optional."
                ]
            });
        }

        foreach (var proc in (s.Processes.TopByLiveCpu ?? []).Where(p => IsEligible(p) && p.LiveCpuPercent >= 5.0).Take(3))
        {
            findings.Add(new AuditFinding
            {
                Id = $"PROC-CPU-{SanitizeId(proc.Name)}",
                Severity = proc.LiveCpuPercent >= 15.0 ? Severity.High : Severity.Medium,
                Category = "Processes",
                Title = $"High idle CPU usage in '{proc.Name}' ({proc.LiveCpuPercent:F1}%)",
                Summary = $"Process '{proc.Name}' (PID {proc.Pid}) consumed sustained CPU during the idle audit window.",
                Evidence =
                [
                    $"PID {proc.Pid} ({proc.Name}): {proc.LiveCpuPercent:F2}% live CPU, {proc.CumulativeCpuSeconds:F1} s cumulative",
                    $"Private Memory: {proc.PrivateMemoryMiB:F1} MiB, Threads: {proc.Threads}, Handles: {proc.Handles}"
                ],
                RemediationSteps =
                [
                    "Confirm the PC was truly idle: no game, stream, compile, Windows Update, or antivirus scan.",
                    $"Open Task Manager, go to Details, find '{proc.Name}', right-click it, and choose Open file location to see which program owns it.",
                    "Update that app, close it if you do not need it, or turn off launch-at-startup in Task Manager -> Startup apps.",
                    "If the process belongs to Windows Update, Defender, or Search, wait for that work to finish and run the audit again."
                ]
            });
        }
    }

    private static void EvaluateCpuBoost(AuditSnapshot s, List<AuditFinding> findings)
    {
        var boost = s.CpuBoost;
        if (boost is null)
            return;

        var measuredClasses = boost.Classes.Where(c => c.MeasurementAvailable).ToList();
        bool allClassesMeasured = boost.Classes.Count > 0 && measuredClasses.Count == boost.Classes.Count;
        if (boost.ActiveProbeExecuted && measuredClasses.Count > 0)
        {
            var throttled = measuredClasses.Where(c => !c.BoostVerified).ToList();
            if (throttled.Count > 0)
            {
                findings.Add(new AuditFinding
                {
                    Id = "CPU-BOOST-001",
                    Severity = Severity.High,
                    Category = "CPU & Power",
                    Title = "Confirmed CPU frequency throttling under pinned load",
                    Summary = "One or more CPU efficiency classes failed to boost near nominal/turbo frequency during the active single-core spin test, indicating real thermal, power-limit (PROCHOT/BD PROCHOT), or firmware throttling.",
                    Evidence = throttled.Select(c =>
                        $"{c.Label} (Core {c.TestedCoreIndex}): loaded perf {c.LoadedPerfPercent:F1}% (~{c.EstimatedLoadedMHz:F0} MHz vs {c.NominalMHz:F0} MHz nominal)").ToList(),
                    RemediationSteps =
                    [
                        "Plug the laptop into its original charger. Low-wattage USB-C docks and phone chargers often cannot sustain boost clocks.",
                        "Open Settings -> System -> Power & battery and leave Battery Saver off. Prefer Balanced or Best performance while plugged in.",
                        "Open the PC maker's control app and leave Silent, Whisper, or Battery Saver modes if they cap the CPU.",
                        "Check that vents are clear, fans spin, and the chassis is not unusually hot. A cooling pad can help a thin laptop.",
                        "Install a BIOS/UEFI update from the PC maker if one is offered, then re-run winperf-audit audit --verify-boost."
                    ],
                    RemediationCommands = ["powercfg /getactivescheme"]
                });
                return;
            }

            if (allClassesMeasured && (boost.KernelProcessorPowerEvent37Count7Days > 0 || boost.MinReportedIdlePerfLimitPercent is < 50.0))
            {
                findings.Add(new AuditFinding
                {
                    Id = "CPU-BOOST-INFO",
                    Severity = Severity.Info,
                    Category = "CPU & Power",
                    Title = "Low idle % Performance Limit / Event 37 verified as benign CPPC reporting",
                    Summary = "Windows reported low idle % Performance Limit or Kernel-Processor-Power Event 37, but every CPU core class boosted cleanly under pinned load. No real throttling is present.",
                    Evidence = measuredClasses.Select(c =>
                        $"{c.Label} (Core {c.TestedCoreIndex}): idle limit {c.IdlePerfLimitPercent:F0}% -> loaded {c.LoadedPerfPercent:F1}% (~{c.EstimatedLoadedMHz:F0} MHz)").ToList(),
                    RemediationSteps =
                    [
                        "No action is required. Hybrid Intel and AMD CPUs often report a low idle performance limit even when boost works under load.",
                        "If the PC still feels slow, look at the other findings in this report rather than this informational note."
                    ]
                });
                return;
            }
        }

        if (boost.KernelProcessorPowerEvent37Count7Days > 0)
        {
            findings.Add(new AuditFinding
            {
                Id = "CPU-BOOST-HINT",
                Severity = Severity.Info,
                Category = "CPU & Power",
                Title = $"Kernel-Processor-Power Event 37 logged ({boost.KernelProcessorPowerEvent37Count7Days}x in 7d) — unverified",
                Summary = "Firmware reported processor speed limits. On hybrid Intel/AMD CPUs this can be a benign idle ACPI CPPC artifact. Re-run with --verify-boost to test actual core clocks under load.",
                Evidence = [$"Kernel-Processor-Power Event ID 37 count (7d): {boost.KernelProcessorPowerEvent37Count7Days}"],
                RemediationSteps =
                [
                    "Event 37 is often harmless on hybrid CPUs. It does not by itself prove the processor is stuck at a low clock.",
                    "Re-run the audit with --verify-boost. That test briefly loads one core of each CPU class and checks whether boost actually works.",
                    "Expect a short, visible CPU spike during that check."
                ],
                RemediationCommands = ["winperf-audit audit --verify-boost"]
            });
        }
    }

    private static void EvaluateStorageAndPool(AuditSnapshot s, List<AuditFinding> findings)
    {
        if (s.Storage.FileProbeIterations > 0 && s.Storage.FileCreateCloseAvgMs >= 2.0)
        {
            findings.Add(new AuditFinding
            {
                Id = "STOR-001",
                Severity = s.Storage.FileCreateCloseAvgMs >= 5.0 ? Severity.High : Severity.Medium,
                Category = "Storage & Minifilters",
                Title = $"Slow file create-close latency ({s.Storage.FileCreateCloseAvgMs:F2} ms avg)",
                Summary = "High small-file create/close latency degrades builds, app launches, and package installs. Common causes include Driver Verifier, heavy AV/EDR minifilters, or slow storage.",
                Evidence =
                [
                    $"Create-Write-Close latency ({s.Storage.FileProbeIterations} iterations): avg {s.Storage.FileCreateCloseAvgMs:F2} ms, p50 {s.Storage.FileCreateCloseP50Ms:F2} ms, p95 {s.Storage.FileCreateCloseP95Ms:F2} ms",
                    $"Registered filesystem minifilters: {s.KernelPool.MinifilterCount}",
                    $"Disk Avg Read/Write: {s.PerfCounters.DiskAvgReadMs.Avg:F2} ms / {s.PerfCounters.DiskAvgWriteMs.Avg:F2} ms"
                ],
                RemediationSteps =
                [
                    "If DV-001 is listed, turn Driver Verifier off, Restart, and run the audit again before changing storage settings.",
                    "Keep only one real-time antivirus product. Extra security suites stacked together slow every small file open.",
                    "Leave free space on the Windows SSD. Performance often drops when the drive is nearly full.",
                    "If Windows or %TEMP% lives on a hard disk, a USB stick, or a synced/encrypted folder, move heavy work to the internal SSD.",
                    "The optional command below lists filesystem filters. Use it to identify extra antivirus or backup filters; do not unload filters yourself."
                ],
                RemediationCommands = ["fltmc filters"],
                RequiresAdmin = true
            });
        }
    }

    private static void EvaluateSystemHygiene(AuditSnapshot s, List<AuditFinding> findings)
    {
        if (s.System.PendingFileRenameCount >= 20 || s.System.RebootPending)
        {
            findings.Add(new AuditFinding
            {
                Id = "SYS-001",
                Severity = Severity.Info,
                Category = "OS Hygiene",
                Title = $"Pending reboot / file operations ({s.System.PendingFileRenameCount} queued renames)",
                Summary = "Windows has pending file rename operations or servicing updates waiting for a reboot.",
                Evidence =
                [
                    $"PendingFileRenameOperations entries: {s.System.PendingFileRenameCount}",
                    $"RebootPending flag: {s.System.RebootPending}"
                ],
                RemediationSteps =
                [
                    "Save your work, then use Start -> Power -> Restart.",
                    "Do not use Shut Down for this. Windows Fast Startup can leave pending file operations and updates unfinished.",
                    "After Restart, wait about two minutes, then run the audit again if you were checking another finding."
                ],
                RequiresReboot = true
            });
        }
    }

    private static List<AuditFinding> LinkSymptomsToRootCauses(List<AuditFinding> findings)
    {
        var ids = findings.Select(f => f.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        bool hasDv = ids.Contains("DV-001");
        bool hasMem001 = ids.Contains("MEM-001");
        var etwRootIds = findings
            .Where(f => f.Id.StartsWith("ETW-SES-", StringComparison.OrdinalIgnoreCase))
            .Select(f => f.Id)
            .ToList();

        var linked = new List<AuditFinding>(findings.Count);
        foreach (var finding in findings)
        {
            var roots = new List<string>();
            if (hasDv && finding.Id is "MEM-004" or "CPU-001" or "CPU-002" or "STOR-001")
                roots.Add("DV-001");
            if (hasMem001 && finding.Id is "MEM-002" or "MEM-003")
                roots.Add("MEM-001");
            if (etwRootIds.Count > 0 && finding.Id is "CPU-001" or "CPU-002" or "ETW-003")
                roots.AddRange(etwRootIds);

            if (roots.Count == 0)
            {
                linked.Add(finding);
                continue;
            }

            linked.Add(finding with
            {
                IsLikelySymptom = true,
                RelatedRootCauseIds = roots.Distinct(StringComparer.OrdinalIgnoreCase).ToList()
            });
        }

        return linked;
    }

    private static string SanitizeId(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return "UNKNOWN";

        var chars = raw.ToUpperInvariant()
            .Select(c => char.IsLetterOrDigit(c) ? c : '_')
            .ToArray();
        var s = new string(chars).Trim('_');
        bool needsHash = s.Length == 0 || s.Length > 24 || raw.Any(c => !char.IsLetterOrDigit(c));
        if (!needsHash)
            return s;

        uint hash = 2166136261;
        foreach (char c in raw.ToUpperInvariant())
        {
            hash ^= c;
            hash *= 16777619;
        }

        if (s.Length == 0)
            return $"PUNCT_{hash:X8}";

        string prefix = s.Length > 16 ? s[..16] : s;
        return $"{prefix}_{hash:X8}";
    }

    private static string PowerShellEncodedCommand(string script) =>
        "powershell -NoProfile -EncodedCommand " + Convert.ToBase64String(Encoding.Unicode.GetBytes(script));

    private static bool IsSafeEtwSessionName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 128)
            return false;

        foreach (char c in name)
        {
            if (!(char.IsLetterOrDigit(c) || c is ' ' or '.' or '-' or '_' or '#'))
                return false;
        }

        return true;
    }
}
