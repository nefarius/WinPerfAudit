using WinPerfAudit.Core.Models;

namespace WinPerfAudit.Core.Analysis;

public static class SnapshotDiffer
{
    public static SnapshotDiff Compare(AuditSnapshot before, AuditSnapshot after, string? beforeLabel = null, string? afterLabel = null)
    {
        bool etwComparable = before.Etw.EnumerationSucceeded == true
            && after.Etw.EnumerationSucceeded == true
            && before.Etw.Sessions is not null
            && after.Etw.Sessions is not null;
        static bool Mem001Comparable(MemoryData memory) =>
            memory.PagingConfigurationAvailable && memory.SystemCommitAvailable;

        static bool Mem001PagingStateConclusive(MemoryData memory) =>
            Mem001Comparable(memory) || RuleEngine.Mem001RuledOutByRegistry(memory);

        bool pagingComparable = Mem001PagingStateConclusive(before.Memory)
            && Mem001PagingStateConclusive(after.Memory);
        bool processObserverComparable = ProcessObserverFilter.ProcessObserverReportingComparable(
            before.Processes,
            after.Processes);

        var metrics = new List<MetricDelta>
        {
            new("Idle Total CPU", "%", before.PerfCounters.ProcessorTimePercent.Avg, after.PerfCounters.ProcessorTimePercent.Avg, LowerIsBetter: true),
            new("Idle Privileged (Kernel) CPU", "%", before.PerfCounters.PrivilegedTimePercent.Avg, after.PerfCounters.PrivilegedTimePercent.Avg, LowerIsBetter: true),
            new("Idle DPC Time", "%", before.PerfCounters.DpcTimePercent.Avg, after.PerfCounters.DpcTimePercent.Avg, LowerIsBetter: true),
            new("Idle Interrupt Time", "%", before.PerfCounters.InterruptTimePercent.Avg, after.PerfCounters.InterruptTimePercent.Avg, LowerIsBetter: true),
            new("Context Switches/sec", "/s", before.PerfCounters.ContextSwitchesPerSec.Avg, after.PerfCounters.ContextSwitchesPerSec.Avg, LowerIsBetter: true),
            new("Page Faults/sec", "/s", before.PerfCounters.PageFaultsPerSec.Avg, after.PerfCounters.PageFaultsPerSec.Avg, LowerIsBetter: true),
            new("Transition Faults/sec", "/s", before.PerfCounters.TransitionFaultsPerSec.Avg, after.PerfCounters.TransitionFaultsPerSec.Avg, LowerIsBetter: true),
            new("Commit Used", "%", before.Memory.CommitPercent, after.Memory.CommitPercent, LowerIsBetter: true),
            new("Available Physical RAM", "GiB", Math.Round(before.Memory.AvailablePhysicalMiB / 1024.0, 2), Math.Round(after.Memory.AvailablePhysicalMiB / 1024.0, 2), LowerIsBetter: false)
        };

        if (etwComparable)
        {
            metrics.Add(new("Active ETW Sessions", "count", before.Etw.TotalSessionCount, after.Etw.TotalSessionCount, LowerIsBetter: true));
            metrics.Add(new("Total Live ETW Idle Rate", "KB/s", before.Etw.TotalLiveRateKBPerSec, after.Etw.TotalLiveRateKBPerSec, LowerIsBetter: true));
        }

        metrics.Add(new("File Create-Close Latency", "ms", before.Storage.FileCreateCloseAvgMs, after.Storage.FileCreateCloseAvgMs, LowerIsBetter: true));

        var beforeEtw = FirstSessionByName(before.Etw.Sessions);
        var afterEtw = FirstSessionByName(after.Etw.Sessions);
        var etwNames = beforeEtw.Keys.Union(afterEtw.Keys, StringComparer.OrdinalIgnoreCase);

        var etwChanges = new List<EtwSessionDelta>();
        if (etwComparable)
        {
            foreach (var name in etwNames)
            {
                var hasBefore = beforeEtw.TryGetValue(name, out var b);
                var hasAfter = afterEtw.TryGetValue(name, out var a);

                if (!hasBefore && hasAfter)
                {
                    etwChanges.Add(new EtwSessionDelta(name, "Added", 0, a!.LiveRateKBPerSec, 0, a.TotalWrittenMB));
                }
                else if (hasBefore && !hasAfter)
                {
                    etwChanges.Add(new EtwSessionDelta(name, "Removed", b!.LiveRateKBPerSec, 0, b.TotalWrittenMB, 0));
                }
                else if (hasBefore && hasAfter)
                {
                    var rateDelta = Math.Abs(a!.LiveRateKBPerSec - b!.LiveRateKBPerSec);
                    if (rateDelta >= 25.0 || a.LiveRateKBPerSec >= 100.0 || b.LiveRateKBPerSec >= 100.0)
                    {
                        etwChanges.Add(new EtwSessionDelta(name, "Changed", b.LiveRateKBPerSec, a.LiveRateKBPerSec, b.TotalWrittenMB, a.TotalWrittenMB));
                    }
                }
            }
        }

        etwChanges = etwChanges
            .OrderByDescending(c => Math.Max(c.BeforeRateKBPerSec, c.AfterRateKBPerSec))
            .ThenBy(c => c.SessionName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var beforeById = before.Findings
            .GroupBy(f => f.Id, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var afterById = after.Findings
            .GroupBy(f => f.Id, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        static bool IsEtwFinding(AuditFinding f) =>
            f.Category.Equals("ETW Tracing", StringComparison.OrdinalIgnoreCase)
            || f.Id.StartsWith("ETW-", StringComparison.OrdinalIgnoreCase);

        static bool IsMem001(AuditFinding f) =>
            f.Id.Equals("MEM-001", StringComparison.OrdinalIgnoreCase);

        static bool IsProcessObserverFinding(AuditFinding f) =>
            f.Id.StartsWith("PROC-IO-", StringComparison.OrdinalIgnoreCase)
            || f.Id.StartsWith("PROC-CPU-", StringComparison.OrdinalIgnoreCase);

        bool IncludeFinding(AuditFinding f) =>
            (etwComparable || !IsEtwFinding(f))
            && (pagingComparable || !IsMem001(f))
            && (processObserverComparable || !IsProcessObserverFinding(f));

        static bool IncludeMem001Resolved(AuditFinding f, MemoryData afterMemory) =>
            !IsMem001(f)
            || Mem001Comparable(afterMemory)
            || RuleEngine.Mem001RuledOutByRegistry(afterMemory);

        static bool IncludeMem001Introduced(AuditFinding f, MemoryData beforeMemory, MemoryData afterMemory) =>
            !IsMem001(f)
            || (Mem001Comparable(afterMemory)
                && beforeMemory.PagingConfigurationAvailable
                && !RuleEngine.IsMem001EvaluationIncomplete(beforeMemory));

        bool IncludeNonMem001Finding(AuditFinding f) =>
            etwComparable || !IsEtwFinding(f);

        bool IncludeResolvedFinding(AuditFinding f) =>
            !afterById.ContainsKey(f.Id)
            && (IsMem001(f)
                ? IncludeMem001Resolved(f, after.Memory)
                : IsProcessObserverFinding(f)
                    ? processObserverComparable && IncludeNonMem001Finding(f)
                    : IncludeNonMem001Finding(f));

        bool IncludeIntroducedFinding(AuditFinding f) =>
            !beforeById.ContainsKey(f.Id)
            && (IsMem001(f)
                ? IncludeMem001Introduced(f, before.Memory, after.Memory)
                : IsProcessObserverFinding(f)
                    ? processObserverComparable && IncludeNonMem001Finding(f)
                    : IncludeNonMem001Finding(f));

        var resolved = before.Findings.Where(IncludeResolvedFinding).ToList();
        var introduced = after.Findings.Where(IncludeIntroducedFinding).ToList();
        var worsened = new List<AuditFinding>();
        var persisting = new List<AuditFinding>();

        foreach (var afterFinding in after.Findings)
        {
            if (!beforeById.TryGetValue(afterFinding.Id, out var beforeFinding))
                continue;

            if (IsProcessObserverFinding(afterFinding) && !processObserverComparable)
                continue;

            if (afterFinding.Severity > beforeFinding.Severity)
                worsened.Add(afterFinding);
            else
                persisting.Add(afterFinding);
        }

        var confirmedAfterOnly = after.Findings
            .Where(f => IsMem001(f)
                && Mem001Comparable(after.Memory)
                && RuleEngine.IsMem001EvaluationIncomplete(before.Memory))
            .ToList();

        var scoreBeforeFindings = before.Findings.Where(IncludeFinding).ToList();
        var scoreAfterFindings = after.Findings.Where(IncludeFinding).ToList();

        return new SnapshotDiff
        {
            BeforeLabel = beforeLabel ?? $"{before.System.MachineName} ({before.CapturedUtc:yyyy-MM-dd HH:mm}Z)",
            AfterLabel = afterLabel ?? $"{after.System.MachineName} ({after.CapturedUtc:yyyy-MM-dd HH:mm}Z)",
            BeforeCapturedUtc = before.CapturedUtc,
            AfterCapturedUtc = after.CapturedUtc,
            HealthScoreBefore = RuleEngine.ComputeHealthScore(scoreBeforeFindings),
            HealthScoreAfter = RuleEngine.ComputeHealthScore(scoreAfterFindings),
            EtwComparisonComplete = etwComparable,
            PagingComparisonComplete = pagingComparable,
            ProcessObserverComparisonComplete = processObserverComparable,
            KeyMetrics = metrics,
            EtwChanges = etwChanges,
            ResolvedFindings = resolved,
            IntroducedFindings = introduced,
            WorsenedFindings = worsened,
            PersistingFindings = persisting,
            ConfirmedAfterOnlyFindings = confirmedAfterOnly
        };
    }

    private static Dictionary<string, EtwSessionInfo> FirstSessionByName(IReadOnlyList<EtwSessionInfo>? sessions) =>
        (sessions ?? [])
            .GroupBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
}
