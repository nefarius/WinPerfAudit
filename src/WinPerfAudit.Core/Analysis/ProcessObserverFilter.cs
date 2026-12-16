using WinPerfAudit.Core.Models;

namespace WinPerfAudit.Core.Analysis;

public sealed record ProcessAncestryNode(int Pid, int ParentPid, string Name, long CreationTimeTicks);

public static class ProcessObserverFilter
{
    public const string LauncherAncestorsExclusionPolicy = "launcher-ancestors-v1";

    private const int MaxLauncherAncestorDepth = 4;

    public static bool IsAuditLauncherName(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName))
            return false;

        string normalized = processName.Trim();
        if (normalized.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            normalized = normalized[..^4];

        return normalized.Equals("dotnet", StringComparison.OrdinalIgnoreCase)
            || normalized.Equals("dnx", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Resolves the audit process itself plus any contiguous .NET tool launcher ancestors
    /// (<c>dotnet</c>/<c>dnx</c>), guarding against PID reuse via process creation timestamps.
    /// </summary>
    public static IReadOnlyDictionary<int, long> ResolveExcludedObservers(
        int selfPid,
        Func<int, ProcessAncestryNode?> lookup)
    {
        var excluded = new Dictionary<int, long>();
        if (selfPid <= 0)
            return excluded;

        var current = lookup(selfPid);
        excluded[selfPid] = current is { CreationTimeTicks: > 0 } ? current.CreationTimeTicks : 0;

        if (current is null || current.CreationTimeTicks <= 0)
            return excluded;

        var visited = new HashSet<int> { selfPid };
        for (int depth = 0; depth < MaxLauncherAncestorDepth; depth++)
        {
            int parentPid = current.ParentPid;
            if (parentPid <= 4 || !visited.Add(parentPid))
                break;

            var parent = lookup(parentPid);
            if (parent is null
                || parent.Pid != parentPid
                || parent.CreationTimeTicks <= 0
                || parent.CreationTimeTicks > current.CreationTimeTicks
                || !IsAuditLauncherName(parent.Name))
            {
                break;
            }

            excluded[parentPid] = parent.CreationTimeTicks;
            current = parent;
        }

        return excluded;
    }

    /// <summary>
    /// Determines which resolved observer PIDs still refer to the same process instance at sample end,
    /// preventing exclusion if a launcher exited mid-window and its PID was recycled.
    /// </summary>
    /// <summary>
    /// Launcher ancestors that were still present at sample end and excluded from PROC-* reporting.
    /// </summary>
    public static int CountReportingLauncherAncestors(
        IEnumerable<int> activeExcluded,
        int selfPid,
        IReadOnlySet<int> presentAtSampleEnd)
    {
        int count = 0;
        foreach (int pid in activeExcluded)
        {
            if (pid != selfPid && presentAtSampleEnd.Contains(pid))
                count++;
        }

        return count;
    }

    public static HashSet<int> FilterActiveExcludedPids(
        int selfPid,
        IReadOnlyDictionary<int, long> resolvedObservers,
        Func<int, long?> lookupEndCreationTimeTicks)
    {
        var active = new HashSet<int>();
        foreach (var (pid, observerCreationTicks) in resolvedObservers)
        {
            if (pid == selfPid)
            {
                active.Add(pid);
                continue;
            }

            long? endCreationTicks = lookupEndCreationTimeTicks(pid);
            if (endCreationTicks is null)
            {
                active.Add(pid);
            }
            else if (observerCreationTicks > 0 && endCreationTicks.Value == observerCreationTicks)
            {
                active.Add(pid);
            }
        }

        return active;
    }

    public readonly record struct ProcessObserverReportingScope(string? Policy, int LauncherAncestorCount);

    public static ProcessObserverReportingScope GetReportingScope(ProcessAuditData processes)
    {
        if (string.IsNullOrWhiteSpace(processes.ObserverExclusionPolicy))
        {
            if (processes.ExcludedObserverPids.Count == 0)
                return new ProcessObserverReportingScope(null, 0);

            return new ProcessObserverReportingScope(
                LauncherAncestorsExclusionPolicy,
                Math.Max(0, processes.ExcludedObserverPids.Count - 1));
        }

        return new ProcessObserverReportingScope(
            processes.ObserverExclusionPolicy.Trim(),
            processes.ObserverExclusionLauncherCount);
    }

    /// <summary>
    /// True when both snapshots share the same PROC-* reporting policy (not capture-local PIDs).
    /// </summary>
    public static bool ProcessObserverReportingComparable(
        ProcessAuditData before,
        ProcessAuditData after)
    {
        var beforeScope = GetReportingScope(before);
        var afterScope = GetReportingScope(after);

        if (beforeScope.Policy is null || afterScope.Policy is null)
            return beforeScope.Policy is null && afterScope.Policy is null;

        return string.Equals(beforeScope.Policy, afterScope.Policy, StringComparison.OrdinalIgnoreCase)
            && beforeScope.LauncherAncestorCount == afterScope.LauncherAncestorCount;
    }
}
