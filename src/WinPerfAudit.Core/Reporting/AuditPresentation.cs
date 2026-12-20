using WinPerfAudit.Core.Analysis;
using WinPerfAudit.Core.Models;

namespace WinPerfAudit.Core.Reporting;

public enum HealthTone
{
    Ok,
    Warn,
    Bad
}

public sealed record FindingGroups(
    IReadOnlyList<AuditFinding> NeedsAttention,
    IReadOnlyList<AuditFinding> LikelySymptoms,
    IReadOnlyList<AuditFinding> Informational);

public sealed record AuditKpi(
    string Title,
    string Value,
    string Detail,
    HealthTone Tone);

public sealed record DiffSummary(
    string Headline,
    string ScoreLabel,
    HealthTone Tone,
    IReadOnlyList<string> IncompleteComparisonWarnings);

public static class AuditPresentation
{
    public static FindingGroups GroupFindings(IReadOnlyList<AuditFinding> findings)
    {
        var needsAttention = new List<AuditFinding>();
        var symptoms = new List<AuditFinding>();
        var informational = new List<AuditFinding>();

        foreach (var finding in findings)
        {
            if (finding.IsLikelySymptom)
                symptoms.Add(finding);
            else if (finding.Severity >= Severity.Medium)
                needsAttention.Add(finding);
            else
                informational.Add(finding);
        }

        return new FindingGroups(needsAttention, symptoms, informational);
    }

    public static HealthTone HealthToneForScore(int healthScore) =>
        healthScore >= 85 ? HealthTone.Ok : healthScore >= 60 ? HealthTone.Warn : HealthTone.Bad;

    public static string HealthSummaryLabel(AuditSnapshot snapshot)
    {
        int critical = snapshot.Findings.Count(f => f.Severity == Severity.Critical);
        int high = snapshot.Findings.Count(f => f.Severity == Severity.High);
        int medium = snapshot.Findings.Count(f => f.Severity == Severity.Medium);
        int low = snapshot.Findings.Count(f => f.Severity == Severity.Low);
        int info = snapshot.Findings.Count(f => f.Severity == Severity.Info);

        if (snapshot.Findings.Count == 0 || snapshot.Findings.All(f => f.Severity <= Severity.Info))
            return "No performance anomalies detected";

        return $"Health {snapshot.HealthScore}/100 · Critical {critical} · High {high} · Medium {medium} · Low {low} · Info {info}";
    }

    public static IReadOnlyList<AuditKpi> BuildKpis(AuditSnapshot snapshot)
    {
        var memory = snapshot.Memory;
        return
        [
            new AuditKpi(
                "Idle Total / Kernel CPU",
                $"{snapshot.PerfCounters.ProcessorTimePercent.Avg:F2}% / {snapshot.PerfCounters.PrivilegedTimePercent.Avg:F2}%",
                $"DPC {snapshot.PerfCounters.DpcTimePercent.Avg:F3}% · ISR {snapshot.PerfCounters.InterruptTimePercent.Avg:F3}%",
                snapshot.PerfCounters.PrivilegedTimePercent.Avg >= 5 ? HealthTone.Bad : HealthTone.Ok),
            new AuditKpi(
                "Page Faults / sec",
                $"{snapshot.PerfCounters.PageFaultsPerSec.Avg:N0}",
                $"Transition {snapshot.PerfCounters.TransitionFaultsPerSec.Avg:N0}/s · Reads {snapshot.PerfCounters.PageReadsPerSec.Avg:F1}/s",
                snapshot.PerfCounters.PageFaultsPerSec.Avg >= 12000 ? HealthTone.Bad : HealthTone.Ok),
            new AuditKpi(
                "Memory Commit",
                memory.SystemCommitAvailable ? $"{memory.CommitPercent:F1}%" : "Unavailable",
                $"{MemoryDisplay.CommitHeadline(memory)} · Avail {memory.AvailablePhysicalMiB / 1024.0:F2} GiB · Pagefile {MemoryDisplay.PagefileLabel(memory)}",
                ParseTone(MemoryDisplay.CommitKpiTone(memory))),
            new AuditKpi(
                "Driver Verifier",
                snapshot.DriverVerifier.IsActive ? "ACTIVE" : "Off",
                snapshot.DriverVerifier.IsActive
                    ? $"0x{snapshot.DriverVerifier.LiveFlags:X8} · {snapshot.DriverVerifier.VerifiedDrivers.Count} drivers"
                    : "No drivers verified",
                snapshot.DriverVerifier.IsActive ? HealthTone.Bad : HealthTone.Ok),
            new AuditKpi(
                "ETW Live Idle Rate",
                $"{snapshot.Etw.TotalLiveRateKBPerSec:F1} KB/s",
                $"{snapshot.Etw.TotalSessionCount} active sessions",
                snapshot.Etw.TotalLiveRateKBPerSec >= 500 ? HealthTone.Bad : HealthTone.Ok),
            new AuditKpi(
                "File Create-Close",
                snapshot.Storage.FileProbeIterations > 0 ? $"{snapshot.Storage.FileCreateCloseAvgMs:F2} ms" : "N/A",
                snapshot.Storage.FileProbeIterations > 0
                    ? $"p50 {snapshot.Storage.FileCreateCloseP50Ms:F2} ms · p95 {snapshot.Storage.FileCreateCloseP95Ms:F2} ms"
                    : "Not probed",
                snapshot.Storage.FileCreateCloseAvgMs >= 2.0 ? HealthTone.Warn : HealthTone.Ok)
        ];
    }

    public static DiffSummary SummarizeDiff(SnapshotDiff diff)
    {
        var warnings = new List<string>();
        if (!diff.EtwComparisonComplete)
            warnings.Add("ETW session comparison skipped because enumeration failed on one or both snapshots.");
        if (!diff.PagingComparisonComplete)
            warnings.Add("Paging comparison skipped because configuration or live commit metrics were unavailable on one or both snapshots.");
        if (!diff.ProcessObserverComparisonComplete)
            warnings.Add("Process observer comparison skipped because PROC-* reporting scope differs between snapshots.");

        string scoreLabel = warnings.Count == 0
            ? $"Delta {diff.HealthScoreDelta:+#;-#;0}"
            : "Comparable with incomplete coverage";

        HealthTone tone = diff.HealthScoreDelta > 0
            ? HealthTone.Ok
            : diff.HealthScoreDelta < 0
                ? HealthTone.Bad
                : HealthTone.Warn;

        string headline = $"{diff.HealthScoreBefore} → {diff.HealthScoreAfter}";
        return new DiffSummary(headline, scoreLabel, tone, warnings);
    }

    public static string FormatMetricDelta(MetricDelta metric) =>
        $"{metric.Before:F2} {metric.Unit} → {metric.After:F2} {metric.Unit} ({metric.Delta:+0.00;-0.00;0.00}) · {metric.Direction}";

    public static bool IsMem001EvaluationIncomplete(MemoryData memory) =>
        RuleEngine.IsMem001EvaluationIncomplete(memory);

    private static HealthTone ParseTone(string tone) => tone switch
    {
        "bad" => HealthTone.Bad,
        "warn" => HealthTone.Warn,
        _ => HealthTone.Ok
    };
}
