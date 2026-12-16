namespace WinPerfAudit.Core.Models;

public sealed record SnapshotDiff
{
    public string BeforeLabel { get; init; } = "";
    public string AfterLabel { get; init; } = "";
    public DateTimeOffset BeforeCapturedUtc { get; init; }
    public DateTimeOffset AfterCapturedUtc { get; init; }
    public int HealthScoreBefore { get; init; }
    public int HealthScoreAfter { get; init; }
    public int HealthScoreDelta => HealthScoreAfter - HealthScoreBefore;
    public bool EtwComparisonComplete { get; init; } = true;
    public bool PagingComparisonComplete { get; init; } = true;
    public bool ProcessObserverComparisonComplete { get; init; } = true;

    public IReadOnlyList<MetricDelta> KeyMetrics { get; init; } = [];
    public IReadOnlyList<EtwSessionDelta> EtwChanges { get; init; } = [];
    public IReadOnlyList<AuditFinding> ResolvedFindings { get; init; } = [];
    public IReadOnlyList<AuditFinding> IntroducedFindings { get; init; } = [];
    public IReadOnlyList<AuditFinding> WorsenedFindings { get; init; } = [];
    public IReadOnlyList<AuditFinding> PersistingFindings { get; init; } = [];
    /// <summary>Present in the after snapshot with live evidence; baseline paging state was inconclusive so onset timing is unknown.</summary>
    public IReadOnlyList<AuditFinding> ConfirmedAfterOnlyFindings { get; init; } = [];
}

public sealed record MetricDelta(
    string Name,
    string Unit,
    double Before,
    double After,
    bool LowerIsBetter)
{
    public double Delta => Math.Round(After - Before, 2);
    public string Direction =>
        Math.Abs(After - Before) < 0.01
            ? "Unchanged"
            : (LowerIsBetter ? (After < Before ? "Improved" : "Regressed") : (After > Before ? "Improved" : "Regressed"));
}

public sealed record EtwSessionDelta(
    string SessionName,
    string Status,
    double BeforeRateKBPerSec,
    double AfterRateKBPerSec,
    double BeforeTotalMB,
    double AfterTotalMB);
