using WinPerfAudit.Core.Analysis;
using WinPerfAudit.Core.Models;
using WinPerfAudit.Core.Reporting;
using Xunit;

namespace WinPerfAudit.Tests;

public sealed class AuditPresentationTests
{
    [Fact]
    public void GroupFindings_SeparatesRootCausesSymptomsAndInformational()
    {
        var snapshot = RuleEngine.Evaluate(RuleEngineTests.CreateBrokenPreFixSnapshot());
        var groups = AuditPresentation.GroupFindings(snapshot.Findings);

        Assert.Contains(groups.NeedsAttention, f => f.Id == "DV-001" && !f.IsLikelySymptom);
        Assert.Contains(groups.NeedsAttention, f => f.Id == "MEM-001" && !f.IsLikelySymptom);
        Assert.Contains(groups.LikelySymptoms, f => f.IsLikelySymptom);
        Assert.DoesNotContain(groups.NeedsAttention, f => f.IsLikelySymptom);
        Assert.DoesNotContain(groups.Informational, f => f.Severity >= Severity.Medium);
        Assert.Equal(
            snapshot.Findings.Count,
            groups.NeedsAttention.Count + groups.LikelySymptoms.Count + groups.Informational.Count);
    }

    [Fact]
    public void GroupFindings_PreservesSeverityOrderWithinEachGroup()
    {
        var findings = new[]
        {
            Finding("A", Severity.High, symptom: false),
            Finding("B", Severity.Critical, symptom: false),
            Finding("C", Severity.Medium, symptom: true),
            Finding("D", Severity.Low, symptom: false),
            Finding("E", Severity.Info, symptom: false)
        };

        var groups = AuditPresentation.GroupFindings(findings);

        Assert.Equal(["A", "B"], groups.NeedsAttention.Select(f => f.Id));
        Assert.Equal(["C"], groups.LikelySymptoms.Select(f => f.Id));
        Assert.Equal(["D", "E"], groups.Informational.Select(f => f.Id));
    }

    [Fact]
    public void HealthToneAndSummary_MatchScoreBandsAndCleanSnapshot()
    {
        Assert.Equal(HealthTone.Ok, AuditPresentation.HealthToneForScore(85));
        Assert.Equal(HealthTone.Warn, AuditPresentation.HealthToneForScore(60));
        Assert.Equal(HealthTone.Bad, AuditPresentation.HealthToneForScore(59));

        var clean = RuleEngine.Evaluate(RuleEngineTests.CreateCleanPostFixSnapshot());
        Assert.Equal(100, clean.HealthScore);
        Assert.Equal("No performance anomalies detected", AuditPresentation.HealthSummaryLabel(clean));

        var broken = RuleEngine.Evaluate(RuleEngineTests.CreateBrokenPreFixSnapshot());
        Assert.Contains("Health", AuditPresentation.HealthSummaryLabel(broken));
        Assert.Equal(HealthTone.Bad, AuditPresentation.HealthToneForScore(broken.HealthScore));
    }

    [Fact]
    public void BuildKpis_ReturnsSixTilesWithMemoryAndVerifierState()
    {
        var snapshot = RuleEngine.Evaluate(RuleEngineTests.CreateBrokenPreFixSnapshot());
        var kpis = AuditPresentation.BuildKpis(snapshot);

        Assert.Equal(6, kpis.Count);
        Assert.Equal("Driver Verifier", kpis[3].Title);
        Assert.Equal("ACTIVE", kpis[3].Value);
        Assert.Equal(HealthTone.Bad, kpis[3].Tone);
        Assert.Contains("Pagefile", kpis[2].Detail);
    }

    [Fact]
    public void DefaultFilenames_SanitizeHostAndStayWithinComponentLimit()
    {
        var captured = new DateTimeOffset(2026, 12, 20, 19, 8, 7, 123, TimeSpan.Zero);
        string json = AuditFileNaming.DefaultJsonFileName("lab:host/name", captured, 4242);
        string html = AuditFileNaming.DefaultHtmlFileName("lab:host/name", captured, 4242);

        Assert.Equal("winperf-audit_lab_host_name_20261220_190807123_4242.json", json);
        Assert.Equal("winperf-audit_lab_host_name_20261220_190807123_4242.html", html);

        string longHost = new string('a', 400);
        string limited = AuditFileNaming.LimitDefaultFilenameHostToken(AuditFileNaming.SanitizeFileToken(longHost), 4242);
        string longJson = AuditFileNaming.DefaultJsonFileName(longHost, captured, 4242);
        Assert.True(limited.Length < longHost.Length);
        Assert.True(longJson.Length <= 255 - (1 + 32 + 4));

        string longBefore = new string('b', 200) + ".json";
        string longAfter = new string('c', 200) + ".json";
        string diffHtml = AuditFileNaming.DefaultDiffHtmlFileName(longBefore, longAfter);
        string diffJson = AuditFileNaming.DefaultDiffJsonFileName(longBefore, longAfter);
        Assert.True(diffHtml.Length <= 255 - (1 + 32 + 4));
        Assert.True(diffJson.Length <= 255 - (1 + 32 + 4));
        Assert.StartsWith("winperf-audit-diff_", diffHtml);
        Assert.Contains("_vs_", diffHtml);
    }

    [Fact]
    public void SummarizeDiff_ProjectsScoreDeltaAndIncompleteWarnings()
    {
        var before = RuleEngine.Evaluate(RuleEngineTests.CreateBrokenPreFixSnapshot());
        var after = RuleEngine.Evaluate(RuleEngineTests.CreateCleanPostFixSnapshot());
        var complete = SnapshotDiffer.Compare(before, after, "before.json", "after.json");
        var summary = AuditPresentation.SummarizeDiff(complete);

        Assert.Equal($"{complete.HealthScoreBefore} → {complete.HealthScoreAfter}", summary.Headline);
        Assert.StartsWith("Delta ", summary.ScoreLabel);
        Assert.Equal(HealthTone.Ok, summary.Tone);
        Assert.Empty(summary.IncompleteComparisonWarnings);

        var incomplete = complete with
        {
            EtwComparisonComplete = false,
            PagingComparisonComplete = false,
            ProcessObserverComparisonComplete = false
        };
        var incompleteSummary = AuditPresentation.SummarizeDiff(incomplete);
        Assert.Equal(3, incompleteSummary.IncompleteComparisonWarnings.Count);
        Assert.Equal("Comparable with incomplete coverage", incompleteSummary.ScoreLabel);
    }

    private static AuditFinding Finding(string id, Severity severity, bool symptom) => new()
    {
        Id = id,
        Severity = severity,
        Title = id,
        IsLikelySymptom = symptom
    };
}
