using System.Text.Json;
using WinPerfAudit.Core.Analysis;
using WinPerfAudit.Core.Models;
using WinPerfAudit.Core.Reporting;
using Xunit;

namespace WinPerfAudit.Tests;

public sealed class SnapshotDiffAndReportingTests
{
    [Fact]
    public void SnapshotDiff_PreFixToPostFix_ShowsMassiveImprovementAndResolvedFindings()
    {
        var before = RuleEngine.Evaluate(RuleEngineTests.CreateBrokenPreFixSnapshot());
        var after = RuleEngine.Evaluate(RuleEngineTests.CreateCleanPostFixSnapshot());

        var diff = SnapshotDiffer.Compare(before, after, "pre-fix.json", "post-fix.json");

        Assert.True(diff.HealthScoreDelta >= 80);
        Assert.Contains(diff.ResolvedFindings, f => f.Id == "DV-001");
        Assert.Contains(diff.ResolvedFindings, f => f.Id == "MEM-001");
        Assert.Contains(diff.KeyMetrics, m => m.Name == "Idle Privileged (Kernel) CPU" && m.Direction == "Improved");
        Assert.Contains(diff.KeyMetrics, m => m.Name == "Page Faults/sec" && m.Direction == "Improved");
        Assert.Contains(diff.EtwChanges, e => e.SessionName == "intel.collector.lbr" && e.Status == "Removed");
    }

    [Fact]
    public void SnapshotDiff_PostFixToPlaycastQa_FlagsNewEtwAndIoRegressions()
    {
        var baseline = RuleEngine.Evaluate(RuleEngineTests.CreateCleanPostFixSnapshot());
        var qa = RuleEngine.Evaluate(RuleEngineTests.CreatePlaycastQaSnapshot());

        var diff = SnapshotDiffer.Compare(baseline, qa, "baseline.json", "playcast-qa.json");

        Assert.True(diff.HealthScoreDelta < 0);
        Assert.Contains(diff.IntroducedFindings, f => f.Id == "ETW-SES-PLAYCASTSLEEPMONITOR");
        Assert.Contains(diff.IntroducedFindings, f => f.Id == "PROC-IO-PLAYCASTSERVICE");
        Assert.Contains(diff.EtwChanges, e => e.SessionName == "PlaycastSleepMonitor" && e.Status == "Added");
    }

    [Fact]
    public void SnapshotDiff_SeverityIncrease_IsWorsenedNotPersisting()
    {
        var mild = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = new MemoryData
            {
                TotalPhysicalMiB = 16384,
                AvailablePhysicalMiB = 8192,
                CommitUsedMiB = 4096,
                CommitLimitMiB = 32768,
                SystemCommitAvailable = true,
                AutomaticManagedPagefile = true,
                ConfiguredPagingFiles = [@"?:\pagefile.sys"],
                ActivePagefileSizeMiB = 16384,
                OomEvent2004Count7Days = 1
            }
        });
        var severe = RuleEngine.Evaluate(mild with
        {
            Memory = mild.Memory with { OomEvent2004Count7Days = 4 }
        });

        Assert.Contains(mild.Findings, f => f.Id == "MEM-003" && f.Severity == Severity.Medium);
        Assert.Contains(severe.Findings, f => f.Id == "MEM-003" && f.Severity == Severity.High);

        var diff = SnapshotDiffer.Compare(mild, severe, "mild.json", "severe.json");
        Assert.Contains(diff.WorsenedFindings, f => f.Id == "MEM-003" && f.Severity == Severity.High);
        Assert.DoesNotContain(diff.PersistingFindings, f => f.Id == "MEM-003");
        Assert.DoesNotContain(diff.IntroducedFindings, f => f.Id == "MEM-003");

        var html = HtmlReportGenerator.GenerateDiffHtml(diff);
        Assert.Contains("Findings That Increased in Severity", html);
        Assert.Contains("MEM-003", html);
    }

    [Fact]
    public void SourceGeneratedJson_RoundTripsCleanly()
    {
        var original = RuleEngine.Evaluate(RuleEngineTests.CreatePlaycastQaSnapshot());
        var json = JsonSerializer.Serialize(original, AuditJsonContext.Default.AuditSnapshot);
        var restored = JsonSerializer.Deserialize(json, AuditJsonContext.Default.AuditSnapshot);

        Assert.NotNull(restored);
        Assert.Equal(original.HealthScore, restored!.HealthScore);
        Assert.Equal(original.Findings.Count, restored.Findings.Count);
        Assert.Equal("PlaycastSleepMonitor", restored.Etw.Sessions![0].Name);
    }

    [Fact]
    public void HtmlReportGenerator_ProducesValidEscapedSingleFileHtml()
    {
        var snap = RuleEngine.Evaluate(RuleEngineTests.CreatePlaycastQaSnapshot() with
        {
            System = new SystemInfoData { MachineName = "TEST<script>alert(1)</script>" }
        });

        var html = HtmlReportGenerator.GenerateAuditHtml(snap);

        Assert.StartsWith("<!DOCTYPE html>", html);
        Assert.DoesNotContain("TEST<script>alert(1)</script>", html);
        Assert.Contains("TEST&lt;script&gt;alert(1)&lt;/script&gt;", html);
        Assert.Contains("PlaycastSleepMonitor", html);
        Assert.Contains("PlaycastService", html);
        Assert.Contains("Start Here", html);
        Assert.Contains("What to Do", html);
        Assert.Contains("<h4 class=\"rem-title\">What to Do</h4>", html);
        Assert.Contains("aria-label=\"Copy ", html);
        Assert.Contains("<ol class=\"steps\">", html);
        Assert.Contains("troubleshooting guide", html, StringComparison.OrdinalIgnoreCase);

        var diff = SnapshotDiffer.Compare(
            RuleEngine.Evaluate(RuleEngineTests.CreateBrokenPreFixSnapshot()),
            RuleEngine.Evaluate(RuleEngineTests.CreateCleanPostFixSnapshot()));
        var diffHtml = HtmlReportGenerator.GenerateDiffHtml(diff);

        Assert.StartsWith("<!DOCTYPE html>", diffHtml);
        Assert.Contains("Resolved Findings", diffHtml);
    }

    [Fact]
    public void HtmlAndConsole_DoNotTreatUnavailableCommitAsMissingPagefile()
    {
        var snap = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = new MemoryData
            {
                TotalPhysicalMiB = 16384,
                AvailablePhysicalMiB = 8192,
                SystemCommitAvailable = false,
                AutomaticManagedPagefile = true,
                ConfiguredPagingFiles = [@"?:\pagefile.sys"],
                ActivePagefileSizeMiB = 0
            }
        });

        var html = HtmlReportGenerator.GenerateAuditHtml(snap);
        Assert.Contains("Unavailable", html);
        Assert.Contains("System-managed", html);
        Assert.DoesNotContain("Pagefile NONE", html);

        using var writer = new StringWriter();
        ConsoleRenderer.RenderAudit(snap, writer, useColor: false);
        string console = writer.ToString();
        Assert.Contains("Unavailable", console);
        Assert.Contains("Pagefile: System-managed", console);
        Assert.DoesNotContain("Pagefile: NONE", console);
    }

    [Fact]
    public void HtmlAndConsole_TreatLivePagefileSizeAsActiveEvenWithoutConfigKeys()
    {
        var snap = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = new MemoryData
            {
                TotalPhysicalMiB = 16384,
                AvailablePhysicalMiB = 8192,
                CommitUsedMiB = 4096,
                CommitLimitMiB = 24576,
                SystemCommitAvailable = true,
                AutomaticManagedPagefile = false,
                ConfiguredPagingFiles = [],
                ActivePagefileSizeMiB = 10240
            }
        });

        Assert.DoesNotContain(snap.Findings, f => f.Id == "MEM-001");

        var html = HtmlReportGenerator.GenerateAuditHtml(snap);
        Assert.Contains("Pagefile 10.00 GiB", html);
        Assert.DoesNotContain("Pagefile Disabled", html);
        Assert.DoesNotContain("Pagefile NONE", html);

        using var writer = new StringWriter();
        ConsoleRenderer.RenderAudit(snap, writer, useColor: false);
        string console = writer.ToString();
        Assert.Contains("Pagefile: 10.00 GiB", console);
        Assert.DoesNotContain("Pagefile: Disabled", console);
        Assert.DoesNotContain("Pagefile: NONE", console);
    }

    [Fact]
    public void SnapshotDiff_DoesNotTreatFailedEtwEnumerationAsSessionsRemoved()
    {
        var before = RuleEngine.Evaluate(RuleEngineTests.CreatePlaycastQaSnapshot());
        var after = RuleEngine.Evaluate(before with
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 0,
                TotalLiveRateKBPerSec = 0,
                EnumerationSucceeded = false,
                Sessions = []
            }
        });

        var diff = SnapshotDiffer.Compare(before, after, "ok.json", "failed-etw.json");

        Assert.DoesNotContain(diff.EtwChanges, e => e.Status == "Removed");
        Assert.DoesNotContain(diff.EtwChanges, e => e.SessionName == "PlaycastSleepMonitor");
        Assert.DoesNotContain(diff.KeyMetrics, m => m.Name == "Active ETW Sessions");
        Assert.DoesNotContain(diff.KeyMetrics, m => m.Name == "Total Live ETW Idle Rate");
        Assert.DoesNotContain(diff.ResolvedFindings, f =>
            f.Category.Equals("ETW Tracing", StringComparison.OrdinalIgnoreCase)
            || f.Id.StartsWith("ETW-", StringComparison.OrdinalIgnoreCase));
        Assert.False(diff.EtwComparisonComplete);
        Assert.Equal(0, diff.HealthScoreDelta);
        Assert.True(before.HealthScore < after.HealthScore);
        Assert.True(diff.HealthScoreBefore > before.HealthScore);

        var html = HtmlReportGenerator.GenerateDiffHtml(diff);
        Assert.Contains("enumeration failed", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Comparable excl. ETW", html, StringComparison.Ordinal);

        using var writer = new StringWriter();
        ConsoleRenderer.RenderDiff(diff, writer, useColor: false);
        Assert.Contains("ETW session comparison skipped", writer.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void SourceGeneratedJson_PreservesFailedEtwEnumerationFlag()
    {
        var original = new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 0,
                EnumerationSucceeded = false
            }
        };

        var json = JsonSerializer.Serialize(original, AuditJsonContext.Default.AuditSnapshot);
        var restored = JsonSerializer.Deserialize(json, AuditJsonContext.Default.AuditSnapshot);

        Assert.NotNull(restored);
        Assert.Equal(false, restored!.Etw.EnumerationSucceeded);
    }

    [Fact]
    public void SnapshotDiff_OmittedEtwCoverage_IsNotTreatedAsSuccessfulEnumeration()
    {
        var before = RuleEngine.Evaluate(RuleEngineTests.CreatePlaycastQaSnapshot());
        var omitted = new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 0,
                Sessions = []
            }
        };
        var json = JsonSerializer.Serialize(omitted, AuditJsonContext.Default.AuditSnapshot);
        Assert.DoesNotContain("enumerationSucceeded", json, StringComparison.OrdinalIgnoreCase);

        var after = RuleEngine.Evaluate(
            JsonSerializer.Deserialize(json, AuditJsonContext.Default.AuditSnapshot)
            ?? throw new InvalidOperationException("Failed to deserialize omitted-coverage snapshot."));
        Assert.Null(after.Etw.EnumerationSucceeded);

        var diff = SnapshotDiffer.Compare(before, after, "measured.json", "omitted.json");
        Assert.False(diff.EtwComparisonComplete);
        Assert.DoesNotContain(diff.EtwChanges, e => e.Status == "Removed");
        Assert.DoesNotContain(diff.ResolvedFindings, f =>
            f.Category.Equals("ETW Tracing", StringComparison.OrdinalIgnoreCase)
            || f.Id.StartsWith("ETW-", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void SnapshotDiff_AssertedEtwSuccessWithOmittedSessions_IsIncomplete()
    {
        var before = RuleEngine.Evaluate(RuleEngineTests.CreatePlaycastQaSnapshot());
        var asserted = new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 0,
                EnumerationSucceeded = true
            }
        };
        var json = JsonSerializer.Serialize(asserted, AuditJsonContext.Default.AuditSnapshot);
        Assert.DoesNotContain("\"sessions\"", json, StringComparison.OrdinalIgnoreCase);

        var after = RuleEngine.Evaluate(
            JsonSerializer.Deserialize(json, AuditJsonContext.Default.AuditSnapshot)
            ?? throw new InvalidOperationException("Failed to deserialize asserted-success snapshot."));
        Assert.True(after.Etw.EnumerationSucceeded);
        Assert.Null(after.Etw.Sessions);

        var diff = SnapshotDiffer.Compare(before, after, "measured.json", "asserted.json");
        Assert.False(diff.EtwComparisonComplete);
        Assert.DoesNotContain(diff.EtwChanges, e => e.Status == "Removed");
        Assert.DoesNotContain(diff.ResolvedFindings, f => f.Id.StartsWith("ETW-", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void SnapshotDiff_DoesNotTreatNewProcessObserverExclusionAsResolvedProcFinding()
    {
        var processIo = new ProcessAuditData
        {
            TopByIoOtherOps =
            [
                new ProcessSample { Pid = 13036, Name = "dotnet", IoOtherOpsPerSec = 592, IoOtherKBPerSec = 37 }
            ]
        };
        var memory = new MemoryData
        {
            TotalPhysicalMiB = 16384,
            AvailablePhysicalMiB = 8192,
            CommitUsedMiB = 4096,
            CommitLimitMiB = 16384,
            SystemCommitAvailable = true,
            PagingConfigurationAvailable = true,
            AutomaticManagedPagefile = true
        };
        var before = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = memory,
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] },
            Processes = processIo with { ExcludedObserverPids = [] }
        });
        var after = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = memory,
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] },
            Processes = processIo with
            {
                ExcludedObserverPids = [13036, 26884],
                ObserverExclusionPolicy = ProcessObserverFilter.LauncherAncestorsExclusionPolicy,
                ObserverExclusionLauncherCount = 1
            }
        });

        Assert.Contains(before.Findings, f => f.Id == "PROC-IO-DOTNET");
        Assert.DoesNotContain(after.Findings, f => f.Id == "PROC-IO-DOTNET");

        var diff = SnapshotDiffer.Compare(before, after, "legacy-no-exclusion.json", "v1.0.2-exclusion.json");
        Assert.False(diff.ProcessObserverComparisonComplete);
        Assert.DoesNotContain(diff.ResolvedFindings, f => f.Id == "PROC-IO-DOTNET");
        Assert.DoesNotContain(diff.IntroducedFindings, f => f.Id == "PROC-IO-DOTNET");

        var html = HtmlReportGenerator.GenerateDiffHtml(diff);
        Assert.Contains("Process observer comparison skipped", html, StringComparison.Ordinal);
        Assert.Contains("Comparable excl. process observer", html, StringComparison.Ordinal);
    }

    [Fact]
    public void SnapshotDiff_ComparesProcessFindingsWhenOnlySelfPidDiffersUnderSamePolicy()
    {
        var memory = new MemoryData
        {
            TotalPhysicalMiB = 16384,
            AvailablePhysicalMiB = 8192,
            CommitUsedMiB = 4096,
            CommitLimitMiB = 16384,
            SystemCommitAvailable = true,
            PagingConfigurationAvailable = true,
            AutomaticManagedPagefile = true
        };
        var processIo = new ProcessAuditData
        {
            ObserverExclusionPolicy = ProcessObserverFilter.LauncherAncestorsExclusionPolicy,
            ObserverExclusionLauncherCount = 0,
            TopByIoOtherOps =
            [
                new ProcessSample { Pid = 5000, Name = "playcastservice", IoOtherOpsPerSec = 600, IoOtherKBPerSec = 40 }
            ]
        };
        var before = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = memory,
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] },
            Processes = processIo with { ExcludedObserverPids = [100] }
        });
        var after = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = memory,
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] },
            Processes = processIo with { ExcludedObserverPids = [200] }
        });

        Assert.Contains(before.Findings, f => f.Id == "PROC-IO-PLAYCASTSERVICE");
        Assert.Contains(after.Findings, f => f.Id == "PROC-IO-PLAYCASTSERVICE");

        var diff = SnapshotDiffer.Compare(before, after, "run-a.json", "run-b.json");
        Assert.True(diff.ProcessObserverComparisonComplete);
        Assert.Contains(diff.PersistingFindings, f => f.Id == "PROC-IO-PLAYCASTSERVICE");
        Assert.Empty(diff.ResolvedFindings);
        Assert.Empty(diff.IntroducedFindings);
    }

    [Fact]
    public void SnapshotDiff_SkipsProcWorsenedWhenReportingScopeDiffers()
    {
        var memory = new MemoryData
        {
            TotalPhysicalMiB = 16384,
            AvailablePhysicalMiB = 8192,
            CommitUsedMiB = 4096,
            CommitLimitMiB = 16384,
            SystemCommitAvailable = true,
            PagingConfigurationAvailable = true,
            AutomaticManagedPagefile = true
        };
        var before = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = memory,
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] },
            Processes = new ProcessAuditData
            {
                ObserverExclusionPolicy = ProcessObserverFilter.LauncherAncestorsExclusionPolicy,
                ObserverExclusionLauncherCount = 1,
                ExcludedObserverPids = [13036, 26884],
                TopByIoOtherOps =
                [
                    new ProcessSample { Pid = 9000, Name = "dotnet", IoOtherOpsPerSec = 350, IoOtherKBPerSec = 20 }
                ]
            }
        });
        var after = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = memory,
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] },
            Processes = new ProcessAuditData
            {
                ObserverExclusionPolicy = ProcessObserverFilter.LauncherAncestorsExclusionPolicy,
                ObserverExclusionLauncherCount = 0,
                ExcludedObserverPids = [26884],
                TopByIoOtherOps =
                [
                    new ProcessSample { Pid = 13036, Name = "dotnet", IoOtherOpsPerSec = 1100, IoOtherKBPerSec = 65 }
                ]
            }
        });

        Assert.Contains(before.Findings, f => f.Id == "PROC-IO-DOTNET");
        Assert.Contains(after.Findings, f => f.Id == "PROC-IO-DOTNET");
        Assert.True(before.Findings.Single(f => f.Id == "PROC-IO-DOTNET").Severity < after.Findings.Single(f => f.Id == "PROC-IO-DOTNET").Severity);

        var diff = SnapshotDiffer.Compare(before, after);
        Assert.False(diff.ProcessObserverComparisonComplete);
        Assert.DoesNotContain(diff.WorsenedFindings, f => f.Id == "PROC-IO-DOTNET");
        Assert.DoesNotContain(diff.PersistingFindings, f => f.Id == "PROC-IO-DOTNET");
    }

    [Fact]
    public void SnapshotDiff_DoesNotTreatMissingPagingCoverageAsResolvedPagefileFinding()
    {
        var before = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = new MemoryData
            {
                TotalPhysicalMiB = 16384,
                AvailablePhysicalMiB = 8192,
                CommitUsedMiB = 8192,
                CommitLimitMiB = 8192,
                SystemCommitAvailable = true,
                PagingConfigurationAvailable = true,
                AutomaticManagedPagefile = false,
                ConfiguredPagingFiles = [],
                ActivePagefileSizeMiB = 0
            },
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] }
        });
        var after = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = new MemoryData
            {
                TotalPhysicalMiB = 16384,
                AvailablePhysicalMiB = 8192,
                CommitUsedMiB = 8192,
                CommitLimitMiB = 8192,
                SystemCommitAvailable = true,
                PagingConfigurationAvailable = false
            },
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] }
        });

        Assert.Contains(before.Findings, f => f.Id == "MEM-001");
        Assert.DoesNotContain(after.Findings, f => f.Id == "MEM-001");

        var diff = SnapshotDiffer.Compare(before, after, "measured-paging.json", "unobserved-paging.json");
        Assert.False(diff.PagingComparisonComplete);
        Assert.DoesNotContain(diff.ResolvedFindings, f => f.Id == "MEM-001");
        Assert.DoesNotContain(diff.IntroducedFindings, f => f.Id == "MEM-001");
        Assert.Equal(0, diff.HealthScoreDelta);
        Assert.True(diff.HealthScoreBefore > before.HealthScore);

        var html = HtmlReportGenerator.GenerateDiffHtml(diff);
        Assert.Contains("Paging comparison skipped", html, StringComparison.Ordinal);
        Assert.Contains("Comparable excl. paging", html, StringComparison.Ordinal);

        using var writer = new StringWriter();
        ConsoleRenderer.RenderDiff(diff, writer, useColor: false);
        Assert.Contains("Paging comparison skipped", writer.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void SnapshotDiff_DoesNotTreatUnevaluableCommitAsResolvedPagefileFinding()
    {
        var before = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = new MemoryData
            {
                TotalPhysicalMiB = 16384,
                AvailablePhysicalMiB = 8192,
                CommitUsedMiB = 8192,
                CommitLimitMiB = 8192,
                SystemCommitAvailable = true,
                PagingConfigurationAvailable = true,
                AutomaticManagedPagefile = false,
                ConfiguredPagingFiles = [],
                ActivePagefileSizeMiB = 0
            },
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] }
        });
        var after = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = new MemoryData
            {
                TotalPhysicalMiB = 16384,
                AvailablePhysicalMiB = 8192,
                CommitUsedMiB = 0,
                CommitLimitMiB = 0,
                SystemCommitAvailable = false,
                PagingConfigurationAvailable = true,
                AutomaticManagedPagefile = false,
                ConfiguredPagingFiles = [],
                ActivePagefileSizeMiB = 0
            },
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] }
        });

        Assert.Contains(before.Findings, f => f.Id == "MEM-001");
        Assert.DoesNotContain(after.Findings, f => f.Id == "MEM-001");

        var diff = SnapshotDiffer.Compare(before, after, "measured-commit.json", "unmeasured-commit.json");
        Assert.False(diff.PagingComparisonComplete);
        Assert.DoesNotContain(diff.ResolvedFindings, f => f.Id == "MEM-001");
        Assert.DoesNotContain(diff.IntroducedFindings, f => f.Id == "MEM-001");
    }

    [Fact]
    public void SnapshotDiff_ReportsMem001Introduced_WhenAfterSnapshotConfirmsDisabledPagefile()
    {
        var before = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = new MemoryData
            {
                TotalPhysicalMiB = 16384,
                AvailablePhysicalMiB = 8192,
                CommitUsedMiB = 0,
                CommitLimitMiB = 0,
                SystemCommitAvailable = false,
                PagingConfigurationAvailable = true,
                AutomaticManagedPagefile = true,
                ConfiguredPagingFiles = [@"?:\pagefile.sys"],
                ActivePagefileSizeMiB = 0
            },
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] }
        });
        var after = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = new MemoryData
            {
                TotalPhysicalMiB = 16384,
                AvailablePhysicalMiB = 8192,
                CommitUsedMiB = 8192,
                CommitLimitMiB = 8192,
                SystemCommitAvailable = true,
                PagingConfigurationAvailable = true,
                AutomaticManagedPagefile = false,
                ConfiguredPagingFiles = [],
                ActivePagefileSizeMiB = 0
            },
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] }
        });

        Assert.DoesNotContain(before.Findings, f => f.Id == "MEM-001");
        Assert.Contains(after.Findings, f => f.Id == "MEM-001");

        var diff = SnapshotDiffer.Compare(before, after, "before.json", "after.json");
        Assert.True(diff.PagingComparisonComplete);
        Assert.Contains(diff.IntroducedFindings, f => f.Id == "MEM-001");
    }

    [Fact]
    public void SnapshotDiff_DoesNotIntroduceMem001_WhenBaselinePagingStateWasInconclusive()
    {
        var before = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = new MemoryData
            {
                TotalPhysicalMiB = 16384,
                AvailablePhysicalMiB = 8192,
                CommitUsedMiB = 0,
                CommitLimitMiB = 0,
                SystemCommitAvailable = false,
                PagingConfigurationAvailable = true,
                AutomaticManagedPagefile = false,
                ConfiguredPagingFiles = [],
                ActivePagefileSizeMiB = 0
            },
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] }
        });
        var after = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = new MemoryData
            {
                TotalPhysicalMiB = 16384,
                AvailablePhysicalMiB = 8192,
                CommitUsedMiB = 8192,
                CommitLimitMiB = 8192,
                SystemCommitAvailable = true,
                PagingConfigurationAvailable = true,
                AutomaticManagedPagefile = false,
                ConfiguredPagingFiles = [],
                ActivePagefileSizeMiB = 0
            },
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] }
        });

        var diff = SnapshotDiffer.Compare(before, after, "inconclusive-before.json", "confirmed-after.json");
        Assert.DoesNotContain(diff.IntroducedFindings, f => f.Id == "MEM-001");
        Assert.Contains(diff.ConfirmedAfterOnlyFindings, f => f.Id == "MEM-001");
    }

    [Fact]
    public void SnapshotDiff_PagingComparable_WhenBothSnapshotsRuleOutMem001ByRegistryOnly()
    {
        static AuditSnapshot ManagedWithoutCommit() => RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = new MemoryData
            {
                TotalPhysicalMiB = 16384,
                AvailablePhysicalMiB = 8192,
                CommitUsedMiB = 0,
                CommitLimitMiB = 0,
                SystemCommitAvailable = false,
                PagingConfigurationAvailable = true,
                AutomaticManagedPagefile = true,
                ConfiguredPagingFiles = [@"?:\pagefile.sys"],
                ActivePagefileSizeMiB = 0
            },
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] }
        });

        var diff = SnapshotDiffer.Compare(ManagedWithoutCommit(), ManagedWithoutCommit(), "a.json", "b.json");
        Assert.True(diff.PagingComparisonComplete);
        Assert.DoesNotContain(diff.IntroducedFindings, f => f.Id == "MEM-001");
        Assert.Empty(diff.ConfirmedAfterOnlyFindings);
    }

    [Fact]
    public void SnapshotDiff_ReportsMem001Resolved_WhenAfterRegistryRulesOutDisabledPagefile()
    {
        var before = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = new MemoryData
            {
                TotalPhysicalMiB = 16384,
                AvailablePhysicalMiB = 8192,
                CommitUsedMiB = 8192,
                CommitLimitMiB = 8192,
                SystemCommitAvailable = true,
                PagingConfigurationAvailable = true,
                AutomaticManagedPagefile = false,
                ConfiguredPagingFiles = [],
                ActivePagefileSizeMiB = 0
            },
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] }
        });
        var after = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = new MemoryData
            {
                TotalPhysicalMiB = 16384,
                AvailablePhysicalMiB = 8192,
                CommitUsedMiB = 0,
                CommitLimitMiB = 0,
                SystemCommitAvailable = false,
                PagingConfigurationAvailable = true,
                AutomaticManagedPagefile = true,
                ConfiguredPagingFiles = [@"?:\pagefile.sys"],
                ActivePagefileSizeMiB = 0
            },
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] }
        });

        var diff = SnapshotDiffer.Compare(before, after, "broken.json", "fixed-registry.json");
        Assert.True(diff.PagingComparisonComplete);
        Assert.Contains(diff.ResolvedFindings, f => f.Id == "MEM-001");
        Assert.DoesNotContain(diff.IntroducedFindings, f => f.Id == "MEM-001");
    }

    [Fact]
    public void HtmlAndConsole_ShowUnconfirmedPagefile_WhenRegistryEmptyWithoutCommitMetrics()
    {
        var snap = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = new MemoryData
            {
                TotalPhysicalMiB = 16384,
                AvailablePhysicalMiB = 8192,
                CommitUsedMiB = 0,
                CommitLimitMiB = 0,
                SystemCommitAvailable = false,
                PagingConfigurationAvailable = true,
                AutomaticManagedPagefile = false,
                ConfiguredPagingFiles = [],
                ActivePagefileSizeMiB = 0
            }
        });

        var html = HtmlReportGenerator.GenerateAuditHtml(snap);
        Assert.Contains("Unconfirmed (registry empty; commit unmeasured)", html);
        Assert.DoesNotContain("Pagefile Disabled", html);

        using var writer = new StringWriter();
        ConsoleRenderer.RenderAudit(snap, writer, useColor: false);
        Assert.Contains("Unconfirmed (registry empty; commit unmeasured)", writer.ToString());
        Assert.DoesNotContain("Pagefile: Disabled", writer.ToString());
    }

    [Fact]
    public void SnapshotDiff_DuplicateCaseInsensitiveSessionNames_KeepTheFirstAndDoNotThrow()
    {
        static AuditSnapshot Snap() => RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 2,
                EnumerationSucceeded = true,
                Sessions =
                [
                    new EtwSessionInfo { Name = "DupSession", BufferSizeKB = 64, LiveRateKBPerSec = 10 },
                    new EtwSessionInfo { Name = "dupsession", BufferSizeKB = 64, LiveRateKBPerSec = 800 }
                ]
            }
        });

        var diff = SnapshotDiffer.Compare(Snap(), Snap(), "a.json", "b.json");
        Assert.True(diff.EtwComparisonComplete);
        Assert.DoesNotContain(diff.EtwChanges, e => e.SessionName.Equals("DupSession", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void ConsoleRenderer_ShowsLowAndInfoCountsAndTruncationIndicator()
    {
        var evaluated = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                TotalLiveRateKBPerSec = 2000,
                EnumerationSucceeded = true,
                Sessions =
                [
                    new EtwSessionInfo
                    {
                        Name = "NoisyTrace",
                        BufferSizeKB = 64,
                        NumberOfBuffers = 256,
                        FlushTimer = 1,
                        LiveRateKBPerSec = 2000,
                        LogFileMode = 0x100,
                        Providers =
                        [
                            Provider(KnownCatalog.Win32kProvider, "Microsoft-Windows-Win32k"),
                            Provider(KnownCatalog.DwmCoreProvider, "Microsoft-Windows-Dwm-Core"),
                            Provider(KnownCatalog.DxgKrnlProvider, "Microsoft-Windows-DxgKrnl"),
                            Provider(KnownCatalog.KernelProcessProvider, "Microsoft-Windows-Kernel-Process")
                        ]
                    }
                ]
            },
            KernelPool = new KernelPoolData
            {
                TopNonPagedTags = [new PoolTagUsage("EtwB", 146.7, 0, 1, 0, null)]
            },
            CpuBoost = new CpuBoostAuditData
            {
                KernelProcessorPowerEvent37Count7Days = 30
            }
        });

        using var writer = new StringWriter();
        ConsoleRenderer.RenderAudit(evaluated, writer, useColor: false);
        string console = writer.ToString();
        Assert.Contains("Low: 1, Info: 1", console, StringComparison.Ordinal);
        Assert.Contains("Findings (3):", console, StringComparison.Ordinal);
        Assert.Contains("... (+3 more in HTML/JSON)", console, StringComparison.Ordinal);
        Assert.Contains("Next:", console, StringComparison.Ordinal);
        Assert.Contains("Open the HTML report saved with this run", console, StringComparison.Ordinal);

        using var noHtmlWriter = new StringWriter();
        ConsoleRenderer.RenderAudit(evaluated, noHtmlWriter, useColor: false, htmlReportAvailable: false);
        string noHtmlConsole = noHtmlWriter.ToString();
        Assert.Contains("HTML output was skipped", noHtmlConsole, StringComparison.Ordinal);
        Assert.DoesNotContain("Open the HTML report saved with this run", noHtmlConsole, StringComparison.Ordinal);
    }

    [Fact]
    public void HtmlAndConsole_ShowRootCauseOrderAdminAndRestartTags()
    {
        var snap = RuleEngine.Evaluate(RuleEngineTests.CreateBrokenPreFixSnapshot());
        var html = HtmlReportGenerator.GenerateAuditHtml(snap);

        Assert.Contains("Start Here — Recommended Fix Order", html);
        Assert.Contains("Fix First (Root Causes)", html);
        Assert.Contains("Re-check After Restart (Likely Symptoms)", html);
        Assert.Contains("Admin Required", html);
        Assert.Contains("Restart Required", html);
        Assert.Contains("sysdm.cpl", html);
        Assert.DoesNotContain("shutdown /r /t 0", html);

        using var writer = new StringWriter();
        ConsoleRenderer.RenderAudit(snap, writer, useColor: false);
        string console = writer.ToString();
        Assert.Contains("Next:", console, StringComparison.Ordinal);
        Assert.Contains("Cmd:", console, StringComparison.Ordinal);
        Assert.Contains("[Admin]", console, StringComparison.Ordinal);
        Assert.Contains("[Restart required]", console, StringComparison.Ordinal);
        Assert.Contains("Fix first:", console, StringComparison.Ordinal);
        Assert.DoesNotContain("shutdown /r /t 0", console);
    }

    [Theory]
    [InlineData(true, "session", null, null, null, null, "xterm-256color", true)]
    [InlineData(true, null, "vscode", null, null, null, null, true)]
    [InlineData(true, null, null, "7600", null, null, "xterm", true)]
    [InlineData(true, null, null, null, "220401", null, null, true)]
    [InlineData(true, null, null, null, null, @"C:\Program Files\WezTerm\wezterm.exe", null, true)]
    [InlineData(true, null, null, null, null, null, "xterm-256color", false)]
    [InlineData(false, "session", "vscode", "7600", "1", "wezterm", "xterm", false)]
    [InlineData(true, "session", null, null, null, null, "dumb", false)]
    public void ConsoleHyperlink_DetectsOsc8CapableTerminals(
        bool vtEnabled,
        string? wtSession,
        string? termProgram,
        string? vteVersion,
        string? konsoleVersion,
        string? wezTermExecutable,
        string? term,
        bool expected)
    {
        Assert.Equal(
            expected,
            ConsoleHyperlink.ShouldUseHyperlinks(
                vtEnabled, wtSession, termProgram, vteVersion, konsoleVersion, wezTermExecutable, term));
    }

    [Fact]
    public void ConsoleHyperlink_FormatsPlainAndOsc8FilePaths()
    {
        const string windowsPath = @"C:\Users\Administrator\winperf-audit report#1%.html";
        Assert.Equal(windowsPath, ConsoleHyperlink.FormatFilePath(windowsPath, useHyperlinks: false));

        string linked = ConsoleHyperlink.FormatFilePath(windowsPath, useHyperlinks: true);
        Assert.Contains(windowsPath, linked, StringComparison.Ordinal);
        Assert.StartsWith("\x1b]8;;file:///", linked, StringComparison.Ordinal);
        Assert.Contains("%20", linked, StringComparison.Ordinal);
        Assert.Contains("%23", linked, StringComparison.Ordinal);
        Assert.Contains("%25", linked, StringComparison.Ordinal);
        Assert.EndsWith("\x1b]8;;\x1b\\", linked, StringComparison.Ordinal);

        string injected = "C:\\temp\\\u001b[2Jreport.html";
        string sanitized = ConsoleHyperlink.FormatFilePath(injected, useHyperlinks: true);
        Assert.DoesNotContain("\x1b]8;;", sanitized, StringComparison.Ordinal);
        Assert.Contains("?[2Jreport.html", sanitized, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true, false, null, null, false)]
    [InlineData(false, true, null, null, false)]
    [InlineData(false, false, "1", null, false)]
    [InlineData(false, false, " ", "xterm-256color", false)]
    [InlineData(false, false, "", null, true)]
    [InlineData(false, false, null, "dumb", false)]
    [InlineData(false, false, null, "DUMB", false)]
    [InlineData(false, false, null, "xterm-256color", true)]
    [InlineData(false, false, null, null, true)]
    public void ConsoleColorPolicy_HonorsFlagRedirectNoColorAndDumbTerm(
        bool noColorFlag,
        bool isOutputRedirected,
        string? noColorEnv,
        string? termEnv,
        bool expected)
    {
        Assert.Equal(
            expected,
            ConsoleColorPolicy.ShouldAttemptColor(noColorFlag, isOutputRedirected, noColorEnv, termEnv));
    }

    [Fact]
    public void ConsoleRenderer_EmitsAnsiWhenColorEnabledAndOmitsItWhenDisabled()
    {
        var snap = new AuditSnapshot
        {
            ToolVersion = "1.0.3",
            System = new SystemInfoData { MachineName = "HP-6560b" },
            HealthScore = 54,
            Findings =
            [
                new AuditFinding
                {
                    Id = "CPU-001",
                    Severity = Severity.Critical,
                    Title = "Elevated idle CPU",
                    Summary = "High kernel time.",
                    RemediationCommands = ["Check DV-001"]
                }
            ]
        };

        using var plain = new StringWriter();
        ConsoleRenderer.RenderAudit(snap, plain, useColor: false);
        Assert.DoesNotContain("\x1b[", plain.ToString(), StringComparison.Ordinal);

        using var colored = new StringWriter();
        ConsoleRenderer.RenderAudit(snap, colored, useColor: true);
        string audit = colored.ToString();
        Assert.Contains("\x1b[1;36m", audit, StringComparison.Ordinal);
        Assert.Contains("\x1b[1;31m", audit, StringComparison.Ordinal);
        Assert.Contains("\x1b[0m", audit, StringComparison.Ordinal);

        var diff = new SnapshotDiff
        {
            BeforeLabel = "before.json",
            AfterLabel = "after.json",
            HealthScoreBefore = 40,
            HealthScoreAfter = 90,
            KeyMetrics = [new MetricDelta("Idle CPU", "%", 20, 2, LowerIsBetter: true)]
        };

        using var plainDiff = new StringWriter();
        ConsoleRenderer.RenderDiff(diff, plainDiff, useColor: false);
        Assert.DoesNotContain("\x1b[", plainDiff.ToString(), StringComparison.Ordinal);

        using var coloredDiff = new StringWriter();
        ConsoleRenderer.RenderDiff(diff, coloredDiff, useColor: true);
        Assert.Contains("\x1b[1;36m", coloredDiff.ToString(), StringComparison.Ordinal);
        Assert.Contains("\x1b[1;32m", coloredDiff.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void ConsoleRenderer_ReplacesTerminalControlsInReportText()
    {
        const string injected = "\u001b[2J\u001b[Hsession";
        var snap = new AuditSnapshot
        {
            System = new SystemInfoData { MachineName = injected, CpuName = "cpu\u009b31m" },
            Findings =
            [
                new AuditFinding
                {
                    Id = "ETW-SES-X",
                    Severity = Severity.High,
                    Title = $"Runaway idle ETW session '{injected}'",
                    Summary = "ETW session '\u007f' is streaming.",
                    Evidence = ["Session: '\u0007'"]
                }
            ]
        };

        using var auditWriter = new StringWriter();
        ConsoleRenderer.RenderAudit(snap, auditWriter, useColor: true);
        string audit = auditWriter.ToString();
        Assert.Contains("?[2J?[Hsession", audit, StringComparison.Ordinal);
        Assert.Contains("cpu?31m", audit, StringComparison.Ordinal);
        Assert.Contains("ETW session '?' is streaming.", audit, StringComparison.Ordinal);
        Assert.Contains("Session: '?'", audit, StringComparison.Ordinal);
        Assert.DoesNotContain("\u001b[2J", audit, StringComparison.Ordinal);
        Assert.DoesNotContain("\u009b", audit, StringComparison.Ordinal);

        var diff = new SnapshotDiff
        {
            BeforeLabel = "before.json",
            AfterLabel = "after\u001b[0m.json",
            EtwChanges = [new EtwSessionDelta(injected, "Added", 0, 12, 0, 1)],
            IntroducedFindings =
            [
                new AuditFinding { Id = "ETW-SES-X", Severity = Severity.High, Title = $"Runaway '{injected}'" }
            ]
        };

        using var diffWriter = new StringWriter();
        ConsoleRenderer.RenderDiff(diff, diffWriter, useColor: true);
        string rendered = diffWriter.ToString();
        Assert.Contains("?[2J?[Hsession", rendered, StringComparison.Ordinal);
        Assert.Contains("after?[0m.json", rendered, StringComparison.Ordinal);
        Assert.DoesNotContain("\u001b[2J", rendered, StringComparison.Ordinal);
        Assert.DoesNotContain("\u001b[0m.json", rendered, StringComparison.Ordinal);
    }

    [Fact]
    public void HtmlReport_ShowsAllocatedBuffersAndDashForLegacySessions()
    {
        var html = HtmlReportGenerator.GenerateAuditHtml(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 2,
                Sessions =
                [
                    new EtwSessionInfo { Name = "allocated", BufferSizeKB = 64, NumberOfBuffers = 256, LiveRateKBPerSec = 1 },
                    new EtwSessionInfo { Name = "legacy-session", BufferSizeKB = 64, LiveRateKBPerSec = 1 }
                ]
            }
        });

        Assert.Contains("Alloc MiB", html, StringComparison.Ordinal);
        Assert.Contains(16d.ToString("F2"), html, StringComparison.Ordinal);
        Assert.Contains("<span class=\"muted\">—</span>", html, StringComparison.Ordinal);
    }

    [Fact]
    public void SourceGeneratedJson_DefaultsMissingEtwBufferFields()
    {
        const string json = """
            {
              "etw": {
                "totalSessionCount": 1,
                "sessions": [
                  { "name": "legacy", "bufferSizeKB": 64, "liveRateKBPerSec": 10 }
                ]
              }
            }
            """;

        var restored = JsonSerializer.Deserialize(json, AuditJsonContext.Default.AuditSnapshot);
        Assert.NotNull(restored);
        var session = Assert.Single(restored!.Etw.Sessions!);
        Assert.Equal("legacy", session.Name);
        Assert.Equal(0u, session.NumberOfBuffers);
        Assert.Equal(0u, session.FlushTimer);
        Assert.Equal(0, session.AllocatedBufferMiB);
    }

    private static EtwProviderSubscription Provider(Guid id, string name) => new()
    {
        ProviderId = id,
        ProviderName = name,
        Level = 5,
        MatchAnyKeyword = ulong.MaxValue
    };
}
