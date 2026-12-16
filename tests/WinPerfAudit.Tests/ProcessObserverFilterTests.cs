using System.Text.Json;
using WinPerfAudit.Core.Analysis;
using WinPerfAudit.Core.Models;
using Xunit;

namespace WinPerfAudit.Tests;

public sealed class ProcessObserverFilterTests
{
    [Theory]
    [InlineData("dotnet", true)]
    [InlineData("DOTNET.EXE", true)]
    [InlineData("dnx", true)]
    [InlineData(" dnx.exe ", true)]
    [InlineData("pwsh", false)]
    [InlineData("cmd.exe", false)]
    [InlineData("dotnet-ef", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void IsAuditLauncherName_MatchesOnlyDotnetAndDnx(string? name, bool expected)
    {
        Assert.Equal(expected, ProcessObserverFilter.IsAuditLauncherName(name));
    }

    [Fact]
    public void ResolveExcludedObservers_AlwaysIncludesSelfEvenWhenLookupFails()
    {
        var excluded = ProcessObserverFilter.ResolveExcludedObservers(26884, _ => null);

        Assert.Single(excluded);
        Assert.True(excluded.TryGetValue(26884, out long created));
        Assert.Equal(0, created);
    }

    [Fact]
    public void ResolveExcludedObservers_ExcludesSelfAndDotnetDnxAncestors_StopsAtShell()
    {
        var tree = new Dictionary<int, ProcessAncestryNode>
        {
            [100] = new(100, 10, "pwsh", 1000),
            [200] = new(200, 100, "cmd", 2000),
            [13036] = new(13036, 200, "dotnet", 3000),
            [26884] = new(26884, 13036, "winperf-audit", 4000)
        };

        var excluded = ProcessObserverFilter.ResolveExcludedObservers(
            26884,
            pid => tree.TryGetValue(pid, out var node) ? node : null);

        Assert.Equal([13036, 26884], excluded.Keys.OrderBy(p => p).ToArray());
        Assert.DoesNotContain(200, excluded.Keys);
        Assert.DoesNotContain(100, excluded.Keys);
    }

    [Fact]
    public void ResolveExcludedObservers_WalksContiguousDnxAndDotnetChain()
    {
        var tree = new Dictionary<int, ProcessAncestryNode>
        {
            [100] = new(100, 10, "pwsh", 1000),
            [150] = new(150, 100, "dnx.exe", 1500),
            [200] = new(200, 150, "DOTNET.EXE", 2000),
            [300] = new(300, 200, "winperf-audit", 3000)
        };

        var excluded = ProcessObserverFilter.ResolveExcludedObservers(
            300,
            pid => tree.TryGetValue(pid, out var node) ? node : null);

        Assert.Equal([150, 200, 300], excluded.Keys.OrderBy(p => p).ToArray());
    }

    [Fact]
    public void ResolveExcludedObservers_DoesNotCrossNonLauncherAncestor()
    {
        var tree = new Dictionary<int, ProcessAncestryNode>
        {
            [50] = new(50, 10, "dotnet", 500),
            [100] = new(100, 50, "pwsh", 1000),
            [300] = new(300, 100, "winperf-audit", 3000)
        };

        var excluded = ProcessObserverFilter.ResolveExcludedObservers(
            300,
            pid => tree.TryGetValue(pid, out var node) ? node : null);

        Assert.Equal([300], excluded.Keys.OrderBy(p => p).ToArray());
    }

    [Fact]
    public void ResolveExcludedObservers_IgnoresRecycledParentPidWithNewerCreationTime()
    {
        var tree = new Dictionary<int, ProcessAncestryNode>
        {
            [13036] = new(13036, 100, "dotnet", 5000), // Created AFTER child => recycled PID
            [26884] = new(26884, 13036, "winperf-audit", 4000)
        };

        var excluded = ProcessObserverFilter.ResolveExcludedObservers(
            26884,
            pid => tree.TryGetValue(pid, out var node) ? node : null);

        Assert.Equal([26884], excluded.Keys.OrderBy(p => p).ToArray());
    }

    [Fact]
    public void ResolveExcludedObservers_StopsOnCyclesAndDepthLimit()
    {
        var cyclic = new Dictionary<int, ProcessAncestryNode>
        {
            [200] = new(200, 300, "dotnet", 1000),
            [300] = new(300, 200, "winperf-audit", 2000)
        };

        var excludedCycle = ProcessObserverFilter.ResolveExcludedObservers(
            300,
            pid => cyclic.TryGetValue(pid, out var node) ? node : null);

        Assert.Equal([200, 300], excludedCycle.Keys.OrderBy(p => p).ToArray());

        var deep = new Dictionary<int, ProcessAncestryNode>
        {
            [10] = new(10, 5, "dotnet", 100),
            [20] = new(20, 10, "dotnet", 200),
            [30] = new(30, 20, "dotnet", 300),
            [40] = new(40, 30, "dotnet", 400),
            [50] = new(50, 40, "dotnet", 500),
            [60] = new(60, 50, "winperf-audit", 600)
        };

        var excludedDeep = ProcessObserverFilter.ResolveExcludedObservers(
            60,
            pid => deep.TryGetValue(pid, out var node) ? node : null);

        // Self + at most 4 launcher hops (50, 40, 30, 20); PID 10 is beyond cap.
        Assert.Equal([20, 30, 40, 50, 60], excludedDeep.Keys.OrderBy(p => p).ToArray());
    }

    [Fact]
    public void ProcessObserverReportingComparable_IgnoresCaptureLocalSelfPid()
    {
        var before = new ProcessAuditData
        {
            ObserverExclusionPolicy = ProcessObserverFilter.LauncherAncestorsExclusionPolicy,
            ObserverExclusionLauncherCount = 0,
            ExcludedObserverPids = [100]
        };
        var after = new ProcessAuditData
        {
            ObserverExclusionPolicy = ProcessObserverFilter.LauncherAncestorsExclusionPolicy,
            ObserverExclusionLauncherCount = 0,
            ExcludedObserverPids = [200]
        };

        Assert.True(ProcessObserverFilter.ProcessObserverReportingComparable(before, after));
    }

    [Fact]
    public void ProcessObserverReportingComparable_LegacySnapshotsWithoutPolicyMatchEachOther()
    {
        var before = new ProcessAuditData { ExcludedObserverPids = [] };
        var after = new ProcessAuditData { ExcludedObserverPids = [] };

        Assert.True(ProcessObserverFilter.ProcessObserverReportingComparable(before, after));
    }

    [Fact]
    public void ProcessObserverReportingComparable_LegacyVsCurrentPolicyIncomparable()
    {
        var legacy = new ProcessAuditData { ExcludedObserverPids = [] };
        var current = new ProcessAuditData
        {
            ObserverExclusionPolicy = ProcessObserverFilter.LauncherAncestorsExclusionPolicy,
            ObserverExclusionLauncherCount = 0,
            ExcludedObserverPids = [26884]
        };

        Assert.False(ProcessObserverFilter.ProcessObserverReportingComparable(legacy, current));
    }

    [Fact]
    public void CountReportingLauncherAncestors_OnlyCountsLaunchersPresentAtSampleEnd()
    {
        var activeExcluded = new HashSet<int> { 26884, 13036 };
        var endSamplePids = new HashSet<int> { 26884 };

        Assert.Equal(0, ProcessObserverFilter.CountReportingLauncherAncestors(activeExcluded, 26884, endSamplePids));

        endSamplePids.Add(13036);
        Assert.Equal(1, ProcessObserverFilter.CountReportingLauncherAncestors(activeExcluded, 26884, endSamplePids));
    }

    [Fact]
    public void FilterActiveExcludedPids_DropsRecycledLauncherPidAtSampleEnd()
    {
        var resolved = new Dictionary<int, long>
        {
            [26884] = 4000, // self
            [13036] = 3000, // launcher still alive with same creation time
            [13037] = 2000  // launcher exited and PID was recycled by a newer process
        };

        var endCreationTimes = new Dictionary<int, long>
        {
            [26884] = 4000,
            [13036] = 3000,
            [13037] = 9999
        };

        var active = ProcessObserverFilter.FilterActiveExcludedPids(
            26884,
            resolved,
            pid => endCreationTimes.TryGetValue(pid, out long ct) ? ct : null);

        Assert.Contains(26884, active);
        Assert.Contains(13036, active);
        Assert.DoesNotContain(13037, active);
    }

    [Fact]
    public void RuleEngine_SkipsExcludedObserverPids_ButStillFlagsUnrelatedDotnetProcess()
    {
        var snap = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] },
            Processes = new ProcessAuditData
            {
                ExcludedObserverPids = [13036, 26884],
                TopByIoOtherOps =
                [
                    new ProcessSample { Pid = 13036, Name = "dotnet", IoOtherOpsPerSec = 592, IoOtherKBPerSec = 37 },
                    new ProcessSample { Pid = 26884, Name = "winperf-audit", IoOtherOpsPerSec = 1200, IoOtherKBPerSec = 90 },
                    new ProcessSample { Pid = 5000, Name = "dotnet", IoOtherOpsPerSec = 450, IoOtherKBPerSec = 25 }
                ],
                TopByLiveCpu =
                [
                    new ProcessSample { Pid = 26884, Name = "winperf-audit", LiveCpuPercent = 8.5 },
                    new ProcessSample { Pid = 13036, Name = "dotnet", LiveCpuPercent = 6.2 }
                ]
            }
        });

        var ioFinding = Assert.Single(snap.Findings, f => f.Id.StartsWith("PROC-IO-", StringComparison.Ordinal));
        Assert.Equal("PROC-IO-DOTNET", ioFinding.Id);
        Assert.Contains(ioFinding.Evidence, e => e.Contains("PID 5000", StringComparison.Ordinal));
        Assert.DoesNotContain(ioFinding.Evidence, e => e.Contains("PID 13036", StringComparison.Ordinal));
        Assert.DoesNotContain(snap.Findings, f => f.Id.StartsWith("PROC-CPU-", StringComparison.Ordinal));
    }

    [Fact]
    public void LegacyJsonWithoutExcludedObserverPids_DeserializesAndEvaluatesNormally()
    {
        var original = new AuditSnapshot
        {
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] },
            Processes = new ProcessAuditData
            {
                TotalProcessCount = 1,
                TopByIoOtherOps =
                [
                    new ProcessSample { Pid = 5000, Name = "dotnet", IoOtherOpsPerSec = 500, IoOtherKBPerSec = 20 }
                ]
            }
        };

        string json = JsonSerializer.Serialize(original, AuditJsonContext.Default.AuditSnapshot);
        // Simulate a v1.0.0/v1.0.1 snapshot that predates excludedObserverPids.
        string legacyJson = json.Replace("\"excludedObserverPids\": [],", "", StringComparison.Ordinal);
        Assert.DoesNotContain("excludedObserverPids", legacyJson, StringComparison.Ordinal);

        var deserialized = JsonSerializer.Deserialize(legacyJson, AuditJsonContext.Default.AuditSnapshot);
        Assert.NotNull(deserialized);
        Assert.Empty(deserialized.Processes.ExcludedObserverPids);

        var evaluated = RuleEngine.Evaluate(deserialized);
        Assert.Contains(evaluated.Findings, f => f.Id == "PROC-IO-DOTNET");
    }
}
