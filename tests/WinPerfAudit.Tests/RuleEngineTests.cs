using WinPerfAudit.Core.Analysis;
using WinPerfAudit.Core.Models;
using Xunit;

namespace WinPerfAudit.Tests;

public sealed class RuleEngineTests
{
    public static AuditSnapshot CreateBrokenPreFixSnapshot() => new()
    {
        IsElevated = true,
        System = new SystemInfoData
        {
            MachineName = "MICROWIN11-DEV-AZ",
            OsProductName = "Windows 11 Pro 25H2",
            OsBuild = "26200.9974",
            Manufacturer = "ASUSTeK",
            Model = "Zenbook UX3405MA",
            CpuName = "Intel Core Ultra 7 155H",
            LogicalProcessorCount = 22,
            UptimeSeconds = 1800
        },
        DriverVerifier = new DriverVerifierData
        {
            IsActive = true,
            RegistryConfigured = true,
            RegistryFlags = 0x03bbefbb,
            LiveFlags = 0x03bbefbb,
            VerifiedDrivers = ["ndis.sys", "wdiwifi.sys", "keyboardcaster.sys", "mousecaster.sys"],
            DecodedFlags = VerifierFlagDecoder.Decode(0x03bbefbb),
            TrimCount = 185000
        },
        Memory = new MemoryData
        {
            TotalPhysicalMiB = 15739,
            AvailablePhysicalMiB = 5816,
            CommitUsedMiB = 12465,
            CommitLimitMiB = 15739,
            AutomaticManagedPagefile = false,
            ConfiguredPagingFiles = [],
            ActivePagefileSizeMiB = 0,
            OomEvent2004Count7Days = 12,
            CommitCrashCount7Days = 4
        },
        PerfCounters = new PerfCountersData
        {
            ProcessorTimePercent = new CounterStats { Avg = 14.42, P50 = 13.8, Max = 22.1, SampleCount = 10 },
            PrivilegedTimePercent = new CounterStats { Avg = 12.68, P50 = 12.1, Max = 19.4, SampleCount = 10 },
            DpcTimePercent = new CounterStats { Avg = 0.13, P50 = 0.10, Max = 0.25, SampleCount = 10 },
            InterruptTimePercent = new CounterStats { Avg = 0.13, P50 = 0.11, Max = 0.22, SampleCount = 10 },
            ContextSwitchesPerSec = new CounterStats { Avg = 42000, P50 = 40000, Max = 55000, SampleCount = 10 },
            PageFaultsPerSec = new CounterStats { Avg = 93257, P50 = 91000, Max = 112000, SampleCount = 10 },
            TransitionFaultsPerSec = new CounterStats { Avg = 84538, P50 = 83000, Max = 98000, SampleCount = 10 },
            PageReadsPerSec = new CounterStats { Avg = 2.5, P50 = 1.0, Max = 10.0, SampleCount = 10 }
        },
        Etw = new EtwAuditData
        {
            TotalSessionCount = 57,
            TotalLiveRateKBPerSec = 4120.5,
            Sessions =
            [
                new EtwSessionInfo
                {
                    Name = "intel.collector.lbr",
                    LoggerId = 18,
                    BufferSizeKB = 64,
                    BuffersWrittenStart = 55000,
                    BuffersWrittenEnd = 55250,
                    LiveRateKBPerSec = 3200.0,
                    LogFileMode = 0x100,
                    Providers =
                    [
                        new EtwProviderSubscription
                        {
                            ProviderId = KnownCatalog.Win32kProvider,
                            ProviderName = "Microsoft-Windows-Win32k",
                            Level = 5,
                            MatchAnyKeyword = ulong.MaxValue
                        }
                    ]
                }
            ]
        },
        KernelPool = new KernelPoolData
        {
            TotalNonPagedPoolMiB = 980,
            TopNonPagedTags =
            [
                new PoolTagUsage("EtwB", 146.8, 6.1, 2000, 100, KnownCatalog.ResolvePoolTagOwner("EtwB")),
                new PoolTagUsage("ViIn", 53.0, 0, 50000, 0, KnownCatalog.ResolvePoolTagOwner("ViIn"))
            ]
        },
        Storage = new StorageAuditData
        {
            FileCreateCloseAvgMs = 2.29,
            FileCreateCloseP50Ms = 2.10,
            FileCreateCloseP95Ms = 3.80,
            FileProbeIterations = 64
        }
    };

    public static AuditSnapshot CreateCleanPostFixSnapshot() => new()
    {
        IsElevated = true,
        System = new SystemInfoData
        {
            MachineName = "MICROWIN11-DEV-AZ",
            OsProductName = "Windows 11 Pro 25H2",
            OsBuild = "26200.9974",
            LogicalProcessorCount = 22,
            UptimeSeconds = 1200
        },
        DriverVerifier = new DriverVerifierData { IsActive = false },
        Memory = new MemoryData
        {
            TotalPhysicalMiB = 15739,
            AvailablePhysicalMiB = 10035,
            CommitUsedMiB = 9431,
            CommitLimitMiB = 31610,
            AutomaticManagedPagefile = true,
            ConfiguredPagingFiles = [@"?:\pagefile.sys"],
            ActivePagefileSizeMiB = 15872
        },
        PerfCounters = new PerfCountersData
        {
            ProcessorTimePercent = new CounterStats { Avg = 2.14, P50 = 1.8, Max = 4.1, SampleCount = 10 },
            PrivilegedTimePercent = new CounterStats { Avg = 0.86, P50 = 0.7, Max = 1.4, SampleCount = 10 },
            DpcTimePercent = new CounterStats { Avg = 0.04, P50 = 0.03, Max = 0.09, SampleCount = 10 },
            InterruptTimePercent = new CounterStats { Avg = 0.10, P50 = 0.09, Max = 0.19, SampleCount = 10 },
            ContextSwitchesPerSec = new CounterStats { Avg = 9942, P50 = 9500, Max = 14000, SampleCount = 10 },
            PageFaultsPerSec = new CounterStats { Avg = 5494, P50 = 4200, Max = 9000, SampleCount = 10 },
            TransitionFaultsPerSec = new CounterStats { Avg = 1200, P50 = 900, Max = 2500, SampleCount = 10 },
            PageReadsPerSec = new CounterStats { Avg = 1.2, P50 = 0.5, Max = 4.0, SampleCount = 10 }
        },
        Etw = new EtwAuditData { TotalSessionCount = 47, TotalLiveRateKBPerSec = 12.8 },
        Storage = new StorageAuditData
        {
            FileCreateCloseAvgMs = 1.12,
            FileCreateCloseP50Ms = 1.05,
            FileCreateCloseP95Ms = 1.50,
            FileProbeIterations = 64
        },
        CpuBoost = new CpuBoostAuditData
        {
            ActiveProbeExecuted = true,
            KernelProcessorPowerEvent37Count7Days = 22,
            MinReportedIdlePerfLimitPercent = 23.0,
            Classes =
            [
                new EfficiencyClassBoostResult { EfficiencyClass = 2, Label = "P-Core", LogicalCoreCount = 12, TestedCoreIndex = 0, IdlePerfLimitPercent = 100, LoadedPerfPercent = 156, EstimatedLoadedMHz = 3920, NominalMHz = 2500, BoostVerified = true },
                new EfficiencyClassBoostResult { EfficiencyClass = 1, Label = "E-Core", LogicalCoreCount = 8, TestedCoreIndex = 2, IdlePerfLimitPercent = 23, LoadedPerfPercent = 138, EstimatedLoadedMHz = 3450, NominalMHz = 2500, BoostVerified = true },
                new EfficiencyClassBoostResult { EfficiencyClass = 0, Label = "LP E-Core", LogicalCoreCount = 2, TestedCoreIndex = 20, IdlePerfLimitPercent = 28, LoadedPerfPercent = 84, EstimatedLoadedMHz = 2100, NominalMHz = 2500, BoostVerified = true }
            ]
        }
    };

    public static AuditSnapshot CreatePlaycastQaSnapshot() => CreateCleanPostFixSnapshot() with
    {
        Etw = new EtwAuditData
        {
            TotalSessionCount = 54,
            TotalLiveRateKBPerSec = 2419.2,
            Sessions =
            [
                new EtwSessionInfo
                {
                    Name = "PlaycastSleepMonitor",
                    LoggerId = 41,
                    BufferSizeKB = 64,
                    BuffersWrittenStart = 147812,
                    BuffersWrittenEnd = 148001,
                    LiveRateKBPerSec = 2419.2,
                    LogFileMode = 0x100,
                    Providers =
                    [
                        new EtwProviderSubscription
                        {
                            ProviderId = KnownCatalog.Win32kProvider,
                            ProviderName = "Microsoft-Windows-Win32k",
                            Level = 5,
                            MatchAnyKeyword = ulong.MaxValue
                        },
                        new EtwProviderSubscription
                        {
                            ProviderId = KnownCatalog.KernelPowerProvider,
                            ProviderName = "Microsoft-Windows-Kernel-Power",
                            Level = 5,
                            MatchAnyKeyword = 0x414
                        }
                    ]
                }
            ]
        },
        Processes = new ProcessAuditData
        {
            TotalProcessCount = 210,
            TopByIoOtherOps =
            [
                new ProcessSample
                {
                    Pid = 12728,
                    Name = "PlaycastService",
                    LiveCpuPercent = 0.071,
                    CumulativeCpuSeconds = 80.2,
                    PrivateMemoryMiB = 39.7,
                    Threads = 50,
                    Handles = 887,
                    IoOtherOpsPerSec = 760.0,
                    IoOtherKBPerSec = 11.9
                }
            ]
        }
    };

    [Fact]
    public void BrokenPreFixSnapshot_TriggersAllExpectedRootCauseFindings()
    {
        var evaluated = RuleEngine.Evaluate(CreateBrokenPreFixSnapshot());

        Assert.True(evaluated.HealthScore <= 20, $"Expected critically low health score, got {evaluated.HealthScore}");
        Assert.Contains(evaluated.Findings, f => f.Id == "DV-001" && f.Severity == Severity.Critical);
        Assert.Contains(evaluated.Findings, f => f.Id == "MEM-001" && f.Severity == Severity.Critical);
        Assert.Contains(evaluated.Findings, f => f.Id == "MEM-003" && f.Severity == Severity.High);
        Assert.Contains(evaluated.Findings, f => f.Id == "MEM-004" && f.Severity == Severity.Critical);
        Assert.Contains(evaluated.Findings, f => f.Id == "CPU-001" && f.Severity == Severity.Critical);
        Assert.Contains(evaluated.Findings, f => f.Id.StartsWith("ETW-RATE-", StringComparison.Ordinal) && f.Severity == Severity.Critical);
        Assert.Contains(evaluated.Findings, f => f.Id == "STOR-001" && f.Severity == Severity.Medium);
    }

    [Fact]
    public void CleanPostFixSnapshot_PassesWithBenignCppcInfoOnly()
    {
        var evaluated = RuleEngine.Evaluate(CreateCleanPostFixSnapshot());

        Assert.Equal(100, evaluated.HealthScore);
        Assert.DoesNotContain(evaluated.Findings, f => f.Severity >= Severity.Medium);
        Assert.Contains(evaluated.Findings, f => f.Id == "CPU-BOOST-INFO" && f.Severity == Severity.Info);
    }

    [Fact]
    public void PlaycastQaSnapshot_DetectsWin32kEtwStormAndBusyIdleService()
    {
        var evaluated = RuleEngine.Evaluate(CreatePlaycastQaSnapshot());

        Assert.Contains(evaluated.Findings, f =>
            f.Id == "ETW-RATE-PLAYCASTSLEEPMONITOR" &&
            f.Severity == Severity.Critical &&
            f.Summary.Contains("Microsoft-Windows-Win32k", StringComparison.Ordinal));

        Assert.Contains(evaluated.Findings, f =>
            f.Id == "PROC-IO-PLAYCASTSERVICE" &&
            f.Severity == Severity.Medium);
    }

    [Fact]
    public void VerifierFlagDecoder_DecodesRealBuggyMaskCorrectly()
    {
        var decoded = VerifierFlagDecoder.Decode(0x03bbefbb);

        Assert.True(VerifierFlagDecoder.HasSevereOverheadFlags(0x03bbefbb));
        Assert.Contains(decoded, f => f.Name == "Special Pool");
        Assert.Contains(decoded, f => f.Name == "Force IRQL Checking");
        Assert.Contains(decoded, f => f.Name == "Kernel Synchronization Delay Fuzzing");
        Assert.Contains(decoded, f => f.Name == "Power Framework Delay Fuzzing");
        Assert.Contains(decoded, f => f.Name == "Force Pending I/O Requests");
    }
}
