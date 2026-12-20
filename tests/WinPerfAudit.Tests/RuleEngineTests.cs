using System.Globalization;
using System.Text;
using System.Text.Json;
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
            PagingConfigurationAvailable = true,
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
            EnumerationSucceeded = true,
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
            PagingConfigurationAvailable = true,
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
        Etw = new EtwAuditData { TotalSessionCount = 47, TotalLiveRateKBPerSec = 12.8, EnumerationSucceeded = true, Sessions = [] },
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
            EnumerationSucceeded = true,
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
        Assert.Contains(evaluated.Findings, f => f.Id.StartsWith("ETW-SES-", StringComparison.Ordinal) && f.Severity == Severity.Critical);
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
    public void OmittedPagingConfiguration_DoesNotReportDisabledPagefile()
    {
        var evaluated = RuleEngine.Evaluate(new AuditSnapshot());
        Assert.DoesNotContain(evaluated.Findings, f => f.Id == "MEM-001");
    }

    [Fact]
    public void EmptyPagingRegistry_WithoutLiveCommitMetrics_DoesNotReportMem001()
    {
        var memory = new MemoryData
        {
            PagingConfigurationAvailable = true,
            SystemCommitAvailable = false,
            AutomaticManagedPagefile = false,
            ConfiguredPagingFiles = [],
            ActivePagefileSizeMiB = 0
        };
        var evaluated = RuleEngine.Evaluate(new AuditSnapshot
        {
            Memory = memory,
            Etw = new EtwAuditData { EnumerationSucceeded = true, Sessions = [] }
        });

        Assert.DoesNotContain(evaluated.Findings, f => f.Id == "MEM-001");
        Assert.True(RuleEngine.IsMem001EvaluationIncomplete(memory));
    }

    private const ulong Win32kChannelKeyword = 0x0400000000000000UL;

    [Fact]
    public void Win32kLevel5_MatchAllRestrictedFilters_ClassifyEquivalently()
    {
        foreach (ulong matchAny in new ulong[] { Win32kChannelKeyword, ulong.MaxValue })
        {
            var evaluated = RuleEngine.Evaluate(new AuditSnapshot
            {
                Etw = new EtwAuditData
                {
                    TotalSessionCount = 1,
                    EnumerationSucceeded = true,
                    Sessions =
                    [
                        new EtwSessionInfo
                        {
                            Name = $"Win32kRestricted-{matchAny:X}",
                            BufferSizeKB = 64,
                            LiveRateKBPerSec = 10,
                            LogFileMode = 0x100,
                            Providers =
                            [
                                new EtwProviderSubscription
                                {
                                    ProviderId = KnownCatalog.Win32kProvider,
                                    ProviderName = "Microsoft-Windows-Win32k",
                                    Level = 5,
                                    MatchAnyKeyword = matchAny,
                                    MatchAllKeyword = Win32kChannelKeyword
                                }
                            ]
                        }
                    ]
                }
            });

            Assert.DoesNotContain(evaluated.Findings, f =>
                f.Category == "ETW Tracing" && !f.Id.Equals("ETW-003", StringComparison.Ordinal));
        }
    }

    [Fact]
    public void Win32kLevel5_MatchAllWildcardMasks_TreatZeroAndMaxEquivalently()
    {
        static bool HasSessionFinding(AuditSnapshot snap) =>
            snap.Findings.Any(f => f.Id.StartsWith("ETW-SES-", StringComparison.Ordinal));

        AuditSnapshot Snapshot(ulong matchAny) => new()
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                EnumerationSucceeded = true,
                Sessions =
                [
                    new EtwSessionInfo
                    {
                        Name = $"Win32kWildcard-{matchAny:X}",
                        BufferSizeKB = 64,
                        LiveRateKBPerSec = 10,
                        LogFileMode = 0x100,
                        Providers =
                        [
                            new EtwProviderSubscription
                            {
                                ProviderId = KnownCatalog.Win32kProvider,
                                ProviderName = "Microsoft-Windows-Win32k",
                                Level = 5,
                                MatchAnyKeyword = matchAny,
                                MatchAllKeyword = 0xFF
                            }
                        ]
                    }
                ]
            }
        };

        Assert.Equal(HasSessionFinding(RuleEngine.Evaluate(Snapshot(0))),
            HasSessionFinding(RuleEngine.Evaluate(Snapshot(ulong.MaxValue))));
    }

    [Fact]
    public void DisjointMatchAllAndMatchAny_DoesNotClassifyAsUnrestrictedWildcard()
    {
        var evaluated = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                EnumerationSucceeded = true,
                Sessions =
                [
                    new EtwSessionInfo
                    {
                        Name = "DisjointKeywords",
                        BufferSizeKB = 64,
                        LiveRateKBPerSec = 10,
                        LogFileMode = 0x100,
                        Providers =
                        [
                            new EtwProviderSubscription
                            {
                                ProviderId = KnownCatalog.Win32kProvider,
                                ProviderName = "Microsoft-Windows-Win32k",
                                Level = 5,
                                MatchAnyKeyword = 0x1,
                                MatchAllKeyword = 0x2
                            }
                        ]
                    }
                ]
            }
        });

        Assert.DoesNotContain(evaluated.Findings, f => f.Id.StartsWith("ETW-SES-", StringComparison.Ordinal));
    }

    [Fact]
    public void DisjointChannelAndLowBitMatch_DoesNotCountAsUnrestrictedWildcard()
    {
        var evaluated = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                EnumerationSucceeded = true,
                Sessions =
                [
                    new EtwSessionInfo
                    {
                        Name = "DisjointChannelBit",
                        BufferSizeKB = 64,
                        LiveRateKBPerSec = 10,
                        LogFileMode = 0x100,
                        Providers =
                        [
                            new EtwProviderSubscription
                            {
                                ProviderId = KnownCatalog.Win32kProvider,
                                ProviderName = "Microsoft-Windows-Win32k",
                                Level = 5,
                                MatchAnyKeyword = 0x1,
                                MatchAllKeyword = Win32kChannelKeyword
                            }
                        ]
                    }
                ]
            }
        });

        Assert.DoesNotContain(evaluated.Findings, f => f.Id.StartsWith("ETW-SES-", StringComparison.Ordinal));
    }

    [Fact]
    public void Win32kLevel5_MatchAllAndSpecificAny_TreatEquivalentAnyMasksTheSame()
    {
        static bool HasSessionFinding(AuditSnapshot snap) =>
            snap.Findings.Any(f => f.Id.StartsWith("ETW-SES-", StringComparison.Ordinal));

        AuditSnapshot Snapshot(ulong matchAny) => new()
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                EnumerationSucceeded = true,
                Sessions =
                [
                    new EtwSessionInfo
                    {
                        Name = $"Win32kExact-{matchAny:X}",
                        BufferSizeKB = 64,
                        LiveRateKBPerSec = 10,
                        LogFileMode = 0x100,
                        Providers =
                        [
                            new EtwProviderSubscription
                            {
                                ProviderId = KnownCatalog.Win32kProvider,
                                ProviderName = "Microsoft-Windows-Win32k",
                                Level = 5,
                                MatchAnyKeyword = matchAny,
                                MatchAllKeyword = 0xFF
                            }
                        ]
                    }
                ]
            }
        };

        Assert.Equal(HasSessionFinding(RuleEngine.Evaluate(Snapshot(0xFF))),
            HasSessionFinding(RuleEngine.Evaluate(Snapshot(ulong.MaxValue))));
    }

    [Fact]
    public void SessionNamed003_UsesDisjointIdFromAggregateEtw003()
    {
        var evaluated = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 55,
                EnumerationSucceeded = true,
                Sessions =
                [
                    new EtwSessionInfo
                    {
                        Name = "003",
                        BufferSizeKB = 64,
                        LiveRateKBPerSec = 2000,
                        LogFileMode = 0x100
                    }
                ]
            },
            KernelPool = new KernelPoolData
            {
                TopNonPagedTags = [new PoolTagUsage("EtwB", 150, 0.2, 8000, 700, "ETW")]
            }
        });

        Assert.Contains(evaluated.Findings, f => f.Id == "ETW-003");
        Assert.Contains(evaluated.Findings, f => f.Id == "ETW-SES-003");
    }

    [Fact]
    public void PlaycastQaSnapshot_DetectsWin32kEtwStormAndBusyIdleService()
    {
        var evaluated = RuleEngine.Evaluate(CreatePlaycastQaSnapshot());

        Assert.Contains(evaluated.Findings, f =>
            f.Id == "ETW-SES-PLAYCASTSLEEPMONITOR" &&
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
        Assert.Contains(decoded, f => f.Name == "Code Integrity Checks");
        Assert.DoesNotContain(decoded, f => f.Name == "Systematic Low Resources Simulation");
    }

    [Theory]
    [InlineData(0x00000001u, "Special Pool")]
    [InlineData(0x00000002u, "Force IRQL Checking")]
    [InlineData(0x00008000u, "Power Framework Delay Fuzzing")]
    [InlineData(0x00040000u, "Systematic Low Resources Simulation")]
    [InlineData(0x00080000u, "DDI Compliance Checking (Additional)")]
    [InlineData(0x00800000u, "Kernel Synchronization Delay Fuzzing")]
    [InlineData(0x02000000u, "Code Integrity Checks")]
    public void VerifierFlagDecoder_MapsSingleBits(uint mask, string name)
    {
        var decoded = VerifierFlagDecoder.Decode(mask);
        Assert.Single(decoded);
        Assert.Equal(name, decoded[0].Name);
        Assert.Equal(mask, decoded[0].Mask);
    }

    [Theory]
    [InlineData(0x00008000u, true)]
    [InlineData(0x00040000u, true)]
    [InlineData(0x00080000u, false)]
    [InlineData(0x02000000u, false)]
    public void VerifierFlagDecoder_SevereMask_MatchesMicrosoftBitAssignments(uint mask, bool severe)
    {
        Assert.Equal(severe, VerifierFlagDecoder.HasSevereOverheadFlags(mask));
    }

    [Fact]
    public void RegistryOnlyVerifier_IsHighNotCritical()
    {
        var evaluated = RuleEngine.Evaluate(new AuditSnapshot
        {
            DriverVerifier = new DriverVerifierData
            {
                IsActive = false,
                RegistryConfigured = true,
                RegistryFlags = 0x03bbefbb,
                DecodedFlags = VerifierFlagDecoder.Decode(0x03bbefbb)
            }
        });

        Assert.Contains(evaluated.Findings, f => f.Id == "DV-001" && f.Severity == Severity.High);
        Assert.DoesNotContain(evaluated.Findings, f => f.Id == "DV-001" && f.Severity == Severity.Critical);
        Assert.Contains(evaluated.Findings, f => f.Id == "DV-001" && f.Summary.Contains("not confirmed", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void UnavailableBoostMeasurement_DoesNotReportConfirmedThrottling()
    {
        var evaluated = RuleEngine.Evaluate(new AuditSnapshot
        {
            CpuBoost = new CpuBoostAuditData
            {
                ActiveProbeExecuted = true,
                KernelProcessorPowerEvent37Count7Days = 4,
                Classes =
                [
                    new EfficiencyClassBoostResult
                    {
                        Label = "P-Core",
                        MeasurementAvailable = false,
                        BoostVerified = false
                    }
                ]
            }
        });

        Assert.DoesNotContain(evaluated.Findings, f => f.Id == "CPU-BOOST-001");
        Assert.Contains(evaluated.Findings, f => f.Id == "CPU-BOOST-HINT");
    }

    [Fact]
    public void PartialBoostCoverage_DoesNotClaimBenignCppc()
    {
        var evaluated = RuleEngine.Evaluate(new AuditSnapshot
        {
            CpuBoost = new CpuBoostAuditData
            {
                ActiveProbeExecuted = true,
                KernelProcessorPowerEvent37Count7Days = 4,
                MinReportedIdlePerfLimitPercent = 23,
                Classes =
                [
                    new EfficiencyClassBoostResult
                    {
                        Label = "P-Core",
                        MeasurementAvailable = true,
                        BoostVerified = true,
                        LoadedPerfPercent = 150
                    },
                    new EfficiencyClassBoostResult
                    {
                        Label = "LP E-Core",
                        MeasurementAvailable = false,
                        BoostVerified = false
                    }
                ]
            }
        });

        Assert.DoesNotContain(evaluated.Findings, f => f.Id == "CPU-BOOST-INFO");
        Assert.DoesNotContain(evaluated.Findings, f => f.Id == "CPU-BOOST-001");
        Assert.Contains(evaluated.Findings, f => f.Id == "CPU-BOOST-HINT");
    }

    [Fact]
    public void AvailableFailedBoost_ReportsThrottlingEvenIfAnotherClassIsUnavailable()
    {
        var evaluated = RuleEngine.Evaluate(new AuditSnapshot
        {
            CpuBoost = new CpuBoostAuditData
            {
                ActiveProbeExecuted = true,
                KernelProcessorPowerEvent37Count7Days = 4,
                Classes =
                [
                    new EfficiencyClassBoostResult
                    {
                        Label = "P-Core",
                        MeasurementAvailable = true,
                        BoostVerified = false,
                        LoadedPerfPercent = 40,
                        EstimatedLoadedMHz = 1000,
                        NominalMHz = 2500
                    },
                    new EfficiencyClassBoostResult
                    {
                        Label = "LP E-Core",
                        MeasurementAvailable = false,
                        BoostVerified = false
                    }
                ]
            }
        });

        Assert.Contains(evaluated.Findings, f => f.Id == "CPU-BOOST-001");
        Assert.DoesNotContain(evaluated.Findings, f => f.Id == "CPU-BOOST-INFO");
    }

    [Fact]
    public void PagefileRemediation_UsesEncodedPowerShellSoVariablesAreNotExpanded()
    {
        var evaluated = RuleEngine.Evaluate(CreateBrokenPreFixSnapshot());
        var mem = Assert.Single(evaluated.Findings, f => f.Id == "MEM-001");
        string cmd = Assert.Single(mem.RemediationCommands, c => c.Contains("powershell", StringComparison.OrdinalIgnoreCase));

        Assert.Contains("-EncodedCommand", cmd, StringComparison.Ordinal);
        Assert.DoesNotContain("-Command", cmd, StringComparison.Ordinal);
        Assert.DoesNotContain("$cs", cmd, StringComparison.Ordinal);

        string token = cmd.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)[^1];
        string script = Encoding.Unicode.GetString(Convert.FromBase64String(token));
        Assert.Contains("$cs", script, StringComparison.Ordinal);
        Assert.Contains("AutomaticManagedPagefile", script, StringComparison.Ordinal);
        Assert.Contains("$true", script, StringComparison.Ordinal);
        Assert.Contains(mem.RemediationSteps, s => s.Contains("sysdm.cpl", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(mem.RemediationCommands, c => c.Contains("shutdown", StringComparison.OrdinalIgnoreCase));
        Assert.True(mem.RequiresAdmin);
        Assert.True(mem.RequiresReboot);
    }

    [Fact]
    public void BrokenPreFixSnapshot_LinksSymptomsToRootCausesAndKeepsCommandsRunnable()
    {
        var evaluated = RuleEngine.Evaluate(CreateBrokenPreFixSnapshot());

        var dv = Assert.Single(evaluated.Findings, f => f.Id == "DV-001");
        Assert.Equal(["verifier /reset"], dv.RemediationCommands);
        Assert.True(dv.RequiresAdmin);
        Assert.True(dv.RequiresReboot);
        Assert.Contains(dv.RemediationSteps, s => s.Contains("Restart", StringComparison.Ordinal));

        foreach (var finding in evaluated.Findings)
        {
            foreach (var cmd in finding.RemediationCommands)
            {
                Assert.DoesNotContain("shutdown /r /t 0", cmd, StringComparison.OrdinalIgnoreCase);
                Assert.False(cmd.TrimStart().StartsWith('#'), $"Comment-prefixed command is not runnable in cmd.exe: {cmd}");
                Assert.DoesNotContain("Inspect ", cmd, StringComparison.Ordinal);
                Assert.DoesNotContain("Check DV-001", cmd, StringComparison.Ordinal);
            }
        }

        var mem004 = Assert.Single(evaluated.Findings, f => f.Id == "MEM-004");
        Assert.True(mem004.IsLikelySymptom);
        Assert.Contains("DV-001", mem004.RelatedRootCauseIds);

        var cpu001 = Assert.Single(evaluated.Findings, f => f.Id == "CPU-001");
        Assert.True(cpu001.IsLikelySymptom);
        Assert.Contains("DV-001", cpu001.RelatedRootCauseIds);

        var mem002Or003 = evaluated.Findings.Where(f => f.Id is "MEM-002" or "MEM-003").ToList();
        Assert.NotEmpty(mem002Or003);
        Assert.All(mem002Or003, f =>
        {
            Assert.True(f.IsLikelySymptom);
            Assert.Contains("MEM-001", f.RelatedRootCauseIds);
        });
    }

    [Fact]
    public void SourceGeneratedJson_DefaultsMissingRemediationGuidanceFields()
    {
        const string json = """
            {
              "findings": [
                {
                  "id": "CPU-002",
                  "severity": "Medium",
                  "category": "CPU & Kernel",
                  "title": "High idle context switch rate",
                  "summary": "Polling.",
                  "remediationCommands": []
                }
              ]
            }
            """;

        var restored = JsonSerializer.Deserialize(json, AuditJsonContext.Default.AuditSnapshot);
        Assert.NotNull(restored);
        var finding = Assert.Single(restored!.Findings);
        Assert.Equal("CPU-002", finding.Id);
        Assert.Empty(finding.RemediationSteps);
        Assert.False(finding.RequiresAdmin);
        Assert.False(finding.IsLikelySymptom);
        Assert.Empty(finding.RelatedRootCauseIds);
    }

    [Fact]
    public void SanitizeId_DistinguishesSessionsThatShareATruncatedPrefix()
    {
        static EtwSessionInfo Session(string name) => new()
        {
            Name = name,
            LoggerId = 1,
            BufferSizeKB = 64,
            LiveRateKBPerSec = 2000,
            LogFileMode = 0x100
        };

        const string prefix = "ABCDEFGHIJKLMNOPQRSTUVWX";
        var first = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                TotalLiveRateKBPerSec = 2000,
                EnumerationSucceeded = true,
                Sessions = [Session(prefix + "_ONE")]
            }
        });
        var second = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                TotalLiveRateKBPerSec = 2000,
                EnumerationSucceeded = true,
                Sessions = [Session(prefix + "_TWO")]
            }
        });
        var empty = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                TotalLiveRateKBPerSec = 2000,
                EnumerationSucceeded = true,
                Sessions = [Session("")]
            }
        });

        string firstId = Assert.Single(first.Findings, f => f.Id.StartsWith("ETW-SES-", StringComparison.Ordinal)).Id;
        string secondId = Assert.Single(second.Findings, f => f.Id.StartsWith("ETW-SES-", StringComparison.Ordinal)).Id;
        Assert.NotEqual(firstId, secondId);
        Assert.Contains(empty.Findings, f => f.Id == "ETW-SES-UNKNOWN");

        var punctA = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                TotalLiveRateKBPerSec = 2000,
                EnumerationSucceeded = true,
                Sessions = [Session("!!!")]
            }
        });
        var punctB = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                TotalLiveRateKBPerSec = 2000,
                EnumerationSucceeded = true,
                Sessions = [Session("---")]
            }
        });
        string punctAId = Assert.Single(punctA.Findings, f => f.Id.StartsWith("ETW-SES-", StringComparison.Ordinal)).Id;
        string punctBId = Assert.Single(punctB.Findings, f => f.Id.StartsWith("ETW-SES-", StringComparison.Ordinal)).Id;
        Assert.NotEqual(punctAId, punctBId);
        Assert.StartsWith("ETW-SES-PUNCT_", punctAId, StringComparison.Ordinal);
        Assert.DoesNotContain(punctA.Findings, f => f.Id == "ETW-SES-UNKNOWN");

        var diff = SnapshotDiffer.Compare(first, second);
        Assert.Contains(diff.ResolvedFindings, f => f.Id == firstId);
        Assert.Contains(diff.IntroducedFindings, f => f.Id == secondId);

        var dashed = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                TotalLiveRateKBPerSec = 2000,
                EnumerationSucceeded = true,
                Sessions = [Session(prefix + "-ONE")]
            }
        });
        string dashedId = Assert.Single(dashed.Findings, f => f.Id.StartsWith("ETW-SES-", StringComparison.Ordinal)).Id;
        Assert.NotEqual(firstId, dashedId);
    }

    [Fact]
    public void SanitizeId_CaseOnlyDifference_IsNotReportedAsReplacement()
    {
        static EtwSessionInfo Session(string name) => new()
        {
            Name = name,
            LoggerId = 1,
            BufferSizeKB = 64,
            LiveRateKBPerSec = 2000,
            LogFileMode = 0x100
        };

        const string name = "ABCDEFGHIJKLMNOPQRSTUVWX_One";
        var before = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                TotalLiveRateKBPerSec = 2000,
                EnumerationSucceeded = true,
                Sessions = [Session(name)]
            }
        });
        var after = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                TotalLiveRateKBPerSec = 2000,
                EnumerationSucceeded = true,
                Sessions = [Session(name.ToUpperInvariant())]
            }
        });

        string beforeId = Assert.Single(before.Findings, f => f.Id.StartsWith("ETW-SES-", StringComparison.Ordinal)).Id;
        string afterId = Assert.Single(after.Findings, f => f.Id.StartsWith("ETW-SES-", StringComparison.Ordinal)).Id;
        Assert.Equal(beforeId, afterId);

        var diff = SnapshotDiffer.Compare(before, after);
        Assert.DoesNotContain(diff.ResolvedFindings, f => f.Id == beforeId);
        Assert.DoesNotContain(diff.IntroducedFindings, f => f.Id == afterId);
        Assert.Contains(diff.PersistingFindings, f => f.Id == beforeId);
    }

    [Fact]
    public void SanitizeId_ShortNamesWithDistinctPunctuation_AreNotCollapsed()
    {
        static EtwSessionInfo Session(string name) => new()
        {
            Name = name,
            LoggerId = 1,
            BufferSizeKB = 64,
            LiveRateKBPerSec = 2000,
            LogFileMode = 0x100
        };

        var hyphen = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                TotalLiveRateKBPerSec = 2000,
                EnumerationSucceeded = true,
                Sessions = [Session("short-name")]
            }
        });
        var underscore = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                TotalLiveRateKBPerSec = 2000,
                EnumerationSucceeded = true,
                Sessions = [Session("short_name")]
            }
        });

        string hyphenId = Assert.Single(hyphen.Findings, f => f.Id.StartsWith("ETW-SES-", StringComparison.Ordinal)).Id;
        string underscoreId = Assert.Single(underscore.Findings, f => f.Id.StartsWith("ETW-SES-", StringComparison.Ordinal)).Id;
        Assert.NotEqual(hyphenId, underscoreId);

        var diff = SnapshotDiffer.Compare(hyphen, underscore);
        Assert.Contains(diff.ResolvedFindings, f => f.Id == hyphenId);
        Assert.Contains(diff.IntroducedFindings, f => f.Id == underscoreId);
        Assert.DoesNotContain(diff.PersistingFindings, f => f.Id == hyphenId);
    }

    [Fact]
    public void EtwRemediation_OmitsUnsafeSessionNamesAndDoesNotStopServices()
    {
        var unsafeSnap = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                TotalLiveRateKBPerSec = 2000,
                Sessions =
                [
                    new EtwSessionInfo
                    {
                        Name = "evil\"; rm -rf / #",
                        LoggerId = 9,
                        BufferSizeKB = 64,
                        BuffersWrittenEnd = 1000,
                        LiveRateKBPerSec = 2000,
                        LogFileMode = 0x100
                    }
                ]
            }
        });

        var unsafeFinding = Assert.Single(unsafeSnap.Findings, f => f.Id.StartsWith("ETW-SES-", StringComparison.Ordinal));
        string unsafeRemediation = string.Join("\n", unsafeFinding.RemediationCommands);
        string unsafeSteps = string.Join("\n", unsafeFinding.RemediationSteps);
        Assert.Contains("unsafe", unsafeSteps, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("logman query -ets", unsafeRemediation, StringComparison.Ordinal);
        Assert.DoesNotContain("rm -rf", unsafeRemediation, StringComparison.Ordinal);
        Assert.DoesNotContain("logman query \"evil", unsafeRemediation, StringComparison.Ordinal);
        Assert.DoesNotContain("sc stop", unsafeRemediation, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("start= disabled", unsafeRemediation, StringComparison.OrdinalIgnoreCase);

        var catalogSnap = RuleEngine.Evaluate(CreateBrokenPreFixSnapshot());
        var catalogFinding = Assert.Single(catalogSnap.Findings, f =>
            f.Category == "ETW Tracing" && !f.Id.Equals("ETW-003", StringComparison.Ordinal));
        string catalogRemediation = string.Join("\n", catalogFinding.RemediationCommands);
        Assert.Contains("sc.exe query \"IntelCollectorService\"", catalogRemediation, StringComparison.Ordinal);
        Assert.DoesNotContain("sc stop", catalogRemediation, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("start= disabled", catalogRemediation, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(0, 1, 70.0, false)]
    [InlineData(0, 1, 90.0, true)]
    [InlineData(0, 3, 89.0, false)]
    [InlineData(2, 3, 66.0, true)]
    [InlineData(1, 3, 79.0, false)]
    public void CpuBoostPolicy_DoesNotClearHomogeneousUnderclocking(int index, int count, double loaded, bool expected)
    {
        Assert.Equal(expected, CpuBoostPolicy.IsBoostVerified(loaded, index, count));
    }

    [Fact]
    public void CpuBoostPolicy_OrdersCandidatesBySchedulingClassBeforeUnparked()
    {
        // Mirrors Meteor Lake (Core Ultra 7 155H): LP E-cores (LP 20/21, Sched=0) share EfficiencyClass=0
        // with E-cores (LP 2..9, Sched=1) and are often unparked at idle while E-cores are parked.
        var candidates = new[]
        {
            new CpuBoostCandidate(Id: 276, Group: 0, LogicalProcessorIndex: 20, EfficiencyClass: 0, SchedulingClass: 0, IsParked: false),
            new CpuBoostCandidate(Id: 258, Group: 0, LogicalProcessorIndex: 2, EfficiencyClass: 0, SchedulingClass: 1, IsParked: true),
            new CpuBoostCandidate(Id: 259, Group: 0, LogicalProcessorIndex: 3, EfficiencyClass: 0, SchedulingClass: 1, IsParked: false),
            new CpuBoostCandidate(Id: 260, Group: 0, LogicalProcessorIndex: 4, EfficiencyClass: 0, SchedulingClass: 1, IsParked: true)
        };

        var ordered = CpuBoostPolicy.OrderCandidatesForBoostProbe(candidates);

        Assert.Equal([3, 2, 4, 20], ordered.Select(c => (int)c.LogicalProcessorIndex).ToArray());
    }

    [Fact]
    public void CpuBoostPolicy_ResolvesPerCoreMaxMhzAndFallsBackForOtherGroups()
    {
        var maxMhzByLp = new Dictionary<uint, uint>
        {
            [0] = 1400,
            [2] = 3800,
            [20] = 2500
        };

        Assert.Equal(1400, CpuBoostPolicy.ResolveCoreNominalMHz(0, 0, maxMhzByLp, 2995));
        Assert.Equal(3800, CpuBoostPolicy.ResolveCoreNominalMHz(0, 2, maxMhzByLp, 2995));
        Assert.Equal(2995, CpuBoostPolicy.ResolveCoreNominalMHz(0, 9, maxMhzByLp, 2995));
        Assert.Equal(2995, CpuBoostPolicy.ResolveCoreNominalMHz(1, 0, maxMhzByLp, 2995));
    }

    [Fact]
    public void MicrowinIdleEtw_FlagsPresentMonAndIgnoresBuiltInFlushNoise()
    {
        var evaluated = RuleEngine.Evaluate(CreateMicrowinIdleEtwSnapshot());

        Assert.Equal(83, evaluated.HealthScore);
        var presentMon = Assert.Single(evaluated.Findings, f => f.Id.StartsWith("ETW-SES-PM2_IGS_", StringComparison.Ordinal));
        Assert.Equal(Severity.High, presentMon.Severity);
        Assert.Contains(presentMon.Evidence, e => e.Contains("Intel Graphics Software / PresentMon", StringComparison.Ordinal));
        Assert.Contains(presentMon.Evidence, e => e.Contains("flush timer 1s", StringComparison.Ordinal));
        Assert.Contains(presentMon.RemediationCommands, c => c.Contains("PresentMonSharedService", StringComparison.Ordinal));

        Assert.DoesNotContain(evaluated.Findings, f =>
            f.Id.Contains("EVENTLOG", StringComparison.Ordinal)
            || f.Id.Contains("DIAGLOG", StringComparison.Ordinal)
            || f.Id.Contains("WINDIAG", StringComparison.Ordinal)
            || f.Id.Contains("TERMINAL", StringComparison.Ordinal)
            || f.Id.Contains("WINDOWS_COMPAT", StringComparison.Ordinal));

        var pool = Assert.Single(evaluated.Findings, f => f.Id == "ETW-003");
        Assert.Equal(Severity.Low, pool.Severity);
        Assert.Contains("kernel buffer pool", pool.Title, StringComparison.Ordinal);
        Assert.DoesNotContain("session count", pool.Title, StringComparison.Ordinal);
        Assert.Contains(pool.Evidence, e => e.Contains("pm2_igs", StringComparison.Ordinal) && e.Contains("16", StringComparison.Ordinal));
    }

    [Fact]
    public void NarrowVerboseProvider_IsNotOverSubscribedWithoutSustainedFlushRate()
    {
        var evaluated = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                EnumerationSucceeded = true,
                Sessions =
                [
                    new EtwSessionInfo
                    {
                        Name = "NarrowTrace",
                        BufferSizeKB = 64,
                        LiveRateKBPerSec = 10,
                        LogFileMode = 0x100,
                        Providers =
                        [
                            new EtwProviderSubscription
                            {
                                ProviderId = KnownCatalog.Win32kProvider,
                                ProviderName = "Microsoft-Windows-Win32k",
                                Level = 5,
                                MatchAnyKeyword = 0x7
                            }
                        ]
                    }
                ]
            }
        });

        Assert.DoesNotContain(evaluated.Findings, f => f.Id.StartsWith("ETW-SES-", StringComparison.Ordinal));
    }

    [Fact]
    public void BroadVerboseProvider_StaysHighEvenAtLowMeasuredRate()
    {
        var evaluated = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                EnumerationSucceeded = true,
                Sessions =
                [
                    new EtwSessionInfo
                    {
                        Name = "BroadWin32k",
                        BufferSizeKB = 64,
                        LiveRateKBPerSec = 10,
                        LogFileMode = 0x100,
                        Providers =
                        [
                            new EtwProviderSubscription
                            {
                                ProviderId = KnownCatalog.Win32kProvider,
                                ProviderName = "Microsoft-Windows-Win32k",
                                Level = 5,
                                MatchAnyKeyword = 0xFF
                            }
                        ]
                    }
                ]
            }
        });

        var finding = Assert.Single(evaluated.Findings, f => f.Id == "ETW-SES-BROADWIN32K");
        Assert.Equal(Severity.High, finding.Severity);
    }

    [Fact]
    public void EtwSessionFinding_IdStable_WhenLiveRateCrossesBufferThreshold()
    {
        static AuditSnapshot Snapshot(double liveRateKbPerSec) => new()
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                EnumerationSucceeded = true,
                Sessions =
                [
                    new EtwSessionInfo
                    {
                        Name = "BroadWin32k",
                        BufferSizeKB = 128,
                        LiveRateKBPerSec = liveRateKbPerSec,
                        LogFileMode = 0x100,
                        Providers =
                        [
                            new EtwProviderSubscription
                            {
                                ProviderId = KnownCatalog.Win32kProvider,
                                ProviderName = "Microsoft-Windows-Win32k",
                                Level = 5,
                                MatchAnyKeyword = 0xFF
                            }
                        ]
                    }
                ]
            }
        };

        var higherRate = RuleEngine.Evaluate(Snapshot(1280));
        var lowerRate = RuleEngine.Evaluate(Snapshot(768));

        string higherId = Assert.Single(higherRate.Findings, f => f.Id == "ETW-SES-BROADWIN32K").Id;
        string lowerId = Assert.Single(lowerRate.Findings, f => f.Id == "ETW-SES-BROADWIN32K").Id;
        Assert.Equal(higherId, lowerId);

        var diff = SnapshotDiffer.Compare(higherRate, lowerRate);
        Assert.DoesNotContain(diff.ResolvedFindings, f => f.Id == higherId);
        Assert.DoesNotContain(diff.IntroducedFindings, f => f.Id == lowerId);
        Assert.Contains(diff.PersistingFindings, f => f.Id == higherId);
    }

    [Fact]
    public void BuiltInSession_StillFlagsWhenFlushRateIsTrulyRunaway()
    {
        var evaluated = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData
            {
                TotalSessionCount = 1,
                EnumerationSucceeded = true,
                Sessions =
                [
                    new EtwSessionInfo
                    {
                        Name = "EventLog-System",
                        BufferSizeKB = 64,
                        LiveRateKBPerSec = 2500,
                        LogFileMode = 0x100
                    }
                ]
            }
        });

        Assert.Contains(evaluated.Findings, f =>
            f.Id.StartsWith("ETW-SES-EVENTLOG_SYSTEM_", StringComparison.Ordinal)
            && f.Severity == Severity.Critical);
    }

    [Fact]
    public void Etw003TitleAndSummary_ReflectSessionCountPoolOrBoth()
    {
        var countOnly = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData { TotalSessionCount = 55, EnumerationSucceeded = true, Sessions = [] }
        });
        var countOnlyFinding = Assert.Single(countOnly.Findings, f => f.Id == "ETW-003");
        Assert.Contains("session count (55 sessions)", countOnlyFinding.Title, StringComparison.Ordinal);
        Assert.Contains("concurrent ETW sessions", countOnlyFinding.Summary, StringComparison.Ordinal);

        var poolOnly = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData { TotalSessionCount = 53, EnumerationSucceeded = true, Sessions = [] },
            KernelPool = new KernelPoolData
            {
                TopNonPagedTags = [new PoolTagUsage("EtwB", 148.1, 0, 1, 0, null)]
            }
        });
        var poolOnlyFinding = Assert.Single(poolOnly.Findings, f => f.Id == "ETW-003");
        string expectedPoolMiB = 148.1.ToString("F1", CultureInfo.CurrentCulture);
        Assert.Contains($"kernel buffer pool ({expectedPoolMiB} MiB EtwB)", poolOnlyFinding.Title, StringComparison.Ordinal);
        Assert.Contains("buffer allocations", poolOnlyFinding.Summary, StringComparison.Ordinal);
        Assert.DoesNotContain("concurrent ETW sessions", poolOnlyFinding.Summary, StringComparison.Ordinal);

        var both = RuleEngine.Evaluate(new AuditSnapshot
        {
            Etw = new EtwAuditData { TotalSessionCount = 57, EnumerationSucceeded = true, Sessions = [] },
            KernelPool = new KernelPoolData
            {
                TopNonPagedTags = [new PoolTagUsage("EtwB", 146.8, 0, 1, 0, null)]
            }
        });
        var bothFinding = Assert.Single(both.Findings, f => f.Id == "ETW-003");
        Assert.Contains("session count and kernel buffer pool", bothFinding.Title, StringComparison.Ordinal);
        Assert.Contains("concurrent ETW sessions", bothFinding.Summary, StringComparison.Ordinal);
        Assert.Contains("buffer allocations", bothFinding.Summary, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("783ACA0A-790E-4D7F-8451-AA850511C6B9", "Microsoft-Windows-D3D9")]
    [InlineData("CA11C036-0102-4A2D-A6AD-F03CFED5D3C9", "Microsoft-Windows-DXGI")]
    [InlineData("EDD08927-9CC4-4E65-B970-C2560FB5C289", "Microsoft-Windows-Kernel-File")]
    public void KnownCatalog_ResolvesWindowsProviderGuidsAccurately(string guidText, string expectedName)
    {
        Assert.Equal(expectedName, KnownCatalog.ResolveProviderName(Guid.Parse(guidText)));
    }

    private static AuditSnapshot CreateMicrowinIdleEtwSnapshot() => new()
    {
        IsElevated = true,
        Etw = new EtwAuditData
        {
            TotalSessionCount = 48,
            TotalLiveRateKBPerSec = 1563.0,
            EnumerationSucceeded = true,
            Sessions =
            [
                new EtwSessionInfo
                {
                    Name = "pm2_igs",
                    LoggerId = 46,
                    BufferSizeKB = 64,
                    NumberOfBuffers = 256,
                    FlushTimer = 1,
                    BuffersWrittenEnd = 130226,
                    LiveRateKBPerSec = 671.2,
                    LogFileMode = 0x100,
                    Providers =
                    [
                        new EtwProviderSubscription
                        {
                            ProviderId = KnownCatalog.DwmCoreProvider,
                            ProviderName = "Microsoft-Windows-Dwm-Core",
                            Level = 5,
                            MatchAnyKeyword = 0x8000000000000081
                        }
                    ]
                },
                new EtwSessionInfo
                {
                    Name = "Windows-Compat-Inventory-InstallMon",
                    LoggerId = 32,
                    BufferSizeKB = 128,
                    FlushTimer = 1,
                    LiveRateKBPerSec = 646.35,
                    LogFileMode = 0x100,
                    Providers =
                    [
                        new EtwProviderSubscription
                        {
                            ProviderId = KnownCatalog.KernelProcessProvider,
                            ProviderName = "Microsoft-Windows-Kernel-Process",
                            Level = 4,
                            MatchAnyKeyword = 0x10
                        }
                    ]
                },
                new EtwSessionInfo
                {
                    Name = "EventLog-System",
                    LoggerId = 12,
                    BufferSizeKB = 64,
                    LiveRateKBPerSec = 37.29,
                    LogFileMode = 0x100,
                    Providers =
                    [
                        new EtwProviderSubscription
                        {
                            ProviderId = KnownCatalog.DxgKrnlProvider,
                            ProviderName = "Microsoft-Windows-DxgKrnl",
                            Level = 255,
                            MatchAnyKeyword = 0x0C00000000000000
                        },
                        new EtwProviderSubscription
                        {
                            ProviderId = KnownCatalog.Win32kProvider,
                            ProviderName = "Microsoft-Windows-Win32k",
                            Level = 255,
                            MatchAnyKeyword = 0x0100000000000000
                        }
                    ]
                },
                new EtwSessionInfo
                {
                    Name = "Terminal-Services-LSM-ApplicationLag-8328",
                    LoggerId = 35,
                    BufferSizeKB = 64,
                    LiveRateKBPerSec = 37.29,
                    LogFileMode = 0x100,
                    Providers =
                    [
                        new EtwProviderSubscription
                        {
                            ProviderId = KnownCatalog.Win32kProvider,
                            ProviderName = "Microsoft-Windows-Win32k",
                            Level = 5,
                            MatchAnyKeyword = 0x0400000040400000,
                            MatchAllKeyword = 0x0400000040400000
                        }
                    ]
                },
                new EtwSessionInfo
                {
                    Name = "WinDiag-Realtime-Session",
                    LoggerId = 57,
                    BufferSizeKB = 16,
                    LiveRateKBPerSec = 68.36,
                    LogFileMode = 0x100,
                    Providers =
                    [
                        new EtwProviderSubscription
                        {
                            ProviderId = KnownCatalog.KernelProcessProvider,
                            ProviderName = "Microsoft-Windows-Kernel-Process",
                            Level = 255,
                            MatchAnyKeyword = 0x10
                        },
                        new EtwProviderSubscription
                        {
                            ProviderId = KnownCatalog.Win32kProvider,
                            ProviderName = "Microsoft-Windows-Win32k",
                            Level = 255,
                            MatchAnyKeyword = 0x0000100000060000
                        }
                    ]
                },
                new EtwSessionInfo
                {
                    Name = "DiagLog",
                    LoggerId = 7,
                    BufferSizeKB = 16,
                    LiveRateKBPerSec = 0,
                    LogFileMode = 0x100,
                    Providers =
                    [
                        new EtwProviderSubscription
                        {
                            ProviderId = KnownCatalog.DxgKrnlProvider,
                            ProviderName = "Microsoft-Windows-DxgKrnl",
                            Level = 255,
                            MatchAnyKeyword = 0x2030000
                        }
                    ]
                }
            ]
        },
        KernelPool = new KernelPoolData
        {
            TopNonPagedTags = [new PoolTagUsage("EtwB", 146.72, 0.19, 7542, 647, KnownCatalog.ResolvePoolTagOwner("EtwB"))]
        }
    };
}

public sealed class PagingFilesParserTests
{
    [Theory]
    [InlineData("?:\\pagefile.sys", "?:\\pagefile.sys")]
    [InlineData("", null)]
    [InlineData("   ", null)]
    public void StringValue_ParsesRegSzEntries(string raw, string? expected)
    {
        Assert.True(PagingFilesParser.TryParse(raw, out var entries));
        if (expected is null)
            Assert.Empty(entries);
        else
            Assert.Equal([expected], entries);
    }

    [Fact]
    public void MultiString_DropsBlankEntries()
    {
        Assert.True(PagingFilesParser.TryParse(new[] { @"C:\pagefile.sys", "  ", @"D:\pagefile.sys" }, out var entries));
        Assert.Equal([@"C:\pagefile.sys", @"D:\pagefile.sys"], entries);
    }

    [Fact]
    public void EmbeddedSeparators_SplitIntoEntries()
    {
        Assert.True(PagingFilesParser.TryParse("C:\\pagefile.sys\0D:\\pagefile.sys\r\n", out var entries));
        Assert.Equal([@"C:\pagefile.sys", @"D:\pagefile.sys"], entries);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(1)]
    public void NonString_IsNotObserved(object? raw)
    {
        Assert.False(PagingFilesParser.TryParse(raw, out var entries));
        Assert.Empty(entries);
    }
}
