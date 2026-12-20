namespace WinPerfAudit.Core.Models;

public enum Severity
{
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

public sealed record AuditSnapshot
{
    public string SchemaVersion { get; init; } = "1.0";
    public string ToolVersion { get; init; } = "0.1.0";
    public DateTimeOffset CapturedUtc { get; init; } = DateTimeOffset.UtcNow;
    public int SampleDurationSeconds { get; init; } = 5;
    public bool IsElevated { get; init; }
    public IReadOnlyList<string> CollectionWarnings { get; init; } = [];

    public SystemInfoData System { get; init; } = new();
    public DriverVerifierData DriverVerifier { get; init; } = new();
    public MemoryData Memory { get; init; } = new();
    public PerfCountersData PerfCounters { get; init; } = new();
    public EtwAuditData Etw { get; init; } = new();
    public ProcessAuditData Processes { get; init; } = new();
    public KernelPoolData KernelPool { get; init; } = new();
    public StorageAuditData Storage { get; init; } = new();
    public CpuBoostAuditData? CpuBoost { get; init; }

    public int HealthScore { get; init; } = 100;
    public IReadOnlyList<AuditFinding> Findings { get; init; } = [];
}

public sealed record SystemInfoData
{
    public string MachineName { get; init; } = "";
    public string OsProductName { get; init; } = "";
    public string OsVersion { get; init; } = "";
    public string OsBuild { get; init; } = "";
    public string Manufacturer { get; init; } = "";
    public string Model { get; init; } = "";
    public string BiosVersion { get; init; } = "";
    public string CpuName { get; init; } = "";
    public int LogicalProcessorCount { get; init; }
    public double UptimeSeconds { get; init; }
    public DateTimeOffset? LastBootUtc { get; init; }
    public bool? SecureBootEnabled { get; init; }
    public bool? VbsEnabled { get; init; }
    public bool? HvciEnabled { get; init; }
    public string ActivePowerScheme { get; init; } = "";
    public int PendingFileRenameCount { get; init; }
    public bool RebootPending { get; init; }
}

public sealed record DriverVerifierData
{
    public bool IsActive { get; init; }
    public bool RegistryConfigured { get; init; }
    public uint RegistryFlags { get; init; }
    public uint LiveFlags { get; init; }
    public IReadOnlyList<string> VerifiedDrivers { get; init; } = [];
    public IReadOnlyList<DecodedVerifierFlag> DecodedFlags { get; init; } = [];
    public long? TrimCount { get; init; }
    public string? RawStatusNote { get; init; }
}

public sealed record DecodedVerifierFlag(
    uint Mask,
    string Name,
    string Impact,
    string Description);

public sealed record MemoryData
{
    public double TotalPhysicalMiB { get; init; }
    public double AvailablePhysicalMiB { get; init; }
    public double CommitUsedMiB { get; init; }
    public double CommitLimitMiB { get; init; }
    public double CommitPercent => CommitLimitMiB > 0 ? Math.Round(CommitUsedMiB / CommitLimitMiB * 100.0, 2) : 0;
    public bool SystemCommitAvailable { get; init; } = true;
    public bool AutomaticManagedPagefile { get; init; }
    public bool PagingConfigurationAvailable { get; init; }
    public IReadOnlyList<string> ConfiguredPagingFiles { get; init; } = [];
    public double ActivePagefileSizeMiB { get; init; }
    public double MemoryCompressionWorkingSetMiB { get; init; }
    public int OomEvent2004Count7Days { get; init; }
    public int CommitCrashCount7Days { get; init; }
    public IReadOnlyList<OomEventSummary> RecentOomEvents { get; init; } = [];
}

public sealed record OomEventSummary(
    DateTimeOffset TimestampUtc,
    int EventId,
    string Source,
    string Summary);

public sealed record PerfCountersData
{
    public CounterStats ProcessorTimePercent { get; init; } = new();
    public CounterStats PrivilegedTimePercent { get; init; } = new();
    public CounterStats DpcTimePercent { get; init; } = new();
    public CounterStats InterruptTimePercent { get; init; } = new();
    public CounterStats ContextSwitchesPerSec { get; init; } = new();
    public CounterStats ProcessorQueueLength { get; init; } = new();
    public CounterStats PageFaultsPerSec { get; init; } = new();
    public CounterStats TransitionFaultsPerSec { get; init; } = new();
    public CounterStats PageReadsPerSec { get; init; } = new();
    public CounterStats PagesPerSec { get; init; } = new();
    public CounterStats DiskAvgReadMs { get; init; } = new();
    public CounterStats DiskAvgWriteMs { get; init; } = new();
    public CounterStats DiskQueueLength { get; init; } = new();
}

public sealed record CounterStats
{
    public double Avg { get; init; }
    public double P50 { get; init; }
    public double Max { get; init; }
    public int SampleCount { get; init; }
}

public sealed record EtwAuditData
{
    public int TotalSessionCount { get; init; }
    public double TotalLiveRateKBPerSec { get; init; }
    public bool? EnumerationSucceeded { get; init; }
    public IReadOnlyList<EtwSessionInfo>? Sessions { get; init; }
}

public sealed record EtwSessionInfo
{
    public string Name { get; init; } = "";
    public uint LoggerId { get; init; }
    public uint BufferSizeKB { get; init; }
    public uint NumberOfBuffers { get; init; }
    public uint FlushTimer { get; init; }
    public uint BuffersWrittenStart { get; init; }
    public uint BuffersWrittenEnd { get; init; }
    public long DeltaBuffers => Math.Max(0L, (long)BuffersWrittenEnd - BuffersWrittenStart);
    public double TotalWrittenMB => Math.Round((double)BuffersWrittenEnd * BufferSizeKB / 1024.0, 2);
    public double AllocatedBufferMiB => Math.Round((double)NumberOfBuffers * BufferSizeKB / 1024.0, 2);
    public double LiveRateKBPerSec { get; init; }
    public uint EventsLost { get; init; }
    public uint LogFileMode { get; init; }
    public bool IsRealTime => (LogFileMode & 0x00000100) != 0;
    public IReadOnlyList<EtwProviderSubscription> Providers { get; init; } = [];
}

public sealed record EtwProviderSubscription
{
    public Guid ProviderId { get; init; }
    public string ProviderName { get; init; } = "";
    public byte Level { get; init; }
    public ulong MatchAnyKeyword { get; init; }
    public ulong MatchAllKeyword { get; init; }
}

public sealed record ProcessAuditData
{
    private readonly IReadOnlyList<int> _excludedObserverPids = [];

    public int TotalProcessCount { get; init; }
    public int TotalThreadCount { get; init; }
    public int TotalHandleCount { get; init; }
    public IReadOnlyList<int> ExcludedObserverPids
    {
        get => _excludedObserverPids;
        init => _excludedObserverPids = value ?? [];
    }

    /// <summary>PROC-* reporting scope; absent on snapshots captured before observer exclusion shipped.</summary>
    public string? ObserverExclusionPolicy { get; init; }

    /// <summary>Contiguous <c>dotnet</c>/<c>dnx</c> launcher ancestors excluded from reporting (not including the audit process).</summary>
    public int ObserverExclusionLauncherCount { get; init; }
    public IReadOnlyList<ProcessSample> TopByLiveCpu { get; init; } = [];
    public IReadOnlyList<ProcessSample> TopByIoOtherOps { get; init; } = [];
    public IReadOnlyList<ProcessSample> TopByCumulativeCpu { get; init; } = [];
    public IReadOnlyList<ProcessSample> TopByPrivateMemory { get; init; } = [];
}

public sealed record ProcessSample
{
    public int Pid { get; init; }
    public string Name { get; init; } = "";
    public double LiveCpuPercent { get; init; }
    public double CumulativeCpuSeconds { get; init; }
    public double PrivateMemoryMiB { get; init; }
    public double WorkingSetMiB { get; init; }
    public int Threads { get; init; }
    public int Handles { get; init; }
    public double IoOtherOpsPerSec { get; init; }
    public double IoOtherKBPerSec { get; init; }
    public double IoReadWriteOpsPerSec { get; init; }
}

public sealed record KernelPoolData
{
    public double TotalNonPagedPoolMiB { get; init; }
    public double TotalPagedPoolMiB { get; init; }
    public IReadOnlyList<PoolTagUsage> TopNonPagedTags { get; init; } = [];
    public IReadOnlyList<PoolTagUsage> TopPagedTags { get; init; } = [];
    public int MinifilterCount { get; init; }
    public IReadOnlyList<MinifilterInfo> Minifilters { get; init; } = [];
}

public sealed record PoolTagUsage(
    string Tag,
    double NonPagedMiB,
    double PagedMiB,
    long NonPagedAllocs,
    long PagedAllocs,
    string? KnownOwner);

public sealed record MinifilterInfo(
    string ServiceName,
    string Altitude,
    string? Group);

public sealed record StorageAuditData
{
    public double FileCreateCloseAvgMs { get; init; }
    public double FileCreateCloseP50Ms { get; init; }
    public double FileCreateCloseP95Ms { get; init; }
    public int FileProbeIterations { get; init; }
    public string ProbePath { get; init; } = "";
}

public sealed record CpuBoostAuditData
{
    public bool ActiveProbeExecuted { get; init; }
    public int KernelProcessorPowerEvent37Count7Days { get; init; }
    public double? MinReportedIdlePerfLimitPercent { get; init; }
    public IReadOnlyList<EfficiencyClassBoostResult> Classes { get; init; } = [];
}

public sealed record EfficiencyClassBoostResult
{
    public byte EfficiencyClass { get; init; }
    public string Label { get; init; } = "";
    public int LogicalCoreCount { get; init; }
    public int TestedCoreIndex { get; init; }
    public double IdlePerfLimitPercent { get; init; }
    public double LoadedPerfPercent { get; init; }
    public double EstimatedLoadedMHz { get; init; }
    public double NominalMHz { get; init; }
    public bool MeasurementAvailable { get; init; } = true;
    public bool BoostVerified { get; init; }
}

public sealed record AuditFinding
{
    private readonly IReadOnlyList<string> _evidence = [];
    private readonly IReadOnlyList<string> _remediationSteps = [];
    private readonly IReadOnlyList<string> _remediationCommands = [];
    private readonly IReadOnlyList<string> _relatedRootCauseIds = [];

    public string Id { get; init; } = "";
    public Severity Severity { get; init; }
    public string Category { get; init; } = "";
    public string Title { get; init; } = "";
    public string Summary { get; init; } = "";
    public IReadOnlyList<string> Evidence
    {
        get => _evidence;
        init => _evidence = value ?? [];
    }
    /// <summary>Ordered plain-English steps, including Windows GUI paths. Absent on older snapshots.</summary>
    public IReadOnlyList<string> RemediationSteps
    {
        get => _remediationSteps;
        init => _remediationSteps = value ?? [];
    }
    public IReadOnlyList<string> RemediationCommands
    {
        get => _remediationCommands;
        init => _remediationCommands = value ?? [];
    }
    public bool RequiresReboot { get; init; }
    /// <summary>True when a listed command or GUI step needs an elevated Administrator session.</summary>
    public bool RequiresAdmin { get; init; }
    /// <summary>True when this finding is frequently a side effect of another finding in the same snapshot.</summary>
    public bool IsLikelySymptom { get; init; }
    /// <summary>Finding IDs in this snapshot that should be fixed before chasing this symptom.</summary>
    public IReadOnlyList<string> RelatedRootCauseIds
    {
        get => _relatedRootCauseIds;
        init => _relatedRootCauseIds = value ?? [];
    }
}
