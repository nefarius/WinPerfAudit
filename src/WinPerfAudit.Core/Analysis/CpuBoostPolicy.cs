namespace WinPerfAudit.Core.Analysis;

public readonly record struct CpuBoostCandidate(
    uint Id,
    ushort Group,
    byte LogicalProcessorIndex,
    byte EfficiencyClass,
    byte SchedulingClass,
    bool IsParked);

public static class CpuBoostPolicy
{
    /// <summary>
    /// Minimum % Processor Performance required to treat a class as boosting.
    /// Homogeneous / P-cores must reach near the nominal baseline; only
    /// the lowest class of a 3-class hybrid CPU is allowed a lower LP-core bar.
    /// </summary>
    public static double RequiredLoadedPerfPercent(int classIndexFromHighest, int classCount)
    {
        if (classCount <= 1 || classIndexFromHighest == 0)
            return 90.0;
        if (classIndexFromHighest == classCount - 1 && classCount >= 3)
            return 65.0;
        return 80.0;
    }

    public static bool IsBoostVerified(double loadedPerfPercent, int classIndexFromHighest, int classCount) =>
        loadedPerfPercent >= RequiredLoadedPerfPercent(classIndexFromHighest, classCount);

    /// <summary>
    /// Orders candidate logical processors within an efficiency class so higher-tier
    /// scheduling classes (e.g. Meteor Lake E-cores over SoC LP E-cores that share
    /// EfficiencyClass 0) are probed first, preferring already-unparked cores within
    /// the same scheduling class.
    /// </summary>
    public static IReadOnlyList<CpuBoostCandidate> OrderCandidatesForBoostProbe(IEnumerable<CpuBoostCandidate> candidates) =>
        candidates
            .OrderByDescending(c => c.SchedulingClass)
            .ThenBy(c => c.IsParked)
            .ThenBy(c => c.Group)
            .ThenBy(c => c.LogicalProcessorIndex)
            .ToList();

    /// <summary>
    /// Resolves the per-LP nominal MHz denominator used by Windows'
    /// "% Processor Performance" counter (PROCESSOR_POWER_INFORMATION.MaxMhz),
    /// falling back to the registry ~MHz baseline when unavailable.
    /// </summary>
    public static double ResolveCoreNominalMHz(
        ushort group,
        byte logicalProcessorIndex,
        IReadOnlyDictionary<uint, uint> group0MaxMhzByLp,
        double fallbackNominalMHz)
    {
        if (group == 0 && group0MaxMhzByLp.TryGetValue(logicalProcessorIndex, out uint maxMhz) && maxMhz > 0)
            return maxMhz;

        return fallbackNominalMHz;
    }
}
