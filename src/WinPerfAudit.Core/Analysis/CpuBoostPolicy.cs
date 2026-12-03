namespace WinPerfAudit.Core.Analysis;

public static class CpuBoostPolicy
{
    /// <summary>
    /// Minimum % Processor Performance required to treat a class as boosting.
    /// Homogeneous / P-cores must reach near the registry ~MHz baseline; only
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
}
