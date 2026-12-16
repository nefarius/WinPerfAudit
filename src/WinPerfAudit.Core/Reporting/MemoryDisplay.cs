using WinPerfAudit.Core.Analysis;
using WinPerfAudit.Core.Models;

namespace WinPerfAudit.Core.Reporting;

internal static class MemoryDisplay
{
    public static bool PagingFileConfigured(MemoryData m) =>
        m.AutomaticManagedPagefile
        || m.ConfiguredPagingFiles.Count > 0
        || m.ActivePagefileSizeMiB > 0;

    public static string PagefileLabel(MemoryData m)
    {
        if (!PagingFileConfigured(m))
        {
            if (RuleEngine.IsMem001EvaluationIncomplete(m))
                return "Unconfirmed (registry empty; commit unmeasured)";
            return "Disabled";
        }
        if (m.SystemCommitAvailable && m.ActivePagefileSizeMiB > 0)
            return $"{m.ActivePagefileSizeMiB / 1024.0:F2} GiB";
        return m.AutomaticManagedPagefile ? "System-managed" : "Configured";
    }

    public static string CommitHeadline(MemoryData m) =>
        m.SystemCommitAvailable
            ? $"{m.CommitUsedMiB / 1024.0:F2} / {m.CommitLimitMiB / 1024.0:F2} GiB ({m.CommitPercent:F1}%)"
            : "Unavailable";

    public static string CommitKpiTone(MemoryData m)
    {
        if (!PagingFileConfigured(m))
            return "bad";
        if (!m.SystemCommitAvailable)
            return "warn";
        return m.CommitPercent >= 80 ? "bad" : "ok";
    }
}
