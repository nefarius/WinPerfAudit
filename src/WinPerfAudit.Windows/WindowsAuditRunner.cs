using System.Runtime.Versioning;
using System.Security.Principal;
using WinPerfAudit.Core.Analysis;
using WinPerfAudit.Core.Models;
using WinPerfAudit.Windows.Probes;

namespace WinPerfAudit.Windows;

public static class WindowsAuditRunner
{
    [SupportedOSPlatform("windows")]
    public static AuditSnapshot Run(
        AuditRunOptions options,
        IProgress<AuditProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);

        int duration = Math.Clamp(options.DurationSeconds, 2, 60);
        int settleSeconds = Math.Clamp(options.SettleSeconds, 0, 10);
        string toolVersion = string.IsNullOrWhiteSpace(options.ToolVersion) ? "0.0.0-dev" : options.ToolVersion;

        cancellationToken.ThrowIfCancellationRequested();

        bool isElevated = CheckElevated();
        var warnings = new List<string>();
        if (!isElevated)
            warnings.Add("Running without Administrator privileges. Some ETW sessions and live Driver Verifier queries may be incomplete. Re-run in an elevated terminal for full coverage.");

        Report(progress, "baseline", "Collecting system baseline…");
        var sysInfo = SystemInfoProbe.Collect(warnings);
        cancellationToken.ThrowIfCancellationRequested();

        Report(progress, "baseline", "Inspecting Driver Verifier, memory, kernel pool, and storage…");
        var dvInfo = DriverVerifierProbe.Collect(isElevated, warnings);
        cancellationToken.ThrowIfCancellationRequested();
        var memInfo = MemoryProbe.Collect(warnings);
        cancellationToken.ThrowIfCancellationRequested();
        var poolInfo = KernelPoolProbe.Collect(warnings);
        cancellationToken.ThrowIfCancellationRequested();
        var storageInfo = StorageLatencyProbe.Collect(warnings);
        cancellationToken.ThrowIfCancellationRequested();

        if (settleSeconds > 0)
        {
            for (int remaining = settleSeconds; remaining > 0; remaining--)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Report(
                    progress,
                    "settle",
                    $"Settling before idle sampling… {remaining}s. Keep the mouse and keyboard idle.",
                    remaining);
                if (cancellationToken.WaitHandle.WaitOne(1000))
                    cancellationToken.ThrowIfCancellationRequested();
            }
        }

        Report(
            progress,
            "sample",
            $"Sampling idle telemetry for {duration}s. Keep the mouse and keyboard idle.",
            duration);
        var (perfInfo, etwInfo, procInfo) = WindowedSampler.Collect(
            duration,
            warnings,
            cancellationToken,
            remaining => Report(
                progress,
                "sample",
                remaining > 0
                    ? $"Sampling idle telemetry… {remaining}s remaining. Keep the mouse and keyboard idle."
                    : "Finishing idle sample…",
                remaining));
        cancellationToken.ThrowIfCancellationRequested();

        if (options.VerifyBoost)
            Report(progress, "boost", "Running CPU boost verification…");
        var boostInfo = CpuBoostProbe.Collect(options.VerifyBoost, warnings, cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();

        Report(progress, "evaluate", "Scoring findings…");
        var rawSnapshot = new AuditSnapshot
        {
            ToolVersion = toolVersion,
            CapturedUtc = DateTimeOffset.UtcNow,
            SampleDurationSeconds = duration,
            IsElevated = isElevated,
            CollectionWarnings = warnings,
            System = sysInfo,
            DriverVerifier = dvInfo,
            Memory = memInfo,
            PerfCounters = perfInfo,
            Etw = etwInfo,
            Processes = procInfo,
            KernelPool = poolInfo,
            Storage = storageInfo,
            CpuBoost = boostInfo
        };

        return RuleEngine.Evaluate(rawSnapshot);
    }

    [SupportedOSPlatform("windows")]
    public static bool CheckElevated()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    private static void Report(IProgress<AuditProgress>? progress, string phase, string message, int? remainingSeconds = null) =>
        progress?.Report(new AuditProgress(phase, message, remainingSeconds));
}
