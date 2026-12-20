using WinPerfAudit.Core.Models;

namespace WinPerfAudit.Core.Reporting;

public static class ConsoleRenderer
{
    public static void RenderAudit(AuditSnapshot s, TextWriter output, bool useColor = true, bool htmlReportAvailable = true)
    {
        string C(string code, string text)
        {
            text = ConsoleText.Literal(text);
            return useColor ? $"\x1b[{code}m{text}\x1b[0m" : text;
        }

        string L(string? text) => ConsoleText.Literal(text);

        var scoreColor = s.HealthScore >= 85 ? "32" : s.HealthScore >= 60 ? "33" : "31";
        output.WriteLine();
        output.WriteLine(C("1;36", $"=== WinPerfAudit v{s.ToolVersion} — {s.System.MachineName} ==="));
        output.WriteLine($"Captured: {s.CapturedUtc:yyyy-MM-dd HH:mm:ss} UTC | Elevated: {(s.IsElevated ? "Yes" : "No (partial)")} | Uptime: {TimeSpan.FromSeconds(s.System.UptimeSeconds):dd\\.hh\\:mm\\:ss}");
        output.WriteLine($"Hardware: {L(s.System.Manufacturer)} {L(s.System.Model)} | {L(s.System.CpuName)} ({s.System.LogicalProcessorCount} LPs)");
        output.WriteLine($"OS:       {L(s.System.OsProductName)} ({L(s.System.OsBuild)}) | BIOS: {L(s.System.BiosVersion)}");
        output.WriteLine($"Health:   {C($"1;{scoreColor}", $"{s.HealthScore}/100")}  (Critical: {s.Findings.Count(f => f.Severity == Severity.Critical)}, High: {s.Findings.Count(f => f.Severity == Severity.High)}, Medium: {s.Findings.Count(f => f.Severity == Severity.Medium)}, Low: {s.Findings.Count(f => f.Severity == Severity.Low)}, Info: {s.Findings.Count(f => f.Severity == Severity.Info)})");
        output.WriteLine();

        output.WriteLine(C("1", "Key Idle Telemetry:"));
        output.WriteLine($"  CPU Total / Kernel : {s.PerfCounters.ProcessorTimePercent.Avg,6:F2}% / {s.PerfCounters.PrivilegedTimePercent.Avg,6:F2}%  (DPC {s.PerfCounters.DpcTimePercent.Avg:F3}%, ISR {s.PerfCounters.InterruptTimePercent.Avg:F3}%)");
        output.WriteLine($"  Context Switches   : {s.PerfCounters.ContextSwitchesPerSec.Avg,10:N0} /s   | Page Faults: {s.PerfCounters.PageFaultsPerSec.Avg,10:N0} /s (Transition {s.PerfCounters.TransitionFaultsPerSec.Avg:N0} /s)");
        output.WriteLine($"  Memory Commit      : {MemoryDisplay.CommitHeadline(s.Memory)} | Avail RAM: {s.Memory.AvailablePhysicalMiB / 1024.0:F2} GiB | Pagefile: {MemoryDisplay.PagefileLabel(s.Memory)}");
        output.WriteLine($"  Driver Verifier    : {(s.DriverVerifier.IsActive ? C("1;31", $"ACTIVE (0x{s.DriverVerifier.LiveFlags:X8}, {s.DriverVerifier.VerifiedDrivers.Count} drivers)") : C("32", "Off"))}");
        output.WriteLine($"  ETW Sessions       : {s.Etw.TotalSessionCount} active | Combined Live Rate: {s.Etw.TotalLiveRateKBPerSec:F1} KB/s");
        if (s.Storage.FileProbeIterations > 0)
            output.WriteLine($"  File Create-Close  : avg {s.Storage.FileCreateCloseAvgMs:F2} ms (p50 {s.Storage.FileCreateCloseP50Ms:F2} ms, p95 {s.Storage.FileCreateCloseP95Ms:F2} ms)");
        output.WriteLine();

        if (s.Findings.Count == 0)
        {
            output.WriteLine(C("1;32", "No performance issues detected. System idle profile looks clean."));
        }
        else
        {
            output.WriteLine(C("1", $"Findings ({s.Findings.Count}):"));
            foreach (var f in s.Findings)
            {
                var sevCol = f.Severity switch
                {
                    Severity.Critical => "1;31",
                    Severity.High => "31",
                    Severity.Medium => "33",
                    Severity.Low => "36",
                    _ => "90"
                };
                output.WriteLine($"  [{C(sevCol, f.Severity.ToString().ToUpperInvariant().PadRight(8))}] {L(f.Id)} — {C("1", f.Title)}");
                output.WriteLine($"             {L(f.Summary)}");
                const int maxEvidence = 6;
                foreach (var ev in f.Evidence.Take(maxEvidence))
                    output.WriteLine($"               • {L(ev)}");
                int hiddenEvidence = f.Evidence.Count - maxEvidence;
                if (hiddenEvidence > 0)
                    output.WriteLine($"               • ... (+{hiddenEvidence} more in HTML/JSON)");
                if (f.RelatedRootCauseIds.Count > 0)
                    output.WriteLine($"               {C("33", "Fix first:")} {L(string.Join(", ", f.RelatedRootCauseIds))}");

                string tags = FormatRequirementTags(f);
                if (f.RemediationSteps.Count > 0)
                    output.WriteLine($"               {C("32", "Next:")} {L(f.RemediationSteps[0])}{tags}");
                else if (tags.Length > 0)
                    output.WriteLine($"               {tags.Trim()}");

                if (f.RemediationCommands.Count > 0)
                    output.WriteLine($"               {C("32", "Cmd:")} {L(f.RemediationCommands[0])}");
            }

            output.WriteLine();
            output.WriteLine(htmlReportAvailable
                ? "Open the HTML report saved with this run for full step-by-step instructions. After a fix, Restart if asked, re-run audit, then compare with: winperf-audit diff before.json after.json"
                : "HTML output was skipped. After a fix, Restart if asked, re-run audit, then compare with: winperf-audit diff before.json after.json");
        }

        if (s.CollectionWarnings.Count > 0)
        {
            output.WriteLine();
            output.WriteLine(C("33", "Collection Warnings:"));
            foreach (var w in s.CollectionWarnings)
                output.WriteLine($"  ! {L(w)}");
        }
    }

    private static string FormatRequirementTags(AuditFinding f)
    {
        var tags = new List<string>();
        if (f.RequiresAdmin)
            tags.Add("[Admin]");
        if (f.RequiresReboot)
            tags.Add("[Restart required]");
        return tags.Count == 0 ? "" : " " + string.Join(" ", tags);
    }

    public static void RenderDiff(SnapshotDiff diff, TextWriter output, bool useColor = true)
    {
        string C(string code, string text)
        {
            text = ConsoleText.Literal(text);
            return useColor ? $"\x1b[{code}m{text}\x1b[0m" : text;
        }

        string L(string? text) => ConsoleText.Literal(text);

        output.WriteLine();
        output.WriteLine(C("1;36", "=== WinPerfAudit Snapshot Diff ==="));
        output.WriteLine($"Before: {L(diff.BeforeLabel)}");
        output.WriteLine($"After : {L(diff.AfterLabel)}");
        var scoreDir = diff.HealthScoreDelta > 0 ? "1;32" : diff.HealthScoreDelta < 0 ? "1;31" : "33";
        output.WriteLine($"Health Score: {diff.HealthScoreBefore} -> {diff.HealthScoreAfter} ({C(scoreDir, $"{diff.HealthScoreDelta:+#;-#;0}")})");
        if (!diff.EtwComparisonComplete)
            output.WriteLine(C("33", "ETW session comparison skipped (enumeration failed on one or both snapshots). Health scores exclude ETW findings."));
        if (!diff.PagingComparisonComplete)
            output.WriteLine(C("33", "Paging comparison skipped (configuration or live commit metrics were unavailable on one or both snapshots). Health scores exclude MEM-001."));
        if (!diff.ProcessObserverComparisonComplete)
            output.WriteLine(C("33", "Process observer comparison skipped (PROC-* reporting scope differs between snapshots). Health scores exclude PROC-IO/PROC-CPU findings."));
        output.WriteLine();

        output.WriteLine(C("1", $"{"Metric",-32} {"Before",12} {"After",12} {"Delta",12}  Status"));
        output.WriteLine(new string('-', 82));
        foreach (var m in diff.KeyMetrics)
        {
            var col = m.Direction switch
            {
                "Improved" => "32",
                "Regressed" => "31",
                _ => "90"
            };
            output.WriteLine($"{L(m.Name),-32} {m.Before,10:F2} {L(m.Unit),-2} {m.After,10:F2} {L(m.Unit),-2} {m.Delta,+10:F2}  {C(col, m.Direction)}");
        }

        if (diff.ResolvedFindings.Count > 0)
        {
            output.WriteLine();
            output.WriteLine(C("1;32", $"Resolved Findings ({diff.ResolvedFindings.Count}):"));
            foreach (var f in diff.ResolvedFindings)
                output.WriteLine($"  ✓ [{f.Severity}] {L(f.Id)}: {L(f.Title)}");
        }

        if (diff.IntroducedFindings.Count > 0)
        {
            output.WriteLine();
            output.WriteLine(C("1;31", $"New Findings Introduced ({diff.IntroducedFindings.Count}):"));
            foreach (var f in diff.IntroducedFindings)
                output.WriteLine($"  ✗ [{f.Severity}] {L(f.Id)}: {L(f.Title)}");
        }

        if (diff.ConfirmedAfterOnlyFindings.Count > 0)
        {
            output.WriteLine();
            output.WriteLine(C("1;33", $"Confirmed in After Only ({diff.ConfirmedAfterOnlyFindings.Count}) — baseline paging inconclusive:"));
            foreach (var f in diff.ConfirmedAfterOnlyFindings)
                output.WriteLine($"  ? [{f.Severity}] {L(f.Id)}: {L(f.Title)}");
        }

        if (diff.WorsenedFindings.Count > 0)
        {
            output.WriteLine();
            output.WriteLine(C("1;31", $"Findings That Increased in Severity ({diff.WorsenedFindings.Count}):"));
            foreach (var f in diff.WorsenedFindings)
                output.WriteLine($"  ↑ [{f.Severity}] {L(f.Id)}: {L(f.Title)}");
        }

        if (diff.EtwChanges.Count > 0)
        {
            output.WriteLine();
            output.WriteLine(C("1", "Notable ETW Session Changes:"));
            foreach (var e in diff.EtwChanges.Take(12))
                output.WriteLine($"  [{L(e.Status),-7}] {L(e.SessionName),-36} {e.BeforeRateKBPerSec,8:F1} -> {e.AfterRateKBPerSec,8:F1} KB/s  ({e.AfterTotalMB:N1} MB total)");
        }
    }
}
