using System.Net;
using System.Text;
using WinPerfAudit.Core.Models;

namespace WinPerfAudit.Core.Reporting;

public static class HtmlReportGenerator
{
    public static string GenerateAuditHtml(AuditSnapshot s)
    {
        var sb = new StringBuilder(32_768);
        var scoreColor = s.HealthScore >= 85 ? "#22c55e" : s.HealthScore >= 60 ? "#f59e0b" : "#ef4444";

        AppendHead(sb, $"WinPerfAudit — {s.System.MachineName}");
        sb.AppendLine("<body><div class=\"wrap\">");

        // Header
        sb.AppendLine("<header class=\"hero\">");
        sb.AppendLine($"  <div><div class=\"eyebrow\">WinPerfAudit v{E(s.ToolVersion)} · Deterministic Windows Performance Audit</div>");
        sb.AppendLine($"  <h1>{E(s.System.MachineName)}</h1>");
        sb.AppendLine($"  <p class=\"sub\">{E(s.System.Manufacturer)} {E(s.System.Model)} · {E(s.System.CpuName)} ({s.System.LogicalProcessorCount} LPs) · {E(s.System.OsProductName)} ({E(s.System.OsBuild)})</p>");
        sb.AppendLine($"  <p class=\"meta\">Captured {s.CapturedUtc:yyyy-MM-dd HH:mm:ss} UTC · Uptime {TimeSpan.FromSeconds(s.System.UptimeSeconds):dd\\.hh\\:mm\\:ss} · Elevated: {(s.IsElevated ? "Yes" : "No (partial)")}</p></div>");
        sb.AppendLine($"  <div class=\"score-box\" style=\"border-color:{scoreColor}\"><div class=\"score-val\" style=\"color:{scoreColor}\">{s.HealthScore}</div><div class=\"score-lbl\">Health Score</div></div>");
        sb.AppendLine("</header>");

        // KPI grid
        sb.AppendLine("<section class=\"kpis\">");
        AppendKpi(sb, "Idle Total / Kernel CPU", $"{s.PerfCounters.ProcessorTimePercent.Avg:F2}% / {s.PerfCounters.PrivilegedTimePercent.Avg:F2}%",
            $"DPC {s.PerfCounters.DpcTimePercent.Avg:F3}% · ISR {s.PerfCounters.InterruptTimePercent.Avg:F3}%",
            s.PerfCounters.PrivilegedTimePercent.Avg >= 5 ? "bad" : "ok");
        AppendKpi(sb, "Page Faults / sec", $"{s.PerfCounters.PageFaultsPerSec.Avg:N0}",
            $"Transition {s.PerfCounters.TransitionFaultsPerSec.Avg:N0}/s · Reads {s.PerfCounters.PageReadsPerSec.Avg:F1}/s",
            s.PerfCounters.PageFaultsPerSec.Avg >= 12000 ? "bad" : "ok");
        AppendKpi(sb, "Memory Commit", s.Memory.SystemCommitAvailable ? $"{s.Memory.CommitPercent:F1}%" : "Unavailable",
            $"{MemoryDisplay.CommitHeadline(s.Memory)} · Avail {s.Memory.AvailablePhysicalMiB / 1024.0:F2} GiB · Pagefile {MemoryDisplay.PagefileLabel(s.Memory)}",
            MemoryDisplay.CommitKpiTone(s.Memory));
        AppendKpi(sb, "Driver Verifier", s.DriverVerifier.IsActive ? "ACTIVE" : "Off",
            s.DriverVerifier.IsActive ? $"0x{s.DriverVerifier.LiveFlags:X8} · {s.DriverVerifier.VerifiedDrivers.Count} drivers" : "No drivers verified",
            s.DriverVerifier.IsActive ? "bad" : "ok");
        AppendKpi(sb, "ETW Live Idle Rate", $"{s.Etw.TotalLiveRateKBPerSec:F1} KB/s",
            $"{s.Etw.TotalSessionCount} active sessions",
            s.Etw.TotalLiveRateKBPerSec >= 500 ? "bad" : "ok");
        AppendKpi(sb, "File Create-Close", s.Storage.FileProbeIterations > 0 ? $"{s.Storage.FileCreateCloseAvgMs:F2} ms" : "N/A",
            s.Storage.FileProbeIterations > 0 ? $"p50 {s.Storage.FileCreateCloseP50Ms:F2} ms · p95 {s.Storage.FileCreateCloseP95Ms:F2} ms" : "Not probed",
            s.Storage.FileCreateCloseAvgMs >= 2.0 ? "warn" : "ok");
        sb.AppendLine("</section>");

        // Tabs
        sb.AppendLine("""
<nav class="tabs">
  <button class="tab active" onclick="showTab('findings', this)">Findings & Remediation</button>
  <button class="tab" onclick="showTab('etw', this)">ETW Sessions</button>
  <button class="tab" onclick="showTab('procs', this)">Processes</button>
  <button class="tab" onclick="showTab('kernel', this)">Kernel Pool & Storage</button>
  <button class="tab" onclick="showTab('sys', this)">System & Power</button>
</nav>
""");

        // Tab 1: Findings
        sb.AppendLine("<section id=\"tab-findings\" class=\"panel active\">");
        if (s.Findings.Count == 0)
        {
            sb.AppendLine("<div class=\"card ok-banner\"><h3>No performance anomalies detected</h3><p>Driver Verifier is off, memory commit and paging are healthy, and no runaway ETW sessions or busy-idle processes were observed.</p></div>");
        }
        else
        {
            AppendStartHereCard(sb, s);
            foreach (var f in s.Findings)
            {
                var badgeClass = f.Severity.ToString().ToLowerInvariant();
                sb.AppendLine($"<article class=\"card finding sev-{badgeClass}\" id=\"finding-{E(f.Id)}\">");
                sb.AppendLine($"  <div class=\"finding-head\"><span class=\"badge {badgeClass}\">{E(f.Severity.ToString().ToUpperInvariant())}</span><span class=\"fid\">{E(f.Id)}</span><h3>{E(f.Title)}</h3><span class=\"cat\">{E(f.Category)}</span></div>");
                sb.AppendLine($"  <p>{E(f.Summary)}</p>");
                if (f.RelatedRootCauseIds.Count > 0)
                {
                    sb.AppendLine($"  <p class=\"root-callout\">This is often a side effect. Fix {E(string.Join(", ", f.RelatedRootCauseIds))} first, Restart if asked, then run the audit again before chasing this finding.</p>");
                }
                if (f.Evidence.Count > 0)
                {
                    sb.AppendLine("  <ul class=\"evidence\">");
                    foreach (var ev in f.Evidence)
                        sb.AppendLine($"    <li>{E(ev)}</li>");
                    sb.AppendLine("  </ul>");
                }
                if (f.RemediationSteps.Count > 0 || f.RemediationCommands.Count > 0)
                {
                    sb.AppendLine("  <div class=\"remediation\">");
                    if (f.RemediationSteps.Count > 0)
                    {
                        sb.AppendLine("    <div class=\"rem-title\">What to Do</div>");
                        sb.AppendLine("    <ol class=\"steps\">");
                        foreach (var step in f.RemediationSteps)
                            sb.AppendLine($"      <li>{E(step)}</li>");
                        sb.AppendLine("    </ol>");
                    }
                    if (f.RemediationCommands.Count > 0)
                    {
                        sb.Append("    <div class=\"rem-title\">Optional Commands");
                        if (f.RequiresAdmin)
                            sb.Append(" <span class=\"pill\">Admin Required</span>");
                        if (f.RequiresReboot)
                            sb.Append(" <span class=\"pill\">Restart Required</span>");
                        sb.AppendLine("</div>");
                        foreach (var cmd in f.RemediationCommands)
                        {
                            sb.AppendLine($"    <div class=\"cmd-row\"><code>{E(cmd)}</code><button class=\"copy\" onclick=\"copyText(this)\">Copy</button></div>");
                        }
                    }
                    else if (f.RequiresAdmin || f.RequiresReboot)
                    {
                        sb.Append("    <div class=\"pills\">");
                        if (f.RequiresAdmin)
                            sb.Append("<span class=\"pill\">Admin Required</span>");
                        if (f.RequiresReboot)
                            sb.Append("<span class=\"pill\">Restart Required</span>");
                        sb.AppendLine("</div>");
                    }
                    sb.AppendLine("  </div>");
                }
                sb.AppendLine("</article>");
            }
        }
        sb.AppendLine("</section>");

        // Tab 2: ETW
        sb.AppendLine("<section id=\"tab-etw\" class=\"panel\">");
        sb.AppendLine($"<div class=\"card\"><h3>Active ETW Sessions ({s.Etw.TotalSessionCount}) — Combined Live Rate: {s.Etw.TotalLiveRateKBPerSec:F1} KB/s</h3>");
        sb.AppendLine("<table><thead><tr><th>Session Name</th><th class=\"num\">Live KB/s</th><th class=\"num\">Delta Bufs</th><th class=\"num\">Total MB</th><th class=\"num\">Buf KB</th><th class=\"num\">Alloc MiB</th><th class=\"num\">Lost</th><th>Notable Providers</th></tr></thead><tbody>");
        foreach (var sess in (s.Etw.Sessions ?? []).OrderByDescending(x => x.LiveRateKBPerSec).ThenByDescending(x => x.TotalWrittenMB))
        {
            var rowCls = sess.LiveRateKBPerSec >= 500 ? "row-bad" : sess.LiveRateKBPerSec >= 100 ? "row-warn" : "";
            var provText = sess.Providers.Count == 0
                ? "<span class=\"muted\">—</span>"
                : string.Join("<br>", sess.Providers.Take(5).Select(p =>
                    $"{E(p.ProviderName)} <span class=\"muted\">(L{p.Level}, 0x{p.MatchAnyKeyword:X})</span>"));
            string allocText = sess.NumberOfBuffers == 0
                ? "<span class=\"muted\">—</span>"
                : $"{sess.AllocatedBufferMiB:F2}";
            sb.AppendLine($"<tr class=\"{rowCls}\"><td><strong>{E(sess.Name)}</strong></td><td class=\"num\">{sess.LiveRateKBPerSec:F1}</td><td class=\"num\">{sess.DeltaBuffers:N0}</td><td class=\"num\">{sess.TotalWrittenMB:N1}</td><td class=\"num\">{sess.BufferSizeKB}</td><td class=\"num\">{allocText}</td><td class=\"num\">{sess.EventsLost:N0}</td><td>{provText}</td></tr>");
        }
        sb.AppendLine("</tbody></table></div></section>");

        // Tab 3: Processes
        sb.AppendLine("<section id=\"tab-procs\" class=\"panel\">");
        RenderProcessTable(sb, "Top Processes by Idle Control I/O (ioOtherOps/sec)", s.Processes.TopByIoOtherOps);
        RenderProcessTable(sb, "Top Processes by Live Idle CPU", s.Processes.TopByLiveCpu);
        RenderProcessTable(sb, "Top Processes by Cumulative CPU Since Boot", s.Processes.TopByCumulativeCpu);
        RenderProcessTable(sb, "Top Processes by Private Memory", s.Processes.TopByPrivateMemory);
        sb.AppendLine("</section>");

        // Tab 4: Kernel Pool & Storage
        sb.AppendLine("<section id=\"tab-kernel\" class=\"panel\">");
        sb.AppendLine($"<div class=\"card\"><h3>Top Non-Paged Kernel Pool Tags (Total {s.KernelPool.TotalNonPagedPoolMiB:F1} MiB)</h3>");
        sb.AppendLine("<table><thead><tr><th>Tag</th><th class=\"num\">Non-Paged MiB</th><th class=\"num\">Allocs</th><th>Known Owner / Note</th></tr></thead><tbody>");
        foreach (var tag in s.KernelPool.TopNonPagedTags)
            sb.AppendLine($"<tr><td><code>{E(tag.Tag)}</code></td><td class=\"num\">{tag.NonPagedMiB:F1}</td><td class=\"num\">{tag.NonPagedAllocs:N0}</td><td>{E(tag.KnownOwner ?? "—")}</td></tr>");
        sb.AppendLine("</tbody></table></div>");

        sb.AppendLine($"<div class=\"card\"><h3>Registered Filesystem Minifilters ({s.KernelPool.MinifilterCount})</h3>");
        sb.AppendLine("<table><thead><tr><th>Service</th><th>Altitude</th><th>Group</th></tr></thead><tbody>");
        foreach (var mf in s.KernelPool.Minifilters)
            sb.AppendLine($"<tr><td>{E(mf.ServiceName)}</td><td><code>{E(mf.Altitude)}</code></td><td>{E(mf.Group ?? "—")}</td></tr>");
        sb.AppendLine("</tbody></table></div></section>");

        // Tab 5: System & Power
        sb.AppendLine("<section id=\"tab-sys\" class=\"panel\">");
        sb.AppendLine("<div class=\"card\"><h3>System & Security Configuration</h3><table><tbody>");
        AppendKv(sb, "Machine", s.System.MachineName);
        AppendKv(sb, "OS", $"{s.System.OsProductName} ({s.System.OsVersion}, Build {s.System.OsBuild})");
        AppendKv(sb, "Hardware / BIOS", $"{s.System.Manufacturer} {s.System.Model} / {s.System.BiosVersion}");
        AppendKv(sb, "CPU", $"{s.System.CpuName} ({s.System.LogicalProcessorCount} logical processors)");
        AppendKv(sb, "Active Power Scheme", s.System.ActivePowerScheme);
        AppendKv(sb, "Secure Boot / VBS / HVCI", $"{FmtBool(s.System.SecureBootEnabled)} / {FmtBool(s.System.VbsEnabled)} / {FmtBool(s.System.HvciEnabled)}");
        AppendKv(sb, "Automatic Managed Pagefile", s.Memory.AutomaticManagedPagefile.ToString());
        AppendKv(sb, "Configured PagingFiles", s.Memory.ConfiguredPagingFiles.Count > 0 ? string.Join("; ", s.Memory.ConfiguredPagingFiles) : "(none)");
        AppendKv(sb, "Pending File Renames", s.System.PendingFileRenameCount.ToString());
        sb.AppendLine("</tbody></table></div>");

        if (s.CpuBoost is not null && s.CpuBoost.Classes.Count > 0)
        {
            sb.AppendLine("<div class=\"card\"><h3>CPU Efficiency-Class Boost Verification</h3><table><thead><tr><th>Class</th><th class=\"num\">Cores</th><th class=\"num\">Idle Limit %</th><th class=\"num\">Loaded Perf %</th><th class=\"num\">Est. MHz</th><th>Status</th></tr></thead><tbody>");
            foreach (var c in s.CpuBoost.Classes)
            {
                string status = !c.MeasurementAvailable
                    ? "<span class=\"badge medium\">Unavailable</span>"
                    : c.BoostVerified
                        ? "<span class=\"badge info\">Boost OK</span>"
                        : "<span class=\"badge high\">Throttled</span>";
                sb.AppendLine($"<tr><td>{E(c.Label)}</td><td class=\"num\">{c.LogicalCoreCount}</td><td class=\"num\">{c.IdlePerfLimitPercent:F0}%</td><td class=\"num\">{c.LoadedPerfPercent:F1}%</td><td class=\"num\">{c.EstimatedLoadedMHz:F0}</td><td>{status}</td></tr>");
            }
            sb.AppendLine("</tbody></table></div>");
        }

        if (s.CollectionWarnings.Count > 0)
        {
            sb.AppendLine("<div class=\"card\"><h3>Collection Warnings</h3><ul>");
            foreach (var w in s.CollectionWarnings)
                sb.AppendLine($"<li>{E(w)}</li>");
            sb.AppendLine("</ul></div>");
        }
        sb.AppendLine("</section>");

        AppendFoot(sb);
        return sb.ToString();
    }

    public static string GenerateDiffHtml(SnapshotDiff d)
    {
        var sb = new StringBuilder(16_384);
        var deltaColor = d.HealthScoreDelta > 0 ? "#22c55e" : d.HealthScoreDelta < 0 ? "#ef4444" : "#94a3b8";

        AppendHead(sb, $"WinPerfAudit Diff — {d.BeforeLabel} vs {d.AfterLabel}");
        sb.AppendLine("<body><div class=\"wrap\">");
        sb.AppendLine("<header class=\"hero\">");
        sb.AppendLine($"  <div><div class=\"eyebrow\">WinPerfAudit Before / After Comparison</div><h1>Snapshot Diff</h1><p class=\"sub\"><strong>Before:</strong> {E(d.BeforeLabel)}<br><strong>After:</strong> {E(d.AfterLabel)}</p></div>");
        var scoreExclusions = new List<string>();
        if (!d.EtwComparisonComplete)
            scoreExclusions.Add("ETW");
        if (!d.PagingComparisonComplete)
            scoreExclusions.Add("paging");
        if (!d.ProcessObserverComparisonComplete)
            scoreExclusions.Add("process observer");
        string scoreLbl = scoreExclusions.Count == 0
            ? $"Delta {d.HealthScoreDelta:+#;-#;0}"
            : $"Comparable excl. {string.Join("/", scoreExclusions)}";
        sb.AppendLine($"  <div class=\"score-box\" style=\"border-color:{deltaColor}\"><div class=\"score-val\" style=\"color:{deltaColor}\">{d.HealthScoreBefore} → {d.HealthScoreAfter}</div><div class=\"score-lbl\">{scoreLbl}</div></div>");
        sb.AppendLine("</header>");
        if (!d.EtwComparisonComplete)
            sb.AppendLine("<div class=\"card\"><p>ETW session comparison skipped because enumeration failed on one or both snapshots. Health scores exclude ETW findings so a failed query cannot look like remediation.</p></div>");
        if (!d.PagingComparisonComplete)
            sb.AppendLine("<div class=\"card\"><p>Paging comparison skipped because configuration or live commit metrics were unavailable on one or both snapshots. Health scores exclude MEM-001 so missing coverage cannot look like a pagefile change.</p></div>");
        if (!d.ProcessObserverComparisonComplete)
            sb.AppendLine("<div class=\"card\"><p>Process observer comparison skipped because PROC-* reporting scope differs between snapshots (for example a legacy capture vs the current launcher-exclusion policy). Health scores exclude PROC-IO/PROC-CPU findings so visibility changes cannot look like remediation.</p></div>");

        sb.AppendLine("<div class=\"card\"><h3>Key Metric Deltas</h3><table><thead><tr><th>Metric</th><th class=\"num\">Before</th><th class=\"num\">After</th><th class=\"num\">Delta</th><th>Status</th></tr></thead><tbody>");
        foreach (var m in d.KeyMetrics)
        {
            var cls = m.Direction == "Improved" ? "row-ok" : m.Direction == "Regressed" ? "row-bad" : "";
            sb.AppendLine($"<tr class=\"{cls}\"><td>{E(m.Name)}</td><td class=\"num\">{m.Before:F2} {E(m.Unit)}</td><td class=\"num\">{m.After:F2} {E(m.Unit)}</td><td class=\"num\">{m.Delta:+0.00;-0.00;0.00}</td><td>{E(m.Direction)}</td></tr>");
        }
        sb.AppendLine("</tbody></table></div>");

        if (d.ResolvedFindings.Count > 0)
        {
            sb.AppendLine($"<div class=\"card ok-banner\"><h3>Resolved Findings ({d.ResolvedFindings.Count})</h3><ul>");
            foreach (var f in d.ResolvedFindings)
                sb.AppendLine($"<li><strong>[{E(f.Severity.ToString())}] {E(f.Id)}</strong> — {E(f.Title)}</li>");
            sb.AppendLine("</ul></div>");
        }

        if (d.IntroducedFindings.Count > 0)
        {
            sb.AppendLine($"<div class=\"card sev-high\"><h3>Newly Introduced Findings ({d.IntroducedFindings.Count})</h3><ul>");
            foreach (var f in d.IntroducedFindings)
                sb.AppendLine($"<li><strong>[{E(f.Severity.ToString())}] {E(f.Id)}</strong> — {E(f.Title)}: {E(f.Summary)}</li>");
            sb.AppendLine("</ul></div>");
        }

        if (d.ConfirmedAfterOnlyFindings.Count > 0)
        {
            sb.AppendLine($"<div class=\"card\"><h3>Confirmed in After Only ({d.ConfirmedAfterOnlyFindings.Count})</h3>");
            sb.AppendLine("<p>These findings are confirmed in the after snapshot with live evidence, but the baseline paging state was inconclusive so onset timing is unknown.</p><ul>");
            foreach (var f in d.ConfirmedAfterOnlyFindings)
                sb.AppendLine($"<li><strong>[{E(f.Severity.ToString())}] {E(f.Id)}</strong> — {E(f.Title)}: {E(f.Summary)}</li>");
            sb.AppendLine("</ul></div>");
        }

        if (d.WorsenedFindings.Count > 0)
        {
            sb.AppendLine($"<div class=\"card sev-high\"><h3>Findings That Increased in Severity ({d.WorsenedFindings.Count})</h3><ul>");
            foreach (var f in d.WorsenedFindings)
                sb.AppendLine($"<li><strong>[{E(f.Severity.ToString())}] {E(f.Id)}</strong> — {E(f.Title)}: {E(f.Summary)}</li>");
            sb.AppendLine("</ul></div>");
        }

        if (d.EtwChanges.Count > 0)
        {
            sb.AppendLine("<div class=\"card\"><h3>Notable ETW Session Changes</h3><table><thead><tr><th>Session</th><th>Change</th><th class=\"num\">Before KB/s</th><th class=\"num\">After KB/s</th><th class=\"num\">After Total MB</th></tr></thead><tbody>");
            foreach (var e in d.EtwChanges)
                sb.AppendLine($"<tr><td><strong>{E(e.SessionName)}</strong></td><td>{E(e.Status)}</td><td class=\"num\">{e.BeforeRateKBPerSec:F1}</td><td class=\"num\">{e.AfterRateKBPerSec:F1}</td><td class=\"num\">{e.AfterTotalMB:N1}</td></tr>");
            sb.AppendLine("</tbody></table></div>");
        }

        AppendFoot(sb);
        return sb.ToString();
    }

    private static void AppendStartHereCard(StringBuilder sb, AuditSnapshot s)
    {
        var roots = s.Findings.Where(f => !f.IsLikelySymptom && f.Severity >= Severity.Medium).ToList();
        var symptoms = s.Findings.Where(f => f.IsLikelySymptom).ToList();

        sb.AppendLine("<div class=\"card start-here\">");
        sb.AppendLine("  <h3>Start Here — Recommended Fix Order</h3>");
        sb.AppendLine("  <ol class=\"steps\">");
        if (!s.IsElevated)
            sb.AppendLine("    <li>Re-run this audit from an Administrator terminal so Driver Verifier and ETW coverage are complete.</li>");
        sb.AppendLine("    <li>Confirm the PC was idle: close games, streams, downloads, and wait for Windows Update or antivirus scans to finish.</li>");
        if (roots.Count > 0)
        {
            sb.AppendLine("    <li><strong>Fix First (Root Causes)</strong><ul>");
            foreach (var f in roots)
                sb.AppendLine($"      <li><a href=\"#finding-{E(f.Id)}\">{E(f.Id)}</a> — {E(f.Title)}</li>");
            sb.AppendLine("    </ul></li>");
        }
        if (symptoms.Count > 0)
        {
            sb.AppendLine("    <li><strong>Re-check After Restart (Likely Symptoms)</strong><ul>");
            foreach (var f in symptoms)
                sb.AppendLine($"      <li><a href=\"#finding-{E(f.Id)}\">{E(f.Id)}</a> — {E(f.Title)}</li>");
            sb.AppendLine("    </ul></li>");
        }
        sb.AppendLine("    <li>Apply one root-cause fix at a time. Save your work, then use Start -&gt; Power -&gt; Restart. Shut Down can skip a full reset because of Windows Fast Startup.</li>");
        sb.AppendLine("    <li>Wait about two minutes at idle, run the audit again, then compare snapshots with the commands below.</li>");
        sb.AppendLine("  </ol>");
        sb.AppendLine("  <div class=\"remediation\"><div class=\"rem-title\">Verify After a Fix</div>");
        sb.AppendLine("    <div class=\"cmd-row\"><code>winperf-audit audit</code><button class=\"copy\" onclick=\"copyText(this)\">Copy</button></div>");
        sb.AppendLine("    <div class=\"cmd-row\"><code>winperf-audit diff before.json after.json</code><button class=\"copy\" onclick=\"copyText(this)\">Copy</button></div>");
        sb.AppendLine("  </div>");
        sb.AppendLine("</div>");
    }

    private static void RenderProcessTable(StringBuilder sb, string title, IReadOnlyList<ProcessSample> procs)
    {
        sb.AppendLine($"<div class=\"card\"><h3>{E(title)}</h3>");
        sb.AppendLine("<table><thead><tr><th>Process</th><th class=\"num\">PID</th><th class=\"num\">Live CPU %</th><th class=\"num\">Cum. CPU (s)</th><th class=\"num\">IO Other/s</th><th class=\"num\">Private MiB</th><th class=\"num\">Threads</th><th class=\"num\">Handles</th></tr></thead><tbody>");
        foreach (var p in procs)
        {
            var cls = p.IoOtherOpsPerSec >= 300 || p.LiveCpuPercent >= 5 ? "row-warn" : "";
            sb.AppendLine($"<tr class=\"{cls}\"><td><strong>{E(p.Name)}</strong></td><td class=\"num\">{p.Pid}</td><td class=\"num\">{p.LiveCpuPercent:F2}%</td><td class=\"num\">{p.CumulativeCpuSeconds:F1}</td><td class=\"num\">{p.IoOtherOpsPerSec:N0}</td><td class=\"num\">{p.PrivateMemoryMiB:F1}</td><td class=\"num\">{p.Threads}</td><td class=\"num\">{p.Handles:N0}</td></tr>");
        }
        sb.AppendLine("</tbody></table></div>");
    }

    private static void AppendKpi(StringBuilder sb, string label, string value, string sub, string tone) =>
        sb.AppendLine($"<div class=\"kpi kpi-{tone}\"><div class=\"kpi-lbl\">{E(label)}</div><div class=\"kpi-val\">{E(value)}</div><div class=\"kpi-sub\">{E(sub)}</div></div>");

    private static void AppendKv(StringBuilder sb, string key, string value) =>
        sb.AppendLine($"<tr><td class=\"muted\" style=\"width:240px\">{E(key)}</td><td>{E(value)}</td></tr>");

    private static string FmtBool(bool? v) => v is null ? "Unknown" : v.Value ? "Enabled" : "Disabled";

    private static string E(string s) => WebUtility.HtmlEncode(s);

    private static void AppendHead(StringBuilder sb, string title)
    {
        sb.AppendLine("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
        sb.AppendLine($"<title>{E(title)}</title><style>");
        sb.AppendLine("""
:root { --bg:#0b1020; --panel:#121930; --panel2:#18213d; --border:#253257; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --bad:#ef4444; }
* { box-sizing:border-box; }
body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
.wrap { max-width:1240px; margin:0 auto; padding:24px; }
.hero { display:flex; justify-content:space-between; align-items:center; gap:20px; background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:22px 26px; margin-bottom:18px; }
.eyebrow { color:var(--accent); font-size:12px; font-weight:600; text-transform:uppercase; letter-spacing:.08em; }
h1 { margin:4px 0 6px; font-size:26px; }
h3 { margin:0 0 10px; font-size:16px; }
.sub { margin:0; color:var(--text); opacity:.9; }
.meta { margin:6px 0 0; color:var(--muted); font-size:13px; }
.score-box { min-width:130px; text-align:center; border:2px solid var(--accent); border-radius:12px; padding:12px 16px; background:var(--panel2); }
.score-val { font-size:30px; font-weight:800; line-height:1.1; }
.score-lbl { font-size:12px; color:var(--muted); margin-top:4px; }
.kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(185px,1fr)); gap:12px; margin-bottom:18px; }
.kpi { background:var(--panel); border:1px solid var(--border); border-top:3px solid var(--border); border-radius:10px; padding:14px; }
.kpi-ok { border-top-color:var(--ok); }
.kpi-warn { border-top-color:var(--warn); }
.kpi-bad { border-top-color:var(--bad); }
.kpi-lbl { font-size:12px; color:var(--muted); }
.kpi-val { font-size:20px; font-weight:700; margin:4px 0; }
.kpi-sub { font-size:12px; color:var(--muted); }
.tabs { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:16px; }
.tab { background:var(--panel); color:var(--muted); border:1px solid var(--border); border-radius:8px; padding:8px 14px; cursor:pointer; font-weight:600; font-size:13px; }
.tab.active { background:var(--accent); color:#04101d; border-color:var(--accent); }
.panel { display:none; }
.panel.active { display:block; }
.card { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:18px; margin-bottom:14px; overflow-x:auto; }
.ok-banner { border-left:4px solid var(--ok); }
.finding { border-left:4px solid var(--border); }
.sev-critical { border-left-color:#ef4444; }
.sev-high { border-left-color:#f97316; }
.sev-medium { border-left-color:#f59e0b; }
.sev-low { border-left-color:#38bdf8; }
.sev-info { border-left-color:#64748b; }
.finding-head { display:flex; align-items:center; gap:10px; flex-wrap:wrap; margin-bottom:8px; }
.finding-head h3 { margin:0; flex:1; }
.fid { font-family:ui-monospace,Consolas,monospace; font-size:12px; color:var(--muted); }
.cat { font-size:12px; color:var(--muted); background:var(--panel2); padding:2px 8px; border-radius:999px; }
.badge { font-size:11px; font-weight:700; padding:2px 8px; border-radius:6px; display:inline-block; }
.badge.critical { background:#7f1d1d; color:#fecaca; }
.badge.high { background:#7c2d12; color:#fed7aa; }
.badge.medium { background:#78350f; color:#fde68a; }
.badge.low { background:#0c4a6e; color:#bae6fd; }
.badge.info { background:#1e293b; color:#cbd5e1; }
.evidence { margin:8px 0 12px; padding-left:18px; color:#cbd5e1; font-size:13.5px; }
.start-here { border-left:4px solid var(--accent); }
.start-here a { color:var(--accent); }
.steps { margin:8px 0 12px; padding-left:20px; color:#e2e8f0; }
.steps li { margin:6px 0; }
.root-callout { background:#1e293b; border:1px solid var(--border); border-radius:8px; padding:10px 12px; color:#fde68a; }
.remediation { background:#0a0f1d; border:1px solid var(--border); border-radius:8px; padding:12px; }
.rem-title { font-size:12px; font-weight:700; color:var(--ok); margin:10px 0 6px; text-transform:uppercase; }
.rem-title:first-child { margin-top:0; }
.pill { display:inline-block; margin-left:6px; padding:1px 8px; border-radius:999px; background:#1e293b; color:#fde68a; font-size:11px; font-weight:700; text-transform:none; }
.pills { margin-top:8px; }
.footer-note { margin-top:18px; color:var(--muted); font-size:13px; }
.footer-note a { color:var(--accent); }
.cmd-row { display:flex; align-items:center; justify-content:space-between; gap:10px; padding:4px 0; }
.cmd-row code { font-family:ui-monospace,Consolas,monospace; font-size:12.5px; color:#e2e8f0; word-break:break-all; }
.copy { background:var(--panel2); color:var(--text); border:1px solid var(--border); border-radius:6px; padding:4px 10px; cursor:pointer; font-size:12px; flex-shrink:0; }
table { width:100%; border-collapse:collapse; font-size:13px; }
th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); vertical-align:top; }
th { color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase; }
.num { text-align:right; font-variant-numeric:tabular-nums; }
.muted { color:var(--muted); }
.row-bad { background:rgba(239,68,68,.12); }
.row-warn { background:rgba(245,158,11,.10); }
.row-ok { background:rgba(34,197,94,.10); }
code { font-family:ui-monospace,Consolas,monospace; }
</style></head>
""");
    }

    private static void AppendFoot(StringBuilder sb)
    {
        sb.AppendLine("""
<p class="footer-note">This report is self-contained. For a longer walkthrough of each finding ID, see the <a href="https://github.com/nefarius/WinPerfAudit/blob/master/docs/TROUBLESHOOTING.md">WinPerfAudit troubleshooting guide</a>.</p>
</div><script>
function showTab(id, btn){
  document.querySelectorAll('.panel').forEach(p=>p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  document.getElementById('tab-'+id).classList.add('active');
  btn.classList.add('active');
}
function copyText(btn){
  const txt = btn.previousElementSibling.innerText;
  navigator.clipboard?.writeText(txt);
  const old = btn.innerText; btn.innerText = 'Copied'; setTimeout(()=>btn.innerText=old, 1200);
}
</script></body></html>
""");
    }
}
