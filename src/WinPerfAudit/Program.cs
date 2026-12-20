using System.Diagnostics;
using System.Reflection;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text.Json;
using WinPerfAudit.Core.Analysis;
using WinPerfAudit.Core.Models;
using WinPerfAudit.Core.Reporting;
using WinPerfAudit.Probes;

namespace WinPerfAudit;

internal static class Program
{
    private static readonly string ToolVersion = ResolveToolVersion();

    private static string ResolveToolVersion()
    {
        string? informational = typeof(Program).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;
        if (string.IsNullOrWhiteSpace(informational))
            return "0.0.0-dev";

        int plus = informational.IndexOf('+', StringComparison.Ordinal);
        return plus >= 0 ? informational[..plus] : informational;
    }

    public static int Main(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            PrintUsage();
            return 0;
        }

        string cmd = args[0].ToLowerInvariant();
        if (cmd is "--version" or "-v" or "version")
        {
            Console.WriteLine($"winperf-audit {ToolVersion}");
            return 0;
        }

        // Allow running `winperf-audit --duration 5` without explicit `audit` subcommand
        if (cmd.StartsWith('-'))
            return RunAuditEntry(args);

        return cmd switch
        {
            "audit" => RunAuditEntry(args[1..]),
            "diff" => RunDiff(args[1..]),
            "render" => RunRender(args[1..]),
            _ => UnknownCommand(args[0])
        };
    }

    private static int RunAuditEntry(string[] args)
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("The 'audit' command collects live Windows telemetry and must run on Windows.");
            Console.Error.WriteLine("Cross-platform commands available here: 'winperf-audit diff' and 'winperf-audit render'.");
            return 64;
        }

        return RunAudit(args);
    }

    [SupportedOSPlatform("windows")]
    private static int RunAudit(string[] args)
    {
        int duration = 5;
        bool verifyBoost = false;
        bool skipHtml = false;
        bool noColorFlag = false;
        bool openHtml = false;
        string? jsonPath = null;
        string? htmlPath = null;

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--duration" or "-d" when i + 1 < args.Length && int.TryParse(args[++i], out int d):
                    duration = Math.Clamp(d, 2, 60);
                    break;
                case "--verify-boost":
                    verifyBoost = true;
                    break;
                case "--json" or "-j" when i + 1 < args.Length:
                    jsonPath = args[++i];
                    break;
                case "--html" or "-o" when i + 1 < args.Length:
                    htmlPath = args[++i];
                    break;
                case "--no-html":
                    skipHtml = true;
                    break;
                case "--no-color":
                    noColorFlag = true;
                    break;
                case "--open":
                    openHtml = true;
                    break;
                case "--help" or "-h":
                    PrintUsage();
                    return 0;
            }
        }

        bool isElevated = CheckElevated();
        var warnings = new List<string>();
        if (!isElevated)
            warnings.Add("Running without Administrator privileges. Some ETW sessions and live Driver Verifier queries may be incomplete. Re-run in an elevated terminal for full coverage.");

        Console.Error.WriteLine($"[winperf-audit] Collecting system baseline & sampling for {duration}s{(verifyBoost ? " (+ active CPU boost verification)" : "")}...");

        var sysInfo = SystemInfoProbe.Collect(warnings);
        var dvInfo = DriverVerifierProbe.Collect(isElevated, warnings);
        var memInfo = MemoryProbe.Collect(warnings);
        var poolInfo = KernelPoolProbe.Collect(warnings);
        var storageInfo = StorageLatencyProbe.Collect(warnings);
        var (perfInfo, etwInfo, procInfo) = WindowedSampler.Collect(duration, warnings);
        var boostInfo = CpuBoostProbe.Collect(verifyBoost, warnings);

        var rawSnapshot = new AuditSnapshot
        {
            ToolVersion = ToolVersion,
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

        var evaluated = RuleEngine.Evaluate(rawSnapshot);

        string stamp = $"{LimitDefaultFilenameHostToken(SanitizeFileToken(sysInfo.MachineName))}_{evaluated.CapturedUtc:yyyyMMdd_HHmmssfff}_{Environment.ProcessId}";
        jsonPath ??= $"winperf-audit_{stamp}.json";
        if (!skipHtml && htmlPath is null)
            htmlPath = $"winperf-audit_{stamp}.html";

        if (!skipHtml && htmlPath is not null && SamePath(jsonPath, htmlPath))
        {
            Console.Error.WriteLine("JSON and HTML output paths must be distinct.");
            return 64;
        }

        bool htmlRequested = !skipHtml && htmlPath is not null;
        using (var ansi = ConsoleAnsiScope.Acquire(noColorFlag))
            ConsoleRenderer.RenderAudit(evaluated, Console.Out, useColor: ansi.UseColor, htmlReportAvailable: htmlRequested);

        var json = JsonSerializer.Serialize(evaluated, AuditJsonContext.Default.AuditSnapshot);
        WriteAllTextAtomic(jsonPath, json);

        string? writtenHtmlPath = null;
        if (htmlRequested)
        {
            var html = HtmlReportGenerator.GenerateAuditHtml(evaluated);
            WriteAllTextAtomic(htmlPath!, html);
            writtenHtmlPath = htmlPath;
        }

        using (var ansi = ConsoleAnsiScope.Acquire(noColorFlag))
        {
            bool useHyperlinks = ConsoleHyperlink.ShouldUseHyperlinksFromEnvironment(ansi.UseColor);
            Console.WriteLine();
            WriteSavedPath("Saved JSON snapshot :", jsonPath, useHyperlinks);
            if (writtenHtmlPath is not null)
                WriteSavedPath("Saved HTML report   :", writtenHtmlPath, useHyperlinks);
        }

        TryOpenHtmlReport(openHtml, writtenHtmlPath);

        int exit = evaluated.Findings.Any(f => f.Severity == Severity.Critical) ? 2
            : evaluated.Findings.Any(f => f.Severity == Severity.High) ? 1
            : 0;

        if (exit < 1 && RuleEngine.IsMem001EvaluationIncomplete(memInfo))
        {
            Console.Error.WriteLine(
                "Pagefile state is inconclusive: registry shows no paging files but live commit metrics were unavailable; audit exit code elevated.");
            return 1;
        }

        return exit;
    }

    private static int RunDiff(string[] args)
    {
        var positional = new List<string>();
        string? htmlPath = null;
        string? jsonPath = null;
        bool noColorFlag = false;
        bool openHtml = false;

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--html" or "-o" when i + 1 < args.Length:
                    htmlPath = args[++i];
                    break;
                case "--json" or "-j" when i + 1 < args.Length:
                    jsonPath = args[++i];
                    break;
                case "--no-color":
                    noColorFlag = true;
                    break;
                case "--open":
                    openHtml = true;
                    break;
                default:
                    if (!args[i].StartsWith('-'))
                        positional.Add(args[i]);
                    break;
            }
        }

        if (positional.Count < 2)
        {
            Console.Error.WriteLine("Usage: winperf-audit diff <before.json> <after.json> [--html diff.html] [--json diff.json]");
            return 64;
        }

        var before = RuleEngine.Evaluate(
            JsonSerializer.Deserialize(File.ReadAllText(positional[0]), AuditJsonContext.Default.AuditSnapshot)
            ?? throw new InvalidOperationException($"Failed to parse {positional[0]}"));
        var after = RuleEngine.Evaluate(
            JsonSerializer.Deserialize(File.ReadAllText(positional[1]), AuditJsonContext.Default.AuditSnapshot)
            ?? throw new InvalidOperationException($"Failed to parse {positional[1]}"));

        if (jsonPath is not null && (SamePath(jsonPath, positional[0]) || SamePath(jsonPath, positional[1])))
        {
            Console.Error.WriteLine("Diff JSON output path must not replace an input snapshot.");
            return 64;
        }
        if (htmlPath is not null && (SamePath(htmlPath, positional[0]) || SamePath(htmlPath, positional[1])))
        {
            Console.Error.WriteLine("Diff HTML output path must not replace an input snapshot.");
            return 64;
        }
        if (jsonPath is not null && htmlPath is not null && SamePath(jsonPath, htmlPath))
        {
            Console.Error.WriteLine("JSON and HTML output paths must be distinct.");
            return 64;
        }

        var diff = SnapshotDiffer.Compare(before, after, Path.GetFileName(positional[0]), Path.GetFileName(positional[1]));
        using (var ansi = ConsoleAnsiScope.Acquire(noColorFlag))
            ConsoleRenderer.RenderDiff(diff, Console.Out, useColor: ansi.UseColor);

        if (jsonPath is not null)
            WriteAllTextAtomic(jsonPath, JsonSerializer.Serialize(diff, AuditJsonContext.Default.SnapshotDiff));
        if (htmlPath is not null)
            WriteAllTextAtomic(htmlPath, HtmlReportGenerator.GenerateDiffHtml(diff));

        using (var ansi = ConsoleAnsiScope.Acquire(noColorFlag))
        {
            bool useHyperlinks = ConsoleHyperlink.ShouldUseHyperlinksFromEnvironment(ansi.UseColor);
            if (jsonPath is not null)
                WriteSavedPath("Saved JSON diff :", jsonPath, useHyperlinks);
            if (htmlPath is not null)
                WriteSavedPath("Saved HTML diff :", htmlPath, useHyperlinks);
        }

        TryOpenHtmlReport(openHtml, htmlPath);

        if (!diff.EtwComparisonComplete)
            Console.Error.WriteLine("ETW session comparison skipped because enumeration failed on one or both snapshots.");
        if (!diff.PagingComparisonComplete)
            Console.Error.WriteLine("Paging comparison skipped because configuration or live commit metrics were unavailable on one or both snapshots.");
        if (!diff.ProcessObserverComparisonComplete)
            Console.Error.WriteLine("Process observer comparison skipped because PROC-* reporting scope differs between snapshots (legacy capture vs current policy, or different launcher exclusion).");

        bool blockingFindings = diff.IntroducedFindings
            .Concat(diff.WorsenedFindings)
            .Concat(diff.ConfirmedAfterOnlyFindings)
            .Any(f => f.Severity >= Severity.High);

        return !diff.EtwComparisonComplete
            || !diff.PagingComparisonComplete
            || !diff.ProcessObserverComparisonComplete
            || blockingFindings
            ? 1
            : 0;
    }

    private static int RunRender(string[] args)
    {
        if (args.Length < 1)
        {
            Console.Error.WriteLine("Usage: winperf-audit render <snapshot.json> [--html out.html]");
            return 64;
        }

        string input = args[0];
        string htmlOut = Path.ChangeExtension(input, ".html");
        bool noColorFlag = false;
        bool openHtml = false;
        for (int i = 1; i < args.Length; i++)
        {
            if (args[i] is "--html" or "-o" && i + 1 < args.Length)
                htmlOut = args[++i];
            else if (args[i] is "--no-color")
                noColorFlag = true;
            else if (args[i] is "--open")
                openHtml = true;
        }

        if (SamePath(htmlOut, input))
        {
            Console.Error.WriteLine("HTML output path must not replace the input snapshot.");
            return 64;
        }

        var snap = JsonSerializer.Deserialize(File.ReadAllText(input), AuditJsonContext.Default.AuditSnapshot)
            ?? throw new InvalidOperationException($"Failed to parse {input}");
        var warnings = snap.CollectionWarnings.ToList();
        warnings.Add($"Rendered from an imported snapshot of '{snap.System.MachineName}'. Confirm remediation targets that host before running commands.");
        var reEvaluated = RuleEngine.Evaluate(snap with { CollectionWarnings = warnings });
        WriteAllTextAtomic(htmlOut, HtmlReportGenerator.GenerateAuditHtml(reEvaluated));
        using (var ansi = ConsoleAnsiScope.Acquire(noColorFlag))
        {
            bool useHyperlinks = ConsoleHyperlink.ShouldUseHyperlinksFromEnvironment(ansi.UseColor);
            WriteSavedPath("Rendered HTML report:", htmlOut, useHyperlinks);
        }

        TryOpenHtmlReport(openHtml, htmlOut);
        return 0;
    }

    private static void WriteSavedPath(string label, string path, bool useHyperlinks)
    {
        string full = Path.GetFullPath(path);
        Console.WriteLine($"{label} {ConsoleHyperlink.FormatFilePath(full, useHyperlinks)}");
    }

    private static void TryOpenHtmlReport(bool openHtml, string? htmlPath)
    {
        if (!openHtml)
            return;

        if (string.IsNullOrWhiteSpace(htmlPath))
        {
            Console.Error.WriteLine("No HTML report was generated, so --open has nothing to launch. Omit --no-html, or pass --html for diff.");
            return;
        }

        try
        {
            using Process? launched = Process.Start(new ProcessStartInfo(Path.GetFullPath(htmlPath)) { UseShellExecute = true });
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or PlatformNotSupportedException or IOException)
        {
            Console.Error.WriteLine($"Could not open the HTML report in the default browser: {ex.Message}");
        }
    }

    private static string SanitizeFileToken(string value)
    {
        char[] invalid = Path.GetInvalidFileNameChars();
        var chars = value.Select(c => Array.IndexOf(invalid, c) >= 0 ? '_' : c).ToArray();
        string sanitized = new string(chars).Trim().TrimEnd('.');
        return string.IsNullOrWhiteSpace(sanitized) ? "host" : sanitized;
    }

    /// <summary>
    /// Caps the hostname fragment in default output names so atomic write temp paths stay within the 255-character limit.
    /// </summary>
    internal static string LimitDefaultFilenameHostToken(string sanitizedHostToken)
    {
        const int maxComponent = 255;
        const int guidSuffixLen = 1 + 32 + 4; // .{N}.tmp
        const string prefix = "winperf-audit_";
        const int timestampLen = 18; // yyyyMMdd_HHmmssfff
        const int jsonSuffixLen = 5; // .json
        int pidLen = Environment.ProcessId.ToString().Length;
        int fixedLen = prefix.Length + 1 + timestampLen + 1 + pidLen + jsonSuffixLen + guidSuffixLen;
        int maxToken = maxComponent - fixedLen;
        if (maxToken < 1)
            maxToken = 1;
        if (sanitizedHostToken.Length <= maxToken)
            return sanitizedHostToken;
        return sanitizedHostToken[..maxToken].TrimEnd('.');
    }

    private static bool SamePath(string left, string right)
    {
        try
        {
            return string.Equals(Path.GetFullPath(left), Path.GetFullPath(right), StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return string.Equals(left, right, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static void WriteAllTextAtomic(string path, string contents)
    {
        string full = Path.GetFullPath(path);
        string? directory = Path.GetDirectoryName(full);
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);

        string temp = full + "." + Guid.NewGuid().ToString("N") + ".tmp";
        File.WriteAllText(temp, contents);
        File.Move(temp, full, overwrite: true);
    }

    [SupportedOSPlatform("windows")]
    private static bool CheckElevated()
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

    private static int UnknownCommand(string cmd)
    {
        Console.Error.WriteLine($"Unknown command '{cmd}'.");
        PrintUsage();
        return 64;
    }

    private static void PrintUsage()
    {
        Console.WriteLine($"""
WinPerfAudit v{ToolVersion} — Deterministic Windows Performance & Idle Overhead Triage

Usage:
  winperf-audit audit [options]
  winperf-audit diff <before.json> <after.json> [--html diff.html] [--json diff.json] [--open]
  winperf-audit render <snapshot.json> [--html report.html] [--open]

Audit Options:
  -d, --duration <sec>   Sampling window in seconds (2..60, default: 5)
  --verify-boost         Run 2s/class pinned core load test to verify CPU boost vs CPPC idle artifacts
  -j, --json <path>      Output path for JSON snapshot (default: winperf-audit_<host>_<ts>.json)
  -o, --html <path>      Output path for self-contained HTML report
  --no-html              Skip generating HTML report
  --no-color             Disable ANSI color output
  --open                 Open the generated HTML report in the default browser

Exit Codes:
  0  Clean / Info / Low / Medium only
  1  High finding, inconclusive pagefile in audit, High regression in diff, or incomplete ETW/paging/process-observer comparison in diff
  2  At least one Critical severity finding
""");
    }
}
