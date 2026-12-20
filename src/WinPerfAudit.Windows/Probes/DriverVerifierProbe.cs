using System.Diagnostics;
using System.Globalization;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using WinPerfAudit.Core.Analysis;
using WinPerfAudit.Core.Models;

namespace WinPerfAudit.Windows.Probes;

[SupportedOSPlatform("windows")]
internal static partial class DriverVerifierProbe
{
    public static DriverVerifierData Collect(bool isElevated, List<string> warnings)
    {
        uint regFlags = 0;
        var regDrivers = new List<string>();

        try
        {
            using var mmKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management");
            if (mmKey is not null)
            {
                if (mmKey.GetValue("VerifyDriverLevel") is int lvl)
                    regFlags = unchecked((uint)lvl);

                if (mmKey.GetValue("VerifyDrivers") is string drvStr && !string.IsNullOrWhiteSpace(drvStr))
                {
                    regDrivers.AddRange(drvStr.Split([' ', ',', ';', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                }
            }
        }
        catch (Exception ex)
        {
            warnings.Add($"Could not inspect Driver Verifier registry keys: {ex.Message}");
        }

        bool regConfigured = regFlags != 0 || regDrivers.Count > 0;
        bool isActive = false;
        uint liveFlags = 0;
        long? trimCount = null;
        var liveDrivers = new List<string>();
        string? rawNote = null;

        if (isElevated)
        {
            try
            {
                var queryOut = RunVerifier("/query");
                if (!string.IsNullOrWhiteSpace(queryOut))
                {
                    if (queryOut.Contains("No drivers are currently verified", StringComparison.OrdinalIgnoreCase))
                    {
                        isActive = false;
                        rawNote = "No drivers are currently verified.";
                    }
                    else
                    {
                        var flagsMatch = HexFlagsRegex().Match(queryOut);
                        if (flagsMatch.Success && uint.TryParse(flagsMatch.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out uint parsedFlags))
                        {
                            liveFlags = parsedFlags;
                            isActive = parsedFlags != 0;
                        }

                        var trimMatch = TrimCountRegex().Match(queryOut);
                        if (trimMatch.Success)
                        {
                            var rawTrim = !string.IsNullOrEmpty(trimMatch.Groups[1].Value)
                                ? trimMatch.Groups[1].Value
                                : trimMatch.Groups[2].Value;
                            if (long.TryParse(rawTrim, out long trims))
                                trimCount = trims;
                        }

                        foreach (Match m in VerifiedDriverNameRegex().Matches(queryOut))
                        {
                            var name = m.Groups[1].Value.Trim();
                            if (!string.IsNullOrWhiteSpace(name))
                                liveDrivers.Add(name);
                        }

                        if (liveDrivers.Count > 0)
                            isActive = true;
                    }
                }
            }
            catch (Exception ex)
            {
                warnings.Add($"verifier /query failed: {ex.Message}");
            }
        }
        else
        {
            warnings.Add("Not elevated: live Driver Verifier status (verifier /query) skipped. Registry settings are reported as pending, not as confirmed kernel overhead.");
        }

        var mergedDrivers = liveDrivers.Count > 0 ? liveDrivers : regDrivers;
        uint effectiveFlags = liveFlags != 0 ? liveFlags : regFlags;

        return new DriverVerifierData
        {
            IsActive = isActive,
            RegistryConfigured = regConfigured,
            RegistryFlags = regFlags,
            LiveFlags = liveFlags,
            VerifiedDrivers = mergedDrivers.Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            DecodedFlags = VerifierFlagDecoder.Decode(effectiveFlags),
            TrimCount = trimCount,
            RawStatusNote = rawNote
        };
    }

    private static string RunVerifier(string args)
    {
        var psi = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "verifier.exe"),
            Arguments = args,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        using var proc = Process.Start(psi);
        if (proc is null)
            return "";

        var stdoutTask = proc.StandardOutput.ReadToEndAsync();
        var stderrTask = proc.StandardError.ReadToEndAsync();
        if (!proc.WaitForExit(5000))
        {
            try { proc.Kill(entireProcessTree: true); } catch { /* best effort */ }
            throw new TimeoutException("verifier.exe did not exit within 5 seconds.");
        }

        if (!Task.WaitAll([stdoutTask, stderrTask], 2000))
            throw new TimeoutException("verifier.exe output drain timed out.");

        if (proc.ExitCode != 0)
        {
            string stderr = stderrTask.Result.Trim();
            throw new InvalidOperationException(
                $"verifier.exe exited with code {proc.ExitCode}" + (stderr.Length > 0 ? $": {stderr}" : "."));
        }

        return stdoutTask.Result;
    }

    [GeneratedRegex(@"Verifier Flags:\s*0x([0-9A-Fa-f]+)", RegexOptions.IgnoreCase)]
    private static partial Regex HexFlagsRegex();

    [GeneratedRegex(@"Trimmed\s+Pages[^:]*:\s*(\d+)|Force\s+IRQL[^:]*Trims[^:]*:\s*(\d+)", RegexOptions.IgnoreCase)]
    private static partial Regex TrimCountRegex();

    [GeneratedRegex(@"^\s*Name:\s*([A-Za-z0-9_.\-]+\.sys)\b", RegexOptions.Multiline | RegexOptions.IgnoreCase)]
    private static partial Regex VerifiedDriverNameRegex();
}
