using System.Diagnostics;
using WinPerfAudit.Core.Models;

namespace WinPerfAudit.Windows.Probes;

internal static class StorageLatencyProbe
{
    public static StorageAuditData Collect(List<string> warnings, int iterations = 64)
    {
        string probeDir = Path.Combine(Path.GetTempPath(), $"winperf-audit-{Guid.NewGuid():N}");
        var samplesMs = new List<double>(iterations);
        var payload = new byte[4096];
        Random.Shared.NextBytes(payload);

        try
        {
            Directory.CreateDirectory(probeDir);
            var sw = new Stopwatch();

            for (int i = 0; i < iterations; i++)
            {
                string filePath = Path.Combine(probeDir, $"probe_{i:D3}.tmp");
                sw.Restart();
                using (var fs = new FileStream(filePath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.None))
                {
                    fs.Write(payload, 0, payload.Length);
                    fs.Flush(flushToDisk: false);
                }
                sw.Stop();
                samplesMs.Add(sw.Elapsed.TotalMilliseconds);
                try { File.Delete(filePath); } catch { }
            }
        }
        catch (Exception ex)
        {
            warnings.Add($"Storage latency micro-probe failed: {ex.Message}");
        }
        finally
        {
            try { if (Directory.Exists(probeDir)) Directory.Delete(probeDir, recursive: true); } catch { }
        }

        if (samplesMs.Count == 0)
            return new StorageAuditData { ProbePath = probeDir };

        samplesMs.Sort();
        double avg = samplesMs.Average();
        double p50 = Percentile(samplesMs, 0.50);
        double p95 = Percentile(samplesMs, 0.95);

        return new StorageAuditData
        {
            FileCreateCloseAvgMs = Math.Round(avg, 3),
            FileCreateCloseP50Ms = Math.Round(p50, 3),
            FileCreateCloseP95Ms = Math.Round(p95, 3),
            FileProbeIterations = samplesMs.Count,
            ProbePath = Path.GetTempPath()
        };
    }

    private static double Percentile(List<double> sorted, double p)
    {
        int idx = (int)Math.Clamp(Math.Ceiling(p * sorted.Count) - 1, 0, sorted.Count - 1);
        return sorted[idx];
    }
}
