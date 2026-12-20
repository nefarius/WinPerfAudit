using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32;
using WinPerfAudit.Core.Analysis;
using WinPerfAudit.Core.Models;
using WinPerfAudit.Windows.Native;

namespace WinPerfAudit.Windows.Probes;

[SupportedOSPlatform("windows")]
internal static class KernelPoolProbe
{
    public static unsafe KernelPoolData Collect(List<string> warnings)
    {
        var tags = new List<PoolTagUsage>();
        double totalNonPagedMiB = 0;
        double totalPagedMiB = 0;

        try
        {
            uint bufSize = 1024 * 1024; // 1 MiB initial
            IntPtr buf = Marshal.AllocHGlobal((int)bufSize);
            try
            {
                int status = NtDll.NtQuerySystemInformation(NtDll.SystemPoolTagInformation, buf, bufSize, out uint needed);
                if (status == NtDll.STATUS_INFO_LENGTH_MISMATCH && needed > bufSize)
                {
                    uint newSize = needed + 65536;
                    IntPtr bigger = Marshal.AllocHGlobal((int)newSize);
                    Marshal.FreeHGlobal(buf);
                    buf = bigger;
                    bufSize = newSize;
                    status = NtDll.NtQuerySystemInformation(NtDll.SystemPoolTagInformation, buf, bufSize, out _);
                }

                if (status == 0)
                {
                    uint count = (uint)Marshal.ReadInt32(buf);
                    // On x64, SYSTEM_POOLTAG_INFORMATION has 4 bytes Count + 4 bytes padding before SYSTEM_POOLTAG[0]
                    int entryOffset = IntPtr.Size;
                    int entrySize = sizeof(NtDll.SYSTEM_POOLTAG);

                    for (uint i = 0; i < count; i++)
                    {
                        long itemEnd = entryOffset + (long)(i + 1) * entrySize;
                        if (itemEnd > bufSize)
                            break;
                        var ptr = (NtDll.SYSTEM_POOLTAG*)(buf + entryOffset + (int)(i * entrySize));
                        byte* rawTag = ptr->Tag;
                        var chars = new char[4];
                        for (int c = 0; c < 4; c++)
                            chars[c] = rawTag[c] is >= 32 and <= 126 ? (char)rawTag[c] : ' ';
                        string tagStr = new string(chars).TrimEnd();

                        double npMiB = (double)ptr->NonPagedUsed / (1024.0 * 1024.0);
                        double pMiB = (double)ptr->PagedUsed / (1024.0 * 1024.0);
                        totalNonPagedMiB += npMiB;
                        totalPagedMiB += pMiB;

                        if (npMiB >= 1.0 || pMiB >= 1.0)
                        {
                            tags.Add(new PoolTagUsage(
                                tagStr,
                                Math.Round(npMiB, 2),
                                Math.Round(pMiB, 2),
                                ptr->NonPagedAllocs,
                                ptr->PagedAllocs,
                                KnownCatalog.ResolvePoolTagOwner(tagStr)));
                        }
                    }
                }
                else
                {
                    warnings.Add($"NtQuerySystemInformation(SystemPoolTagInformation) returned 0x{status:X8}");
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }
        catch (Exception ex)
        {
            warnings.Add($"Kernel pool tag enumeration failed: {ex.Message}");
        }

        var minifilters = EnumerateMinifilters(warnings);

        return new KernelPoolData
        {
            TotalNonPagedPoolMiB = Math.Round(totalNonPagedMiB, 1),
            TotalPagedPoolMiB = Math.Round(totalPagedMiB, 1),
            TopNonPagedTags = tags.OrderByDescending(t => t.NonPagedMiB).Take(15).ToList(),
            TopPagedTags = tags.OrderByDescending(t => t.PagedMiB).Take(15).ToList(),
            MinifilterCount = minifilters.Count,
            Minifilters = minifilters
        };
    }

    private static List<MinifilterInfo> EnumerateMinifilters(List<string> warnings)
    {
        var list = new List<MinifilterInfo>();
        try
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (services is null)
                return list;

            foreach (var svcName in services.GetSubKeyNames())
            {
                try
                {
                    using var svc = services.OpenSubKey(svcName);
                    if (svc is null)
                        continue;

                    using var parameterInstances = svc.OpenSubKey(@"Parameters\Instances");
                    string? altitude = ReadFirstAltitude(parameterInstances);
                    if (string.IsNullOrWhiteSpace(altitude))
                    {
                        using var legacyInstances = svc.OpenSubKey("Instances");
                        altitude = ReadFirstAltitude(legacyInstances);
                    }

                    if (!string.IsNullOrWhiteSpace(altitude))
                    {
                        string? group = svc?.GetValue("Group")?.ToString();
                        list.Add(new MinifilterInfo(svcName, altitude, group));
                    }
                }
                catch
                {
                    // Skip unreadable service subkeys
                }
            }
        }
        catch (Exception ex)
        {
            warnings.Add($"Minifilter enumeration failed: {ex.Message}");
        }

        return list.OrderByDescending(m => double.TryParse(m.Altitude, out var a) ? a : 0).ToList();
    }

    private static string? ReadFirstAltitude(RegistryKey? instances)
    {
        if (instances is null)
            return null;

        foreach (var instName in instances.GetSubKeyNames())
        {
            using var inst = instances.OpenSubKey(instName);
            string? altitude = inst?.GetValue("Altitude")?.ToString();
            if (!string.IsNullOrWhiteSpace(altitude))
                return altitude;
        }

        return null;
    }
}
