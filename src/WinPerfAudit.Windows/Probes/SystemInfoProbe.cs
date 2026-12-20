using System.Net;
using System.Runtime.Versioning;
using Microsoft.Win32;
using WinPerfAudit.Core.Models;
using WinPerfAudit.Windows.Native;

namespace WinPerfAudit.Windows.Probes;

[SupportedOSPlatform("windows")]
internal static class SystemInfoProbe
{
    public static SystemInfoData Collect(List<string> warnings)
    {
        double uptimeSec = Kernel32.GetTickCount64() / 1000.0;
        var lastBoot = DateTimeOffset.UtcNow.AddSeconds(-uptimeSec);

        string osProduct = ReadRegString(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName") ?? Environment.OSVersion.VersionString;
        string displayVer = ReadRegString(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion") ?? "";
        string currentBuild = ReadRegString(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber") ?? "";
        int? ubr = ReadRegInt(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR");

        if (int.TryParse(currentBuild, out int buildNum) && buildNum >= 22000 && osProduct.Contains("Windows 10", StringComparison.OrdinalIgnoreCase))
            osProduct = osProduct.Replace("Windows 10", "Windows 11", StringComparison.OrdinalIgnoreCase);

        string fullBuild = ubr.HasValue ? $"{currentBuild}.{ubr.Value}" : currentBuild;
        string manufacturer = ReadRegString(Registry.LocalMachine, @"HARDWARE\DESCRIPTION\System\BIOS", "SystemManufacturer") ?? "";
        string model = ReadRegString(Registry.LocalMachine, @"HARDWARE\DESCRIPTION\System\BIOS", "SystemProductName") ?? "";
        string bios = ReadRegString(Registry.LocalMachine, @"HARDWARE\DESCRIPTION\System\BIOS", "BIOSVersion") ?? "";
        string cpuName = (ReadRegString(Registry.LocalMachine, @"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString") ?? "").Trim();

        bool? secureBoot = ReadRegInt(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled") is int sb ? sb != 0 : null;
        bool? vbs = ReadRegInt(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Control\DeviceGuard", "EnableVirtualizationBasedSecurity") is int v ? v != 0 : null;
        bool? hvci = ReadRegInt(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled") is int h ? h != 0 : null;

        string activeSchemeGuid = ReadRegString(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes", "ActivePowerScheme") ?? "";
        string activeSchemeName = ResolvePowerSchemeName(activeSchemeGuid);

        int pendingRenames = 0;
        try
        {
            using var smKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager");
            if (smKey?.GetValue("PendingFileRenameOperations") is string[] arr)
                pendingRenames = arr.Count(x => !string.IsNullOrWhiteSpace(x)) / 2;
        }
        catch (Exception ex)
        {
            warnings.Add($"Failed reading PendingFileRenameOperations: {ex.Message}");
        }

        bool rebootPending =
            RegistryKeyExists(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") ||
            RegistryKeyExists(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired");

        return new SystemInfoData
        {
            MachineName = ResolveMachineName(),
            OsProductName = string.IsNullOrWhiteSpace(displayVer) ? osProduct : $"{osProduct} {displayVer}",
            OsVersion = Environment.OSVersion.Version.ToString(),
            OsBuild = fullBuild,
            Manufacturer = manufacturer,
            Model = model,
            BiosVersion = bios,
            CpuName = cpuName,
            LogicalProcessorCount = Environment.ProcessorCount,
            UptimeSeconds = Math.Round(uptimeSec, 1),
            LastBootUtc = lastBoot,
            SecureBootEnabled = secureBoot,
            VbsEnabled = vbs,
            HvciEnabled = hvci,
            ActivePowerScheme = string.IsNullOrWhiteSpace(activeSchemeName) ? activeSchemeGuid : $"{activeSchemeName} ({activeSchemeGuid})",
            PendingFileRenameCount = pendingRenames,
            RebootPending = rebootPending
        };
    }

    private static string ResolveMachineName()
    {
        try
        {
            string host = Dns.GetHostName();
            if (!string.IsNullOrWhiteSpace(host))
                return host.Trim().TrimEnd('.');
        }
        catch
        {
            // DNS hostname lookup can fail on isolated hosts; NetBIOS name is the fallback.
        }

        return Environment.MachineName;
    }

    private static string ResolvePowerSchemeName(string guid)
    {
        if (string.IsNullOrWhiteSpace(guid))
            return "";
        return guid.ToLowerInvariant() switch
        {
            "381b4222-f694-41f0-9685-ff5bb260df2e" => "Balanced",
            "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c" => "High performance",
            "a1841308-3541-4fab-bc81-f71556f20b4a" => "Power saver",
            "e9a42b02-d5df-448d-aa00-03f14749eb61" => "Ultimate Performance",
            _ => ReadRegString(Registry.LocalMachine, $@"SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes\{guid}", "FriendlyName") ?? ""
        };
    }

    private static string? ReadRegString(RegistryKey root, string path, string name)
    {
        try
        {
            using var k = root.OpenSubKey(path);
            return k?.GetValue(name)?.ToString();
        }
        catch
        {
            return null;
        }
    }

    private static int? ReadRegInt(RegistryKey root, string path, string name)
    {
        try
        {
            using var k = root.OpenSubKey(path);
            return k?.GetValue(name) is int i ? i : null;
        }
        catch
        {
            return null;
        }
    }

    private static bool RegistryKeyExists(RegistryKey root, string path)
    {
        try
        {
            using var k = root.OpenSubKey(path);
            return k is not null;
        }
        catch
        {
            return false;
        }
    }
}
