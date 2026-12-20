namespace WinPerfAudit.Core.Analysis;

public static class KnownCatalog
{
    public static readonly Guid Win32kProvider = new("8C416C79-D49B-4F01-A467-E56D3AA8234C");
    public static readonly Guid DwmCoreProvider = new("9E9BBA3C-2E38-40CB-99F4-9E8281425164");
    public static readonly Guid KernelPowerProvider = new("331C3B3A-2005-44C2-AC5E-77220C37D6B4");
    public static readonly Guid KernelProcessProvider = new("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716");
    public static readonly Guid KernelMemoryProvider = new("D1D93EF7-E1F2-4F45-9943-03D245FE6C00");
    public static readonly Guid DxgKrnlProvider = new("802EC45A-1E99-4B83-9920-87C98277BA9D");
    public static readonly Guid NtKernelTraceProvider = new("9E814AAD-3204-11D2-9A82-006008A86939");

    private static readonly Dictionary<Guid, string> ProviderNames = new()
    {
        [Win32kProvider] = "Microsoft-Windows-Win32k",
        [DwmCoreProvider] = "Microsoft-Windows-Dwm-Core",
        [KernelPowerProvider] = "Microsoft-Windows-Kernel-Power",
        [KernelProcessProvider] = "Microsoft-Windows-Kernel-Process",
        [KernelMemoryProvider] = "Microsoft-Windows-Kernel-Memory",
        [DxgKrnlProvider] = "Microsoft-Windows-DxgKrnl",
        [NtKernelTraceProvider] = "Windows Kernel Trace",
        [new Guid("CA11C036-0102-4A2D-A6AD-F03CFED5D3C9")] = "Microsoft-Windows-DXGI",
        [new Guid("783ACA0A-790E-4D7F-8451-AA850511C6B9")] = "Microsoft-Windows-D3D9",
        [new Guid("EDD08927-9CC4-4E65-B970-C2560FB5C289")] = "Microsoft-Windows-Kernel-File",
        [new Guid("7DD42A49-5329-4832-8DFD-43D979153A88")] = "Microsoft-Windows-Kernel-Network",
        [new Guid("C7BDE69A-E1E0-4177-B6EF-283AD1525271")] = "Microsoft-Windows-Kernel-Disk"
    };

    private static readonly HashSet<Guid> HighVolumeProviders =
    [
        Win32kProvider,
        DwmCoreProvider,
        KernelProcessProvider,
        KernelMemoryProvider,
        DxgKrnlProvider,
        NtKernelTraceProvider
    ];

    private static readonly Dictionary<string, string> KnownPoolTags = new(StringComparer.Ordinal)
    {
        ["EtwB"] = "ETW real-time / logger session buffers (nt!Etw)",
        ["EtwR"] = "ETW registration entries",
        ["ViIn"] = "Driver Verifier internal / IRP tracking",
        ["ViMm"] = "Driver Verifier memory tracking",
        ["ViIr"] = "Driver Verifier IRP tracking",
        ["FMfn"] = "Filter Manager file name cache (FltMgr)",
        ["FMic"] = "Filter Manager IRP control structures",
        ["MmSt"] = "Memory Manager section object prototypes",
        ["MmCa"] = "Memory Manager control areas",
        ["NtfF"] = "NTFS FCB structures",
        ["Ntff"] = "NTFS FCB data",
        ["CM16"] = "Registry Configuration Manager cells",
        ["CM31"] = "Registry Configuration Manager hives",
        ["ConT"] = "Contiguous physical memory allocations",
        ["Proc"] = "Process objects",
        ["Thre"] = "Thread objects",
        ["File"] = "File objects",
        ["Irp "] = "I/O Request Packets",
        ["ismc"] = "Intel graphics / system driver non-paged allocation"
    };

    public static readonly Dictionary<string, KnownTelemetrySession> KnownTelemetrySessions =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["intel.collector.lbr"] = new(
                "Intel Telemetry / Collector",
                ["IntelCollectorService", "IntelTelemetryAgent", "ESRV_SVC_QUEENCREEK", "USER_ESRV_SVC_QUEENCREEK"],
                [
                    "This recorder usually belongs to Intel software, not to Windows itself.",
                    "Open Intel Graphics Software or Intel Driver & Support Assistant and turn off the Intel Computing Improvement Program / telemetry option if it is listed.",
                    "If you do not use those Intel apps, uninstall Intel Computing Improvement Program or the leftover Intel telemetry component from Settings -> Apps -> Installed apps, then Restart.",
                    "Leave Windows services you do not recognize running. Only change an Intel app or service after you have confirmed it is the owner."
                ]),
            ["DCA_PMON"] = new(
                "Intel Graphics Software / PresentMon",
                ["Intel Analytics Service", "IntelCollectorService"],
                [
                    "This recorder usually belongs to Intel Graphics Software or PresentMon, not to Windows itself.",
                    "Open Intel Graphics Software and turn off performance overlays, PresentMon capture, or analytics/telemetry options if they are enabled.",
                    "If you do not use Intel Graphics Software, uninstall it from Settings -> Apps -> Installed apps, then Restart.",
                    "Leave Windows services you do not recognize running. Only change an Intel app or service after you have confirmed it is the owner."
                ]),
            ["pm2_igs"] = new(
                "Intel Graphics Software / PresentMon",
                ["IntelGraphicsSoftwareService", "PresentMonSharedService"],
                [
                    "This recorder usually belongs to Intel Graphics Software / PresentMon, not to Windows itself.",
                    "Open Intel Graphics Software and turn off the PresentMon overlay, performance capture, or similar monitoring option.",
                    "If you do not use Intel Graphics Software, uninstall it from Settings -> Apps -> Installed apps, then Restart.",
                    "Leave Windows services you do not recognize running. Only change an Intel app or service after you have confirmed it is the owner."
                ]),
            ["PMService"] = new(
                "Intel PresentMon Shared Service",
                ["PresentMonSharedService"],
                [
                    "This recorder usually belongs to Intel PresentMon, not to Windows itself.",
                    "Close PresentMon or Intel Graphics Software overlays, or uninstall PresentMon / Intel Graphics Software from Settings -> Apps -> Installed apps if you do not use them, then Restart.",
                    "Leave Windows services you do not recognize running. Only change PresentMon after you have confirmed it is the owner."
                ]),
            ["NT Kernel Logger"] = new(
                "System-wide NT Kernel Trace (often started by Intel SUR / profiling tools)",
                ["ESRV_SVC_QUEENCREEK", "USER_ESRV_SVC_QUEENCREEK"],
                [
                    "NT Kernel Logger is a Windows kernel recorder. Profiling tools, including some Intel support utilities, sometimes leave it running at idle.",
                    "Close any Intel support, graphics, or profiling app that is open. If the finding remains after Restart, uninstall leftover Intel telemetry / SUR components you do not use.",
                    "Do not disable Windows services you do not recognize. Confirm the owning app first."
                ])
        };

    private static readonly HashSet<string> BuiltInWindowsSessions = new(StringComparer.OrdinalIgnoreCase)
    {
        "EventLog-System",
        "EventLog-Application",
        "Eventlog-Security",
        "DiagLog",
        "Diagtrack-Listener",
        "WinDiag-Realtime-Session",
        "Windows-Compat-Inventory-InstallMon",
        "Circular Kernel Context Logger"
    };

    public static bool IsBuiltInWindowsSession(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
            return false;
        if (BuiltInWindowsSessions.Contains(name))
            return true;
        return name.StartsWith("Terminal-Services-LSM-ApplicationLag-", StringComparison.OrdinalIgnoreCase);
    }

    public static string ResolveProviderName(Guid id, string? fallback = null)
    {
        if (!string.IsNullOrWhiteSpace(fallback))
            return fallback;
        return ProviderNames.TryGetValue(id, out var name) ? name : id.ToString("B");
    }

    public static bool IsHighVolumeProvider(Guid id, string? name = null)
    {
        if (HighVolumeProviders.Contains(id))
            return true;
        if (string.IsNullOrWhiteSpace(name))
            return false;

        return name.Contains("Win32k", StringComparison.OrdinalIgnoreCase)
            || name.Contains("Dwm-Core", StringComparison.OrdinalIgnoreCase)
            || name.Contains("DxgKrnl", StringComparison.OrdinalIgnoreCase)
            || name.Contains("Kernel-Memory", StringComparison.OrdinalIgnoreCase)
            || name.Contains("Windows Kernel Trace", StringComparison.OrdinalIgnoreCase);
    }

    public static string? ResolvePoolTagOwner(string tag) =>
        KnownPoolTags.TryGetValue(tag, out var owner) ? owner : null;
}

public sealed record KnownTelemetrySession(
    string Vendor,
    string[] RelatedServices,
    string[] UserGuidance);
