using WinPerfAudit.Core.Models;

namespace WinPerfAudit.Core.Analysis;

public static class VerifierFlagDecoder
{
    private static readonly (uint Mask, string Name, string Impact, string Description)[] KnownFlags =
    [
        (0x00000001u, "Special Pool", "High", "Allocates separate guarded memory pages per driver pool allocation, increasing RAM and page table pressure."),
        (0x00000002u, "Force IRQL Checking", "Severe", "Aggressively trims pageable kernel/user memory on every IRQL raise to DISPATCH_LEVEL, causing massive page-fault storms."),
        (0x00000004u, "Low Resources Simulation", "Severe", "Randomly fails driver memory/resource allocations to test error handling."),
        (0x00000008u, "Pool Tracking", "Moderate", "Tracks all kernel pool allocations per driver to detect leaks on unload."),
        (0x00000010u, "I/O Verification", "High", "Validates every IRP allocated and passed through verified driver stacks."),
        (0x00000020u, "Deadlock Detection", "High", "Monitors spinlock/mutex/fast-mutex lock acquisition graphs in real time."),
        (0x00000040u, "Enhanced I/O Verification", "High", "Adds extra IRP validation checks on I/O paths."),
        (0x00000080u, "DMA Verification", "Moderate", "Validates DMA map registers and buffer alignments."),
        (0x00000100u, "Security Checks", "Moderate", "Checks common security pitfalls in driver routines."),
        (0x00000200u, "Force Pending I/O Requests", "Severe", "Forces asynchronous STATUS_PENDING completions and delays on I/O paths."),
        (0x00000400u, "IRP Logging", "High", "Logs IRP history in kernel memory for every verified device."),
        (0x00000800u, "Miscellaneous Checks", "Moderate", "Checks common driver bugs such as freeing active resources."),
        (0x00020000u, "DDI Compliance Checking", "High", "Validates WDM/WDF DDI call contracts."),
        (0x00080000u, "Systematic Low Resources Simulation", "Severe", "Systematically injects allocation failures into verified drivers."),
        (0x00100000u, "DDI Compliance Checking (Extra)", "High", "Extended DDI state-machine verification."),
        (0x00200000u, "NDIS/WIFI Verification", "High", "Enforces NDIS/Wi-Fi driver contract checks on networking stack."),
        (0x00800000u, "Kernel Synchronization Delay Fuzzing", "Severe", "Injects random kernel thread/lock scheduling delays to expose race conditions."),
        (0x01000000u, "VM Switch Verification", "Moderate", "Verifies Hyper-V virtual switch filter drivers."),
        (0x02000000u, "Power Framework Delay Fuzzing", "Severe", "Injects artificial delays into PoFx / power transition callbacks.")
    ];

    public static IReadOnlyList<DecodedVerifierFlag> Decode(uint flags)
    {
        if (flags == 0)
            return [];

        var list = new List<DecodedVerifierFlag>();
        foreach (var (mask, name, impact, desc) in KnownFlags)
        {
            if ((flags & mask) != 0)
                list.Add(new DecodedVerifierFlag(mask, name, impact, desc));
        }

        return list;
    }

    public static bool HasSevereOverheadFlags(uint flags)
    {
        const uint severeMask =
            0x00000001u | // Special Pool
            0x00000002u | // Force IRQL Checking
            0x00000004u | // Low Resources Simulation
            0x00000200u | // Force Pending I/O
            0x00080000u | // Systematic Low Resources
            0x00800000u | // Kernel Sync Delay Fuzzing
            0x02000000u;  // Power Framework Delay Fuzzing

        return (flags & severeMask) != 0;
    }
}
