# WinPerfAudit (`winperf-audit`)

A deterministic, zero-LLM Windows performance and idle-overhead triage CLI. Runs a ~6-second read-only audit, scores system health, flags concrete root causes with copy-pasteable remediation commands, exports a portable JSON snapshot + self-contained single-file HTML report, and supports before/after snapshot diffing.

## What It Detects

- **Driver Verifier & kernel debug traps (`DV-001`):** Active or pending `VerifyDrivers` / `VerifyDriverLevel`, full flag bitmask decoding (`Force IRQL Checking`, `Special Pool`, `Kernel Synchronization Delay Fuzzing`, `Power Framework Delay Fuzzing`, `Force Pending I/O`, etc.), trim counts, and `Vi*` kernel pool overhead.
- **Runaway & over-subscribed ETW sessions (`ETW-SES-<session>`, `ETW-003`):** Measures live `BuffersWritten` deltas (KB/s at idle) across all active ETW sessions via `QueryAllTracesW` and audits provider subscriptions via `EnumerateTraceGuidsEx` + `TdhEnumerateProviders` — catching verbose/all-keywords subscriptions on high-volume kernel providers such as `Microsoft-Windows-Win32k`, `Dwm-Core`, `DxgKrnl`, and `NT Kernel Logger`.
- **Memory, pagefile & OOM history (`MEM-001`..`MEM-004`):** Disabled pagefile detection, commit/RAM pressure, idle page-fault & transition-fault storms, plus 7-day Event Log scans for `Resource-Exhaustion-Detector` (Event ID `2004`) and `0xc00001ad` commit-exhaustion crashes.
- **Idle CPU, kernel/DPC overhead & busy-idle processes (`CPU-001`, `CPU-002`, `PROC-IO-*`, `PROC-CPU-*`):** PDH idle counters plus per-process live CPU and `ioOtherOps/sec` (IOCTLs / control I/O polling) deltas.
- **Hybrid-core boost verification (`--verify-boost`):** Pinned 2-second spin test per CPU efficiency class (P-core / E-core / LP E-core) to distinguish real thermal/power throttling from benign idle ACPI CPPC `% Performance Limit` / Event `37` reporting artifacts.
- **Kernel pool, minifilters & storage latency (`STOR-001`, `SYS-001`):** Top Non-Paged/Paged pool tags (`EtwB`, `ViIn`, `FMfn`, etc.), registered filesystem minifilters, small-file `create-close` latency micro-probe, and pending file renames.

## Install

### Standalone NativeAOT Executable (No .NET Required)

Download `winperf-audit-win-x64.exe` or `winperf-audit-win-arm64.exe` from [GitHub Releases](https://github.com/nefarius/WinPerfAudit/releases).

### .NET Global Tool / `dnx` (.NET 10+)

```powershell
# Install globally
dotnet tool install --global Nefarius.Utilities.WinPerfAudit

# Or run one-shot without installing (.NET 10+)
dnx Nefarius.Utilities.WinPerfAudit audit
```

## Usage

Run in an **elevated** terminal for full ETW session and live Driver Verifier coverage:

```powershell
# Standard 5-second idle audit (outputs console summary + .json + standalone .html)
winperf-audit audit

# Longer window + active per-core-class CPU boost verification
winperf-audit audit --duration 10 --verify-boost

# Compare before/after snapshots (e.g., pre-fix vs post-fix, or QA regression check)
winperf-audit diff before.json after.json --html diff.html

# Re-render a standalone HTML report from any saved JSON snapshot
winperf-audit render snapshot.json --html report.html
```

After upgrading the tool, **re-capture a baseline** if you rely on diff for per-process (`PROC-*`) findings. Older JSON snapshots lack `observerExclusionPolicy`; pairing them with a current capture makes process comparison incomplete (warned in output, exit code `1`) so launcher-exclusion changes are not mistaken for remediation. ETW, memory, and idle CPU metrics still diff normally.

### Exit Codes

| Code | Meaning |
|---:|---|
| `0` | Clean / Info / Low / Medium findings only |
| `1` | At least one High severity finding, inconclusive pagefile state in `audit` (empty paging config without live commit metrics), a High regression in `diff`, or an incomplete ETW, paging, or process-observer (PROC-*) scope comparison in `diff` (for example a pre-v1.0.2 baseline paired with a snapshot that records launcher exclusion policy) |
| `2` | At least one Critical severity finding |

## Building from Source

```bash
# Run unit tests (Linux, macOS, or Windows)
dotnet test tests/WinPerfAudit.Tests/WinPerfAudit.Tests.csproj -c Release

# Pack the .NET tool (.nupkg)
dotnet pack src/WinPerfAudit/WinPerfAudit.csproj -c Release -o artifacts/nupkg

# Publish single-file NativeAOT Windows executable (run on Windows)
dotnet publish src/WinPerfAudit/WinPerfAudit.csproj -c Release -r win-x64 -p:PublishAot=true -o artifacts/win-x64
```
