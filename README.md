# <img src="assets/NSS-Vibe.png" height="150" align="left" />WinPerfAudit

[![Build & Pack](https://github.com/nefarius/WinPerfAudit/actions/workflows/build.yml/badge.svg)](https://github.com/nefarius/WinPerfAudit/actions/workflows/build.yml)
![Requirements](https://img.shields.io/badge/Requires-.NET%2010.0-blue.svg)
[![NuGet](https://img.shields.io/nuget/v/Nefarius.Utilities.WinPerfAudit)](https://www.nuget.org/packages/Nefarius.Utilities.WinPerfAudit/)
[![NuGet downloads](https://img.shields.io/nuget/dt/Nefarius.Utilities.WinPerfAudit)](https://www.nuget.org/packages/Nefarius.Utilities.WinPerfAudit/)
[![GitHub Release](https://img.shields.io/github/v/release/nefarius/WinPerfAudit)](https://github.com/nefarius/WinPerfAudit/releases/latest)
[![License: MIT](https://img.shields.io/github/license/nefarius/WinPerfAudit)](LICENSE)
[![Assisted by Cursor AI](https://img.shields.io/badge/Assisted%20by-Cursor%20AI-8B5CF6?style=flat)](https://cursor.com/)

Deterministic, zero-LLM Windows performance and idle-overhead triage CLI (`winperf-audit`).

<br />

> [!NOTE]
> Ahoy, traveler! 👋 This project has been "vibe-coded", meaning that the vast majority of the code has been written with the assistance of AI coding agents. I use my own work in production and value stability and security. Bear in mind, though, that the code you browse might not be an accurate reflection of my personal "style" or taste. The primary goal was to make a useful product, quickly, rather than focus on the development process itself. With that out of the way, if you find it useful, feel free to get inspired by it 😁

## About

`winperf-audit` runs a short read-only audit, scores system health, and flags concrete root causes with plain-English steps and optional copy-pasteable commands. Each run writes a portable JSON snapshot and a self-contained HTML report. `diff` compares two snapshots (before a change and after it). `render` rebuilds the HTML report from a saved snapshot. Beginner fix steps for every finding ID are in [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md).

The packaged tool is [`Nefarius.Utilities.WinPerfAudit`](https://www.nuget.org/packages/Nefarius.Utilities.WinPerfAudit/). GitHub Releases also ship standalone NativeAOT CLI executables and a click-and-run WPF GUI for less technical users. The NativeAOT CLI and the self-contained GUI run without a separate .NET runtime install. A smaller framework-dependent GUI is also published for machines that already have the .NET 10 Desktop Runtime.

## Features

- **Driver Verifier and kernel debug traps (`DV-001`):** Active or pending `VerifyDrivers` / `VerifyDriverLevel`, full flag bitmask decoding (`Force IRQL Checking`, `Special Pool`, `Kernel Synchronization Delay Fuzzing`, `Power Framework Delay Fuzzing`, `Force Pending I/O`, and the rest of the documented flags), trim counts, and `Vi*` kernel pool overhead.
- **Runaway and over-subscribed ETW sessions (`ETW-SES-<session>`, `ETW-003`):** Live `BuffersWritten` deltas (KB/s at idle) across active ETW sessions via `QueryAllTracesW`, plus provider subscriptions via `EnumerateTraceGuidsEx` and `TdhEnumerateProviders`. Catches verbose or all-keywords subscriptions on high-volume kernel providers such as `Microsoft-Windows-Win32k`, `Dwm-Core`, `DxgKrnl`, and `NT Kernel Logger`.
- **Memory, pagefile, and OOM history (`MEM-001`..`MEM-004`):** Disabled pagefile detection, commit and RAM pressure, idle page-fault and transition-fault storms, plus a 7-day Event Log scan for `Resource-Exhaustion-Detector` (Event ID `2004`) and `0xc00001ad` commit-exhaustion crashes.
- **Idle CPU, kernel and DPC overhead, and busy-idle processes (`CPU-001`, `CPU-002`, `PROC-IO-*`, `PROC-CPU-*`):** PDH idle counters plus per-process live CPU and `ioOtherOps/sec` (IOCTLs and control I/O polling) deltas. The audit process and its `dnx` / `dotnet` launcher ancestors are excluded from process findings.
- **Hybrid-core boost verification (`--verify-boost`):** Pinned 2-second spin test per CPU efficiency class (P-core, E-core, LP E-core) to separate real thermal or power throttling from benign idle ACPI CPPC `% Performance Limit` and Event `37` reporting artifacts.
- **Kernel pool, minifilters, and storage latency (`STOR-001`, `SYS-001`):** Top Non-Paged and Paged pool tags (`EtwB`, `ViIn`, `FMfn`, and others), registered filesystem minifilters, a small-file create-close latency micro-probe, and pending file renames.

## Limitations / Scope

- `audit` collects live Windows telemetry and runs on Windows only.
- Full ETW session enumeration and live Driver Verifier coverage require an elevated terminal. A non-elevated run still completes and records a collection warning.
- `diff` and `render` only read saved JSON. They run on Windows, Linux, and macOS.
- `--verify-boost` pins one logical processor per efficiency class and spins it for about 2 seconds. Expect a short, visible CPU spike.
- The storage probe writes and deletes 4 KiB files under the process temp directory (`Path.GetTempPath()`), then deletes that probe directory.
- The tool does not change the power plan, ETW sessions, Driver Verifier, the pagefile, or installed software. Remediation text is printed for you to run yourself.
- Snapshot JSON can contain host names, process names, and paths. Treat saved snapshots and HTML reports as host-specific data.

## Supported systems

| Component | Supported |
| --- | --- |
| `audit` | Windows 10 and Windows 11, x64 and ARM64 |
| Click-and-run GUI | Self-contained `WinPerfAudit-GUI-win-x64.exe` and `WinPerfAudit-GUI-win-arm64.exe` from [GitHub Releases](https://github.com/nefarius/WinPerfAudit/releases). Requests Administrator on launch. No .NET runtime required |
| Framework-dependent GUI | Smaller `WinPerfAudit-GUI-framework-dependent-win-x64.exe` and `WinPerfAudit-GUI-framework-dependent-win-arm64.exe` from [GitHub Releases](https://github.com/nefarius/WinPerfAudit/releases). Requires the .NET 10 Desktop Runtime. `RollForward` is `Major`, so a newer major Desktop Runtime hosts the GUI as well |
| Standalone CLI executable | NativeAOT `winperf-audit-win-x64.exe` and `winperf-audit-win-arm64.exe` from [GitHub Releases](https://github.com/nefarius/WinPerfAudit/releases). No .NET runtime required |
| .NET global tool / `dnx` | .NET 10 SDK or runtime. `RollForward` is `Major`, so a newer major runtime hosts the tool as well |
| `diff` and `render` | Windows, Linux, and macOS, on the same runtime as the tool |
| Build and test | .NET SDK 10, minimum `10.0.100` per [`global.json`](global.json) (`rollForward: latestFeature`) |
| NativeAOT publish | Windows, with the MSVC C++ build tools (Desktop development with C++ / VS Build Tools) |
| GUI publish | Windows, self-contained and framework-dependent single-file `win-x64` and `win-arm64` |
| Git | 2.40+ recommended. Release tags use the `v` prefix (`v1.2.3`) for [MinVer](https://github.com/adamralph/minver) |

## Installation

### Click-and-run GUI

Download `WinPerfAudit-GUI-win-x64.exe` or `WinPerfAudit-GUI-win-arm64.exe` from [GitHub Releases](https://github.com/nefarius/WinPerfAudit/releases). Double-click the file, approve the Administrator prompt, and wait for the idle audit to finish. The GUI stays read-only: it shows findings, plain-English steps, and copyable commands, then can open or save the HTML report and JSON snapshot. Use **Compare Snapshots** to pick before/after JSON files.

If the [.NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0) is already installed, download the smaller `WinPerfAudit-GUI-framework-dependent-win-x64.exe` or `WinPerfAudit-GUI-framework-dependent-win-arm64.exe` instead. Those builds use `RollForward: Major`, so a newer major Desktop Runtime hosts the GUI as well. If the Desktop Runtime is missing, Windows shows its standard prompt to install it.

Keep the PC idle during the short settle and sampling countdown. The GUI uses the same collectors and scoring as `winperf-audit audit`.

### Standalone NativeAOT executable

Download `winperf-audit-win-x64.exe` or `winperf-audit-win-arm64.exe` from [GitHub Releases](https://github.com/nefarius/WinPerfAudit/releases). Each release also includes `SHA256SUMS.txt`.

### .NET global tool

```powershell
dotnet tool install --global Nefarius.Utilities.WinPerfAudit
dotnet tool update --global Nefarius.Utilities.WinPerfAudit
winperf-audit --help
```

To remove the global tool:

```powershell
dotnet tool uninstall --global Nefarius.Utilities.WinPerfAudit
```

One-shot, without a global install, on the .NET 10 SDK or later:

```powershell
dnx Nefarius.Utilities.WinPerfAudit audit
```

## Usage

Run `audit` in an **elevated** terminal for full ETW session and live Driver Verifier coverage.

```powershell
# Standard 5-second idle audit (console summary + .json + standalone .html)
winperf-audit audit

# Same audit, then open the HTML report in the default browser
winperf-audit audit --open

# Longer window and per-core-class CPU boost verification
winperf-audit audit --duration 10 --verify-boost

# Compare before/after snapshots
winperf-audit diff before.json after.json --html diff.html

# Re-render a standalone HTML report from a saved JSON snapshot
winperf-audit render snapshot.json --html report.html
```

On Windows Terminal, VS Code, and other OSC 8 terminals, the saved JSON and HTML paths are clickable: **Ctrl+Click** a path to open it. `--no-color`, redirected output, and classic `conhost.exe` keep plain paths.

```text
winperf-audit audit [options]
winperf-audit diff <before.json> <after.json> [--html diff.html] [--json diff.json] [--no-color] [--open]
winperf-audit render <snapshot.json> [--html report.html] [--no-color] [--open]
winperf-audit --version
```

Audit options:

| Option | Meaning |
| --- | --- |
| `-d`, `--duration <sec>` | Sampling window in seconds (2..60, default 5) |
| `--verify-boost` | 2-second pinned load test per CPU efficiency class |
| `-j`, `--json <path>` | JSON snapshot path (default `winperf-audit_<host>_<timestamp>_<pid>.json`) |
| `-o`, `--html <path>` | HTML report path. When omitted, `audit` writes `winperf-audit_<host>_<timestamp>_<pid>.html` in the working directory. A custom `--json` path does not change that location |
| `--no-html` | Skip the HTML report |
| `--no-color` | Disable ANSI color on the console summary |
| `--open` | Open the generated HTML report in the default browser |
| `-h`, `--help` | Print usage |

`diff` accepts `--html` / `-o`, `--json` / `-j`, `--no-color`, and `--open`. `render` accepts `--html` / `-o`, `--no-color`, and `--open`. JSON and HTML output paths must be distinct, and `diff` / `render` refuse to overwrite an input snapshot. `--open` is ignored with a stderr note when no HTML report was written (`audit --no-html`, or `diff` without `--html`).

After a finding is fixed, follow [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md): Restart if asked, wait at idle, re-run `audit`, then `diff` the before and after JSON snapshots. The HTML report lists root causes first and keeps symptom findings for a re-check.

The parser does not reject unknown flags.

- `render` uses its first argument as the snapshot path, even when that argument starts with `-`. `render --bad snapshot.json` tries to open a file named `--bad`, and `render --html` tries to read a file named `--html`. The missing-path check returns `64` only when `render` has no arguments. A matching input and HTML path also returns `64`.
- `audit` and `diff` ignore an option name they do not recognize. `diff` treats a remaining argument that does not start with `-` as a snapshot path, and it compares only the first two. A value consumed by `--json` or `--html` is not a snapshot path: `diff before.json --json report.json after.json` compares `before.json` with `after.json` and writes the diff to `report.json`. `diff before.json --jsoon old.json after.json` compares `before.json` with `old.json` when that file exists.
- `--duration` / `-d`, `--json` / `-j`, and `--html` / `-o` consume the next argument when one is present, including another option. `audit --json --no-html` writes the snapshot to a file named `--no-html`. If `--duration` has no following argument, or the next argument is not an integer, that option leaves the current duration unchanged and the bad token is not parsed again. The default is 5 seconds unless an earlier `--duration` already set it, and `audit --duration --no-html` still writes HTML.

After upgrading the tool, **re-capture a baseline** if you rely on `diff` for per-process (`PROC-*`) findings. Older JSON snapshots lack `observerExclusionPolicy`. Pairing them with a current capture makes process comparison incomplete (warned in the output, exit code `1`) so a launcher-exclusion change is not mistaken for remediation. ETW, memory, and idle CPU metrics still diff.

### Exit codes

| Code | Meaning |
| ---: | --- |
| `0` | Clean, Info, Low, or Medium findings only |
| `1` | `audit`: at least one High severity finding, or an inconclusive pagefile state (empty paging config without live commit metrics). `diff`: a High or Critical regression, or an incomplete ETW, paging, or process-observer (`PROC-*`) comparison |
| `2` | `audit` only: at least one Critical severity finding. `diff` reports a Critical regression as exit code `1` |
| `64` | Unknown command, `diff` with fewer than two snapshot paths, `render` with no arguments, colliding output paths, or `audit` on a non-Windows OS |

## Building from source

Prerequisites:

- [.NET SDK 10](https://dotnet.microsoft.com/download/dotnet/10.0), minimum **10.0.100**, as pinned in [`global.json`](global.json) with `rollForward: latestFeature`.
- Git, so [MinVer](https://github.com/adamralph/minver) can read `v*` tags (`fetch-depth: 0` in CI).
- For NativeAOT CLI executables: Windows plus the MSVC C++ build tools.
- For the WPF GUI: Windows.

```bash
dotnet test WinPerfAudit.slnx -c Release

dotnet pack src/WinPerfAudit/WinPerfAudit.csproj -c Release -o artifacts/nupkg

# Windows only
dotnet publish src/WinPerfAudit/WinPerfAudit.csproj -c Release -r win-x64 -p:PublishAot=true -o artifacts/win-x64
dotnet publish src/WinPerfAudit/WinPerfAudit.csproj -c Release -r win-arm64 -p:PublishAot=true -o artifacts/win-arm64

dotnet publish src/WinPerfAudit.Gui/WinPerfAudit.Gui.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o artifacts/gui-win-x64
dotnet publish src/WinPerfAudit.Gui/WinPerfAudit.Gui.csproj -c Release -r win-arm64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o artifacts/gui-win-arm64

dotnet publish src/WinPerfAudit.Gui/WinPerfAudit.Gui.csproj -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -o artifacts/gui-fdd-win-x64
dotnet publish src/WinPerfAudit.Gui/WinPerfAudit.Gui.csproj -c Release -r win-arm64 --self-contained false -p:PublishSingleFile=true -o artifacts/gui-fdd-win-arm64
```

Unit tests cover the rule engine, snapshot diff, presentation helpers, and HTML rendering in `WinPerfAudit.Core`. They run on Linux, macOS, and Windows. Live probes stay in `WinPerfAudit.Windows` and run on Windows only. The WPF GUI builds on Windows.

A `v*` tag runs [`.github/workflows/publish-to-nuget.yml`](.github/workflows/publish-to-nuget.yml): tests, Authenticode signing via SignRelay of the NativeAOT CLI executables, self-contained and framework-dependent GUI executables, and the managed assemblies inside the tool package, NuGet push of the signed tool package and symbol package, and a GitHub Release with `SHA256SUMS.txt`.

## Support policy

The issue tracker is for reproducible defects and concrete improvements to this repository. It is not a general Windows performance help desk.

Include the tool version (`winperf-audit --version`), whether the run was elevated, and a redacted JSON snapshot or the console summary. Host-specific tuning requests that sit outside the documented checks may be closed.

## License

MIT. See [LICENSE](LICENSE).

Copyright (c) 2026 Benjamin Höglinger-Stelzer.

## Legal / trademark notes

**Windows**, **.NET**, **Event Tracing for Windows (ETW)**, and **Performance Data Helper (PDH)** are trademarks of their respective owners. References here are for identification only.

## Sources & 3rd party credits

The audit path links only the .NET base class library and Win32 APIs (`advapi32`, `kernel32`, `ntdll`, `pdh`, `powrprof`, `psapi`, `wevtapi`, `tdh`). There is no third-party runtime NuGet dependency.

### Build and test

- [MinVer](https://github.com/adamralph/minver) (Apache-2.0) — version from `v*` git tags
- [Microsoft.SourceLink.GitHub](https://github.com/dotnet/sourcelink) (MIT) — source indexing for the symbol package
- [xUnit](https://github.com/xunit/xunit) (Apache-2.0)
- [Microsoft.NET.Test.Sdk](https://github.com/microsoft/vstest) (MIT)

### Platform references

- [Driver Verifier](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/driver-verifier)
- [Event Tracing for Windows](https://learn.microsoft.com/en-us/windows/win32/etw/event-tracing-portal)
- [Performance Counters](https://learn.microsoft.com/en-us/windows/win32/perfctrs/performance-counters-portal)
- [QueryAllTracesW](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-queryalltracesw)
- [EnumerateTraceGuidsEx](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-enumeratetraceguidsex)
