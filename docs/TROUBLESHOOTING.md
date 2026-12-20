# WinPerfAudit troubleshooting guide

This guide is for people who ran `winperf-audit` and want to fix what it found. The tool itself never changes Windows. Every step below is something you run or click yourself.

The HTML report is the easiest place to start. It lists **Start Here — Recommended Fix Order**, then plain-English steps for each finding. Use this document when you want a longer explanation of a finding ID.

## Quick start

1. Open **Windows Terminal** or **Command Prompt** as Administrator. Right-click the app and choose **Run as administrator**. A non-admin run still works, but Driver Verifier and some ETW recorders may be incomplete.
2. Close games, streams, downloads, and extra browser windows. Wait until Windows Update or an antivirus scan is idle.
3. Run:

```powershell
winperf-audit audit --open
```

4. Read the HTML report. On Windows Terminal, you can also **Ctrl+Click** the saved `.html` path to open it in your browser, or **Ctrl+Click** the `.json` path to open it in the app associated with JSON files.
5. Fix **one root-cause finding** at a time. Symptom findings often disappear after the root cause is fixed.
6. Save your work, then use **Start -> Power -> Restart**. Do not use **Shut Down** for this. Windows Fast Startup can skip a full kernel reset, so Driver Verifier, the pagefile, and pending updates may stay unchanged.
7. After Restart, wait about two minutes with the desktop idle, run `winperf-audit audit` again, then compare:

```powershell
winperf-audit diff before.json after.json --html diff.html --open
```

Keep the JSON snapshots. `diff` needs both files.

## How to read a finding

- **Critical / High**: fix these first.
- **Fix First (Root Causes)** in the HTML report: start here.
- **Re-check After Restart (Likely Symptoms)**: these often go away after the related root cause is fixed.
- **What to Do**: click-path and plain-English steps.
- **Optional Commands**: copy-pasteable commands. If a finding says **Admin Required**, use an Administrator terminal. If it says **Restart Required**, Restart after the change.

Do not disable Windows services you do not recognize. Do not paste commands from somewhere else into an Administrator terminal unless you understand them.

## DV-001 — Driver Verifier is enabled

**What it means.** Driver Verifier is a developer stress-test for kernel drivers. Everyday PCs should leave it off. When it is on, Windows can feel slow, stutter, and show huge page-fault counts.

**What to do.**

1. Open an Administrator terminal.
2. Run `verifier /reset`.
3. Save your work and **Restart** from the Start menu.
4. Run the audit again.

If the finding said Driver Verifier is only configured for the next boot, still run `verifier /reset`, Restart, and re-audit.

## MEM-001 — Pagefile is disabled

**What it means.** Windows uses a pagefile to raise the commit limit. Even with a lot of RAM, turning the pagefile off can crash browsers, the desktop, or background apps when memory spikes.

**What to do (Windows screens).**

1. Press `Win+R`, type `sysdm.cpl`, and press Enter.
2. Open **Advanced**, then under Performance click **Settings**.
3. Open **Advanced**, then under Virtual memory click **Change**.
4. Check **Automatically manage paging file size for all drives**, click **OK**, and close the dialogs.
5. **Restart**.

The HTML report also includes an optional PowerShell command that turns the same system-managed pagefile setting back on. Run it only in an Administrator terminal, then Restart.

## MEM-002 — High idle memory pressure

**What it means.** At idle, Windows has very little free RAM or commit left.

**What to do.**

1. If `MEM-001` is also listed, restore the pagefile first.
2. In the HTML report, open **Processes** and look at **Top Processes by Private Memory**.
3. In Task Manager, open **Startup apps** and disable heavy apps you do not need immediately.
4. Close unused browsers and creative apps, wait a minute, and re-audit.
5. If idle memory stays high after that, this PC may need more RAM for the work you do.

## MEM-003 — Recent virtual memory exhaustion events

**What it means.** In the last 7 days, Windows logged Event ID 2004 or apps crashed with `0xc00001ad` because commit ran out.

**What to do.**

1. If `MEM-001` is listed, restore the pagefile first.
2. Optionally run the `wevtutil` command from the report and read which process names Windows blamed.
3. Close or update those apps, trim Startup apps, and keep the pagefile system-managed.
4. After a Restart, old Event 2004 entries can remain in the 7-day log even after the cause is fixed. Confirm with a new idle audit.

## MEM-004 — Idle page fault storm

**What it means.** The PC is shuffling memory pages far more often than an idle desktop should. This is usually a side effect of Driver Verifier or a noisy background app.

**What to do.**

1. If `DV-001` is listed, turn Driver Verifier off, Restart, and re-audit before changing anything else.
2. Close leftover tracing, overlay, or memory-heavy apps.
3. If the storm remains after root-cause findings are gone, update chipset, storage, and GPU drivers.

## ETW-SES-* — Runaway or over-subscribed ETW session

**What it means.** ETW sessions are background diagnostic recorders. A noisy recorder can keep the CPU busy while the desktop looks idle.

**What to do.**

1. Read the session name in the finding title.
2. If the report names Intel Graphics Software, PresentMon, or Intel telemetry, turn off the overlay, capture, or Computing Improvement Program option in that app. If you do not use the app, uninstall it from **Settings -> Apps -> Installed apps**, then Restart.
3. If the session is a built-in Windows recorder such as `EventLog-System`, leave it alone. Close leftover profiling tools, Restart, and re-audit.
4. For an unknown session, search the session name, identify the owning overlay, RGB, capture, or vendor utility, then update or uninstall that app.
5. Do not disable Windows services you do not recognize.
6. `logman stop "SessionName" -ets` is only a temporary stop until the next Restart. Prefer fixing the owning app. The command needs an Administrator terminal.

## ETW-003 — Many ETW sessions or a large ETW buffer pool

**What it means.** Windows is running a lot of recorders, or those recorders reserved a lot of kernel buffer memory. This is often leftover vendor software.

**What to do.** Fix any `ETW-SES-*` findings first. Optionally run `logman query -ets` in an Administrator terminal to list recorders. Uninstall unused capture, overlay, RGB, or telemetry apps, Restart, and re-audit. Do not stop built-in Windows sessions.

## CPU-001 — Elevated idle CPU or kernel overhead

**What it means.** The CPU is busier at idle than a quiet desktop should be. High kernel time often comes from Driver Verifier, a noisy recorder, or a driver.

**What to do.**

1. Confirm the PC was truly idle: no game, stream, Windows Update, file copy, or antivirus scan.
2. Fix `DV-001` and `ETW-SES-*` findings first, Restart, and re-audit.
3. Check the HTML report for busy processes.
4. If kernel, DPC, or interrupt time stays high with no noisy app, update GPU, network, audio, and chipset drivers from the PC or motherboard maker.

## CPU-002 — High idle context switches

**What it means.** Threads are switching far more often than idle software should. Polling loops, overlays, and kernel recorders are common causes.

**What to do.** Confirm the PC was idle. Fix `DV-001`, `ETW-SES-*`, and `PROC-*` findings first. Close overlay, RGB, capture, and hardware-monitor tools, then re-audit.

## PROC-IO-* — Busy-idle control I/O

**What it means.** A process is constantly talking to devices or polling handles while the PC is idle.

**What to do.**

1. Open Task Manager, go to **Details**, find the process, right-click it, and choose **Open file location**.
2. Common owners are RGB, fan, and peripheral suites such as iCUE, Armoury Crate, L-Connect, and MSI Center, plus overlays and hardware monitors.
3. Update the app, lower its polling or overlay rate, or turn off launch-at-startup.
4. If you do not use the app, uninstall it and Restart.

Process Monitor is optional and only needed if you already know how to use it.

## PROC-CPU-* — High idle CPU in one process

**What it means.** One process used sustained CPU during the idle scan.

**What to do.** Confirm the PC was idle. Identify the owner with Task Manager -> Details -> **Open file location**. Update, close, or disable autostart for that app. If the process belongs to Windows Update, Defender, or Search, wait for that work to finish and run the audit again.

## CPU-BOOST-001 — Confirmed CPU throttling under load

**What it means.** `--verify-boost` loaded a core and the CPU did not reach a normal boost clock. Heat, power limits, or firmware are holding it back.

**What to do.**

1. Plug a laptop into its original charger, not a low-wattage USB-C dock or phone charger.
2. Open **Settings -> System -> Power & battery**. Leave Battery Saver off. Prefer Balanced or Best performance while plugged in.
3. In the PC maker's app, leave Silent, Whisper, or Battery Saver modes if they cap the CPU.
4. Check vents, fans, and temperature.
5. Install a BIOS/UEFI update from the PC maker if one is offered, then re-run `winperf-audit audit --verify-boost`.

`powercfg /getactivescheme` only shows the current power plan. It does not change anything.

## CPU-BOOST-HINT — Event 37 logged, boost not tested

**What it means.** Firmware reported a processor speed limit. On hybrid Intel or AMD CPUs this is often a harmless idle reporting quirk.

**What to do.** Re-run `winperf-audit audit --verify-boost`. Expect a short CPU spike. If every core class boosts, no action is required.

## CPU-BOOST-INFO — Low idle limit verified as benign

**What it means.** Windows reported a low idle performance limit or Event 37, but the load test showed boost still works.

**What to do.** Nothing. If the PC still feels slow, look at the other findings.

## STOR-001 — Slow file create-close latency

**What it means.** Creating and closing small files is slower than it should be. Builds, app launches, and installs feel this first.

**What to do.**

1. If `DV-001` is listed, turn Driver Verifier off first.
2. Keep only one real-time antivirus product.
3. Leave free space on the Windows SSD.
4. Avoid putting Windows or `%TEMP%` on a hard disk, USB stick, or synced/encrypted folder.
5. Optionally run `fltmc filters` in an Administrator terminal to see extra filesystem filters. Do not unload filters yourself.

## SYS-001 — Pending reboot or file operations

**What it means.** Windows has updates or file replacements waiting for a Restart.

**What to do.** Save your work and use **Start -> Power -> Restart**. Shut Down can leave the pending work unfinished because of Fast Startup.

## After you think it is fixed

1. Restart if the finding asked for it.
2. Wait about two minutes at idle.
3. Run `winperf-audit audit` again.
4. Run `winperf-audit diff before.json after.json`.
5. Confirm the finding ID is listed under resolved findings and that idle CPU, page faults, or ETW rate moved in the right direction.

If a High or Critical finding remains after the steps above, keep the redacted JSON snapshot and the tool version from `winperf-audit --version`. The issue tracker is for reproducible tool defects, not general Windows performance support.
