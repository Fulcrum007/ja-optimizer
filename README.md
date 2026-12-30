<p align="center">
  <img src="assets/ja-optimizer-256.png" width="128" height="128" alt="JA Performance Suite icon: Fulcrum007">
</p>

<h1 align="center">JA Performance Suite</h1>

<p align="center">
  <strong>Reversible Auto-Pilot performance control for Windows 10 and 11 x64</strong><br>
  Designed and built by <strong>Fulcrum007</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--only-blue.svg" alt="License: GPL-3.0-only"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D4.svg" alt="Platform: Windows 10/11 x64">
  <img src="https://img.shields.io/badge/Rust-2021-orange.svg" alt="Rust 2021">
  <a href="https://github.com/Fulcrum007/ja-optimizer/actions/workflows/ci.yml"><img src="https://github.com/Fulcrum007/ja-optimizer/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
</p>

A resident Windows performance governor that makes reversible, observable scheduling
decisions instead of applying one-shot registry tweaks. It watches the foreground app,
AC power state, CPU pressure and visible background windows, then manages process
priority, CPU affinity, I/O priority, EcoQoS, timer resolution, power plans, Game DVR,
display keep-awake and per-app Windows preferences for the current user.

The project also includes an Acer Nitro V / ANV15 stability guard, read-only crash
evidence scanning, opt-in gaming tweaks, and an explicit recovery page for machines
affected by the older standalone "J.A. Performance Suite" tool.

![Auto-Pilot dashboard](screenshot-ui.png)

> The screenshot above was captured in a restricted test token. A normal elevated
> desktop run reports `Elevated`, can write power/Game DVR settings and can create the
> notification-area icon.

## Contents

- [Why JA Performance Suite](#why-ja-performance-suite)
- [Highlights](#highlights)
- [Screenshots](#screenshots)
- [Download](#download)
- [Installation and building](#installation-and-building)
- [Autostart](#autostart)
- [Safety model](#safety-model)
- [Feature overview](#feature-overview)
- [System Tweaks & Debloat Apps](#system-tweaks--debloat-apps)
- [Legacy Recovery](#legacy-recovery)
- [Architecture](#architecture)
- [Testing and verification](#testing-and-verification)
- [Limitations](#limitations)
- [Contributing and security](#contributing-and-security)
- [License](#license)

## Why JA Performance Suite

Most Windows "optimizers" are collections of permanent registry edits with no restore
path and no evidence that they help. JA Performance Suite is built around the opposite
contract:

| Principle | What you get |
| --- | --- |
| **Reversible first** | Automatic overrides capture prior state and restore it. Administrator-only profiles snapshot every value before writing. |
| **Honest telemetry** | Refused writes, unsupported hardware and partial restores are reported instead of logged as wins. |
| **Purpose-built scheduling** | Foreground boost, fullscreen gaming policy, background confinement, Core IQ preferred-core placement, SMT/hybrid handling and per-thread control. |
| **Real Windows integration** | Per-app GPU preference, fullscreen-optimization compatibility, raw mouse input, transparency/motion settings, autostart that respects Startup Apps, and direct tray integration. |
| **Local and private** | No network calls, no telemetry, no background service, no kernel driver. |
| **Acer Nitro V aware** | Detection-gated Laptop Guard with a reversible AC stability profile and read-only crash-evidence scanning. |
| **Maintainable** | Modular Rust source, 23 tests, clippy clean, CI on Windows, reproducible packaging scripts and a GPL-3.0 license. |

## Highlights

- **Auto-Pilot is enabled by default.** It boosts the focused app, protects fullscreen
  sessions, holds a 0.5 ms timer only while needed, switches the power plan on AC only,
  and confines heavy background apps when a fullscreen app is active.
- **Reversible by design.** Every automatic override captures the prior state and
  restores it when focus changes, a rule is disabled, Auto-Pilot is turned off, or the
  app exits cleanly.
- **Honest reporting.** Actions report their actual success or failure. Changes that
  require administrator rights are marked as restricted and are not silently logged as
  successful.
- **Per-app Windows settings.** Choose a high-performance or power-saving GPU for an
  executable and optionally disable fullscreen optimizations from the process
  inspector. Both preserve unrelated directives and keep an exact restore snapshot.
- **Display keep-awake and raw input.** Auto-Pilot can keep the display awake during
fullscreen apps, and the Visual & Input page can disable pointer acceleration
  (Enhance Pointer Precision) with exact HKCU restore.
- **Laptop Guard.** On a detected Acer Nitro V / ANV15, the app offers a reversible
  AC stability power profile and a read-only crash-evidence scanner.
- **Explicit opt-ins only.** Gaming tweaks and the legacy benchmark subset are never
  enabled by Auto-Pilot. Both require administrator rights and expose a restore path.
- **Win11Debloat-class controls.** 96 manual System Tweaks cover telemetry/privacy,
  AI/Copilot/Recall, Explorer, Start Menu/Search, taskbar, Windows Update, browsers,
  appearance and multitasking, with exact pre-change registry snapshots.
- **Debloat Apps.** Searchable catalogue of 150 removable Appx apps with SAFE/OPTIONAL
  guidance and current-user/all-user removal.
- **No network code, no kernel driver, no background service.**

## Download

Prebuilt Windows x64 packages are published on the
[Releases](https://github.com/Fulcrum007/ja-optimizer/releases/latest) page:

- `JA-Performance-Suite-2.0-win64.zip` — executable, README, license, screenshots and icon assets.
- `JA-Performance-Suite-2.0-single-file.zip` — the same application as one flattened `main.rs` reference copy.
- `JA-Performance-Suite-2.0-source.zip` — full source tree for building and auditing.

The executable embeds its application icon, version metadata and a per-monitor-DPI
manifest. It runs without installation and stores configuration under
`%LOCALAPPDATA%\JA_Performance_Suite`.

## Screenshots

| Performance | Laptop Guard |
| --- | --- |
| ![Performance page](screenshot-gaming.png) | ![Laptop Guard](screenshot-laptop.png) |

| Legacy Recovery | Diagnosis |
| --- | --- |
| ![Legacy Recovery](screenshot-recovery.png) | ![Diagnosis](screenshot-diagnosis.png) |

| Visual & Input | Restricted-token view |
| --- | --- |
| ![Visual & Input](screenshot-responsiveness.png) | ![Restricted token](screenshot-small.png) |

## Installation and building

Requirements:

- Windows 10 or Windows 11, x64
- Rust stable (developed with Rust 1.99.1)
- No runtime dependencies and no kernel driver

```powershell
git clone <repository-url>
cd ja-optimizer
cargo build --release --locked
.\target\release\ja-optimizer.exe
```

Or run directly from source:

```powershell
cargo run --release
```

Configuration and logs:

- Config: `%LOCALAPPDATA%\JA_Performance_Suite\config.json`
- Session log: `%LOCALAPPDATA%\JA_Performance_Suite\session.log`

Run normally for per-user automation. Elevate when you need to tune other users'
processes, change the active power plan, or apply the administrator-only tweaks. The
UI shows exactly which actions were applied and which were refused.

Config writes are atomic, flushed before replacement, and mirrored to
`config.json.bak` as a last-known-good copy. If `config.json` cannot be parsed
(including an all-zero/truncated file from an interrupted write), the app quarantines
it as `config.json.invalid-<timestamp>` and recovers from `config.json.bak` when that
copy is valid. If no valid backup exists, it starts with defaults and can save a fresh
config; saving is disabled only when the corrupt file cannot be preserved.

## Autostart

The **Startup & Tray** page has a single **Start with Windows** checkbox. It manages every enabled
startup path for this executable:

- It writes the current-user `Run` value (`JAPerformanceSuite`). When the app is elevated
  under a different account than the signed-in desktop user, it uses the machine-wide
  `Run` value so the desktop user still receives autostart.
- It detects an enabled shortcut for `ja-optimizer.exe` in the per-user Startup folder
  (`shell:startup`). Enabling the checkbox re-enables that shortcut through Windows
  Startup Apps instead of creating a duplicate launch, and disabling it removes the
  shortcut.
- It detects entries disabled through **Settings → Apps → Startup** or Task Manager
  (`StartupApproved`). A disabled entry is shown as disabled; ticking the checkbox is an
  explicit re-enable. A normal launch never silently re-enables an entry that Windows
  has disabled.
- **Start hidden** controls whether an autostart launch starts in the tray. The Run
  command passes `--startup` (a duplicate-instance marker) rather than `--hidden`, so
  visibility follows the saved preference.
- Duplicate autostart launches exit quietly instead of showing a modal dialog at logon.

If the tray icon cannot be created, the window is shown instead of hiding an
unreachable process. For an always-elevated startup task, create a Task Scheduler task
with "Run with highest privileges" that launches `ja-optimizer.exe`; the Start with
Windows checkbox is intentionally a per-user (or machine-wide when required) Run
registration, not a UAC bypass.

## Safety model

**Auto-Pilot** performs only reversible process scheduling and user-session changes:

- Process priority class, affinity mask, I/O priority, memory priority and EcoQoS state.
- Foreground boost and restoration; per-app rules with captured prior state.
- Timer resolution while an eligible/fullscreen app is active; released when idle.
- Power-plan overlay on AC during fullscreen use, with the previous plan saved and
  restored.
- Game DVR registry values snapshotted before disabling and restored afterward.
- Background confinement and thread ideal-CPU placement during fullscreen use.
- Optional display/system keep-awake while an eligible fullscreen app is focused
  (`SetThreadExecutionState`); released when fullscreen ends, automation pauses, or the
  app exits.

**Explicit administrator-only features** are separate from Auto-Pilot:

- **Performance gaming tweaks:** scheduler/MMCSS, HAGS and NIC low-latency values. Each value is
  snapshotted and restored.
- **Laptop Guard AC profile:** applies only on a detected Acer Nitro V / ANV15 signature
  and only on AC power. Every changed power setting is snapshotted.
- **Legacy Recovery benchmark subset:** an off-by-default profile that can write BCD
  timer flags, VBS/HVCI state, TDR/HAGS/DWM/audio/NIC registry values and other values
  described on that page. It requires a restart for part of its changes and is never
  applied automatically.

**Per-user app preferences** are also explicit user actions, written to HKCU only:

- Per-executable GPU preference and "disable fullscreen optimizations" in the process
  inspector. They take effect after the target app restarts; reset restores the exact
  pre-change value or removes only the app's directive while preserving unrelated
  DirectX/compatibility directives.
- Reduced motion, transparency effects off, and pointer acceleration off on the
Visual & Input page. Their exact prior HKCU values are snapshotted and restored when
  disabled or on exit.

The Legacy Recovery page can also reverse known writes from the old standalone tool.
It restores values recorded by this app's own legacy benchmark action exactly, in
addition to conservative reverse defaults for writes made outside this app. BCD timer
values use conservative defaults because they are not copied into the app's registry
snapshot.

**Not performed by Auto-Pilot:** service disabling, event-log wiping, telemetry-process
killing, Defender exclusions, temp/recycle-bin "optimisation", forced MSI-X/message
limits, blanket device affinity hacks, or automatic reboots. The manual **System
Tweaks** page adds Win11Debloat-style privacy, AI, telemetry, Explorer, taskbar and
Windows Update policy toggles; every registry value it changes is snapshotted first.
**Debloat Apps** removes only Appx packages you explicitly select and is not
snapshot-restored. The legacy recovery page can restore old writes, and the explicit
legacy benchmark subset can write a documented set of registry/BCD values; none of
these is part of Auto-Pilot.

## Feature overview

### Auto-Pilot

- Live CPU, memory, commit, handle/thread and power/timer telemetry.
- Focus mode (`FOCUS`), fullscreen mode (`GAMING`), idle and paused states.
- One-click pause/resume and elevation relaunch.
- Optional keep-display-awake while a fullscreen app is focused.
- Clear status for tray availability, rules, active plan and timer.

### Core IQ

On hybrid Intel or CPPC-ranked CPUs, Core IQ keeps the foreground process on the
preferred/strong half and places heavy background work on the efficiency/weak half.
It never pins a process to a single core. On systems with more than one processor group,
core-affinity automation is disabled rather than applying a mask to the wrong group.

### Processes and rules

- Inspect a process: priority, affinity, I/O priority, memory priority and EcoQoS.
- Apply, reset and trim working set.
- Per-thread affinity, group affinity and ideal CPU.
- Per-app Windows GPU preference and fullscreen-optimization compatibility setting.
- Persistent per-app rules with wildcard matching. Rule state is restored when a rule is
  disabled or on exit.

### Performance

Manual scheduling, timer and power overrides on one page:

- Base foreground priority, forced 0.5 ms timer and manual power-plan overlays.
- Snapshot/restore behavior for Auto-Pilot overlays and manual choices.

Opt-in, snapshotted HKLM gaming changes:

- Scheduler/MMCSS `Games` task properties.
- Hardware-accelerated GPU scheduling (`HwSchMode`).
- Per-interface TCP ACK/no-delay values.

Changes that require a reboot or adapter restart are reported as such.

### Startup & Tray

- Start with Windows, including Startup folder shortcut detection and Windows Startup
  Apps disabled-state handling.
- Start hidden, hide to tray on close, tray retry/status and keep-display-awake during
  fullscreen apps.
- Explicit status labels for ON/OFF and REGISTERED/NOT REGISTERED settings.

### Laptop Guard

On a detected Acer Nitro V / ANV15:

- Read-only inspection of CPU/GPU, Acer services and the current power scheme.
- Reversible AC-only stability profile (EPP, boost, core parking, PCIe ASPM).
- Read-only System event scan (Kernel-Power 41, WHEA, display TDR, storage and related
  events) with conservative recommendations.

### Diagnosis

The Diagnosis page scans Application/System event logs, WER archives and minidumps from
the most recent 30 days. If a source cannot be read, the result is marked incomplete
instead of being reported as "no evidence".

### Visual & Input

HKCU-only visual and input preferences with exact restore:

- Reduced motion, instant menu/hover delays, no minimize/taskbar animation,
  translucent selection off and transparency effects off.
- Disable Enhance Pointer Precision (raw mouse input) by writing the three
  `Control Panel\Mouse` acceleration values and applying them through
  `SystemParametersInfo`.

### System Tweaks & Debloat Apps

The **System Tweaks** page brings the Win11Debloat feature set into the native UI:

- **Privacy & Ads:** telemetry/tracking/ads, Defender sample submission, location
  services, Find My Device, lockscreen tips, Start/Explorer suggestions, 365 ads.
- **AI:** Copilot, Recall, AI service auto-start, Paint/Notepad/Edge/Chrome AI features.
- **System:** notifications, classic context menu, background Store apps, Storage
  Sense, startup delay, Fast Startup, lock screen, BitLocker auto-encryption, Modern
  Standby networking.
- **Browsers:** Edge ads/suggestions/AI/startup background, Chrome AI, Brave bloat.
- **Windows Update:** update ASAP, auto-reboot, driver updates, Delivery Optimization,
  device/manufacturer app auto-install.
- **Personalization:** Start Menu, Search, Taskbar alignment/search/widgets/End Task/
  Last Active Click/combine/multi-monitor, File Explorer locations/extensions/hidden
  files/Home/Gallery/OneDrive, dark mode, animations, transparency, desktop spotlight.
- **Keyboard, Mouse & Multitasking:** raw mouse input, Sticky Keys shortcut, Num Lock
  at startup, window snapping, Snap Assist/Layouts and Alt+Tab tab counts.
- **Gaming & Other:** Game DVR, Game Bar integration, Settings home/ads and more.

Each of the **96 supported Windows tweaks** is filtered by Windows build, shows its
Win11Debloat description on hover, and is explicitly applied or reverted. Selected
tweaks can be applied in one batch, detected from current registry state, reverted
individually or all at once. Original values are recorded before the first write;
"Revert All" restores the exact pre-change registry state. Some changes need Explorer
or Windows restart and some write HKLM/HKU values that require elevation.

The **Debloat Apps** page provides a searchable catalogue of **150 removable
Microsoft/third-party Appx apps** with SAFE/OPTIONAL guidance, current-user or
all-user removal, and recommended presets. Removal is a separate destructive action;
removed packages can be reinstalled from Microsoft Store.

The System Tweaks and Debloat Apps catalogues are derived from
[Win11Debloat](https://github.com/Raphire/Win11Debloat) (MIT, Raphire). See
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the license notice.

### Legacy Recovery

See [Legacy Recovery](#legacy-recovery).

## Legacy Recovery

The old standalone tool wrote registry, service and BCD values without a complete
restore path. The Legacy Recovery page has two actions:

1. **Scan & restore legacy defaults** (administrator only) — reverses every known write:
   BCD timer/TS C/hypervisor values, VBS/HVCI and mitigation overrides, TDR/HAGS/DWM
   MPO, GDI quotas, StorNVMe/NIC/audio/USB/MSI class values, TCP ACK/Nagle, kernel
   paging/prefetch/AFD/NTFS, shell/privacy policies, the old context-menu override, the
   legacy service names, AppX dynamic services and the old scheduled task. Failures are
   reported as errors instead of being hidden.
2. **Apply legacy benchmark subset** (administrator only, off by default) — explicitly
   re-applies the subset that still functions: BCD timers, VBS/HVCI off, TDR 8 s, HAGS,
   DWM MPO=5, GDI quotas, StorNVMe coalescing, audio DAC zero-sleep, NIC EEE/Green
   Ethernet/interrupt moderation, Pro Audio MMCSS, font gamma and browser background off.

Registry values changed by the benchmark subset are recorded before the first apply.
A later reverse restore restores those exact values after the conservative defaults.
BCD timer values still use conservative defaults. Event logs cleared by the old tool,
deleted temp files and removed restore points cannot be reconstructed; the page says so.

## Architecture

| File | Responsibility |
| --- | --- |
| `src/main.rs` | Entry point, single-instance mutex, elevated relaunch, viewport |
| `src/app.rs` | egui pages, diagnostics, process/rule UI, explanations |
| `src/appcompat.rs` | Per-app GPU preference and fullscreen-optimization snapshots/restore |
| `src/debloat_apps.rs` | Appx removal through Windows PowerShell Appx cmdlets |
| `src/debloat_apps_data.rs` | Generated Win11Debloat app catalogue |
| `src/engine.rs` | Resident decision loop, focus/timer/power/background/rules, Laptop Guard |
| `src/input.rs` | Pointer acceleration snapshot, apply and restore |
| `src/system_tweaks.rs` | Registry snapshot/apply/revert engine for System Tweaks |
| `src/system_tweaks_data.rs` | Generated Win11Debloat registry feature catalogue |
| `src/laptop.rs` | Acer Nitro V detection, crash-event scan, snapshotted AC power profile |
| `src/appearance.rs` | HKCU reduced-motion snapshot, apply and exact restore |
| `src/tweaks.rs` | Opt-in HKLM scheduler/MMCSS, HAGS and NIC snapshots and restore |
| `src/legacy.rs` | Old-tool reverse restore, legacy snapshot recovery, explicit benchmark subset |
| `src/forensics.rs` | Application/System/WER/minidump evidence scanner and conservative advice |
| `src/model.rs` | Config, live state, backups and process/thread models |
| `src/system.rs` | Telemetry, process/thread APIs, power/timer, Game DVR |
| `src/win.rs` | Win32/NT FFI, fullscreen detection, topology, hybrid masks |
| `src/tray.rs` | Native tray icon, retry timer, TaskbarCreated handling |
| `src/config.rs` | Atomic config writes, log path, startup registration and repair |

The clean-exit path restores foreground/rule/background tunings, releases the timer,
restores the pre-overlay power plan, restores the Nitro V AC profile and restores Game
DVR values. Some settings are intentionally persistent when the user enables an admin
profile; their restore path is on the corresponding page. A forced kill cannot run
cleanup; saved plan GUID, laptop power backup, Game DVR snapshot and gaming tweak backup
are recovered on the next run where possible.

## Testing and verification

```powershell
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
```

The test suite covers GUID/UTF-16 helpers, affinity formatting, FFI layout assumptions,
topology, timer units, config round-trip and migration, wildcard rules, background
exemptions, EcoQoS inversion, atomic config replacement, startup approval/shortcut
detection, live process-tuning round-trip, Nitro detection, crash parsing, laptop power
backup schema, PCIe/ASPM GUIDs, appearance and gaming-tweak snapshot schemas, and
per-app GPU/fullscreen-optimization directive preservation.

Manual verification on Windows 11 x64 has exercised fullscreen detection, timer
acquisition/release, elevation failure paths, tray retry, process/thread tuning and the
Laptop Guard refusal path on non-Nitro hardware.

## Limitations

- Windows 10/11 x64 only; direct Win32/NT APIs, no kernel driver.
- **Tray integrity:** a process below Explorer's integrity level cannot create a
  notification icon. The app retries and reports it; closing exits rather than leaving
  an unreachable resident process.
- **Power plan changes** require elevation. Auto-Pilot detects refusal and keeps the
  active plan.
- **Game DVR** is a per-user registry setting; some locked-down tokens cannot write it.
- **CPU groups:** core-affinity automation supports 64 logical processors in a single
  processor group and is disabled on multi-group systems.
- **Elevated under a different account:** per-user HKCU features (config, appearance,
  Game DVR, legacy HKCU cleanup) apply to the elevated account's profile, while startup
  uses a machine-wide entry so the signed-in user still gets autostart. For per-user work,
  run as the desktop user and elevate only when required.
- **Laptop Guard is detection-gated:** the AC profile only applies on a Nitro V/ANV15
  signature and refuses to write if the firmware exposes no supported settings.
- **Gaming Tweaks write HKLM:** they require elevation and report failure in restricted
  tokens. HAGS and NIC changes need a reboot or adapter restart; the app never reboots.
- **Crash evidence is evidence:** scanning cannot repair failing hardware, RAM, firmware
  or a buggy GPU driver.
- **No FPS claims:** the UI reports measured state and policy, not invented frame gains.
- **System Tweaks are manual:** they are not part of Auto-Pilot. Some options change
  Windows behavior (for example disabling updates, AI features, notifications or
  built-in browser features) and many need a sign-out/restart or Explorer restart.
  Windows may display "managed by your organization" for policy values.
- **Debloat Apps are not restored by Revert:** only registry tweaks have exact
  snapshots. Keep a Microsoft Store account or Windows installation media available
  if you remove optional apps.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) for build, test, style and safety expectations.
Please report vulnerabilities according to [SECURITY.md](SECURITY.md) rather than opening
a public issue with exploit details.

## License

Copyright (C) 2026 Fulcrum007.

This program is free software: you can redistribute it and/or modify it under the terms
of the GNU General Public License as published by the Free Software Foundation, either
version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
See the [GNU General Public License](LICENSE) for more details.
