# SharkDisk

<img src="icon.png" alt="Shark icon" width="96" height="96">

[![License](https://img.shields.io/badge/license-GPL--3.0%20%2B%20Non--Commercial-blue)](LICENSE)
[![Python](https://img.shields.io/badge/Python-edition-3776AB?logo=python&logoColor=white)](python/)
[![Rust](https://img.shields.io/badge/Rust-edition-DEA584?logo=rust&logoColor=white)](rust/)
[![Stars](https://img.shields.io/github/stars/FX1921/sharkdisk?style=social)](https://github.com/FX1921/sharkdisk/stargazers)

![SharkDisk scan & clean](docs/screenshot-main.png)

*Scan & clean home screen (demo drive data).*

| Module | What it does |
|---|---|
| 🧹 扫盘清理 Scan & clean | Quick / deep / full scan, importance classification, tick-to-clean with warnings on important files |
| 🔥 超级清理 Super cleanup | Fourfold-gated force clean + rogue-software deep clean (registry/services/drivers/tasks) |
| 🩺 健康检查 Health | 0–100 score, SMART table, temperature / wear / power-on hours, surface scan |
| 🧩 分区调整 Partition | Resize / move / split / merge / clone, one-click expand, system migration |
| 🤖 MCP | Drive the same engine from AI tools over MCP |

![SharkDisk partition tools](docs/screenshot-partition.png)

*Partition module: one-click expand plus the full tool grid.*

One tool for the whole disk: **fine scan + importance classification +
tick-to-clean, drive health check, and partition management** — merged
from [disk-auditor](https://github.com/FX1921/disk-auditor) (scan/health)
and the partition engine. Author: FX1921. Licensed under GPL-3.0 with an
Additional Non-Commercial Term (copyleft: derivatives must stay open
source under the same license; personal non-commercial use only —
commercial use is prohibited without prior written permission from
FX1921, who reserves the right to pursue infringement and recovery of
unauthorized commercial profits). See LICENSE.

**Everything is clickable. No command line needed.** Two editions, same
features: **Python** (`python/`) and **Rust** (`rust/`, single binary,
zero third-party dependencies).

## Features

- 🧹 **扫盘清理 Scan & clean** — tick a disk or folder, pick
  quick / deep / full scan. Every file is classified by importance;
  unimportant cache is auto-ticked; the fine-scan list shows concrete
  files (category filter + path search), and ticking an important or
  undecided file pops a warning naming the file and the consequence,
  tells the user not to tick it, and auto-unticks it (the backend
  still refuses to delete it).
  Deletion re-checks every file and logs each one. Windows system junk
  (update/DeliveryOptimization cache, WinSxS, system logs/temp, old
  driver store, WER/crash dumps, Windows.old, recycle bin) is
  recognised as `SYSTEM_JUNK_*` and cleaned only via system mechanisms
  (Disk Cleanup / DISM / pnputil) — never hand-deleted. Below the file list, system items
  appear as registration-terms-style tick options (undetected ones
  greyed out); each states its
  function, required permission, and consequence (e.g. WinSxS
  ResetBase loses update rollback). Ticking a system file never auto-grants: the terms list below is a
  separate permission grant, and a ticked system/ResetBase file is
  cleaned only if its permission is ticked there — no grant, no clean
  (WinSxS ResetBase asks once more in a modal and is excluded from
  select-all, which ticks unimportant files only and grants nothing).
- 🔥 **超级清理 Super cleanup + 流氓软件深度清理 Rogue deep clean** —
  tick + grant highest permission and **any file can be cleaned**,
  including system/important files; occupied/running files are
  force-deleted on the spot by force-closing the locking processes
  (never scheduled for reboot deletion; critical OS processes are
  refused and reported). Fourfold gate: tick + `super_grant` +
  second confirm + typed phrase 超级清理， strong warnings, UAC
  elevation button, TrustedInstaller takeover (takeown/icacls),
  everything logged. Rogue deep clean scans the whole disk (hidden/
  system files included) + registry (uninstall/run keys) + services +
  drivers + scheduled tasks + startup folders by keyword (default
  360/Qihoo set), lists everything for ticking, then force-uninstalls:
  kill processes, stop/disable/delete services+drivers, delete tasks/
  startup/registry residue, force-delete files. Kernel self-protection
  that still blocks is reported honestly, never faked as deleted.
- 🩺 **专业健康检查 Health** — per-disk 0-100 score with transparent
  deductions + grade + recommendations; temperature, wear %, power-on
  hours, start/stop & load/unload cycles, read/write error counters,
  max latencies, disk number / partition style / boot & system flags /
  logical & physical sector sizes; full ATA SMART attribute table
  (id, CN/EN name, value/worst/threshold/raw, status, critical flags)
  parsed from WMI `MSStorageDriver_FailurePredict*` where the drive
  exposes it — NVMe/USB drives that don't are reported honestly as
  unsupported, never with invented attributes; 30 days of System
  event-log disk/storahci/stornvme/Ntfs errors. Plus a **read-only
  surface / bad-sector scan** (quick sampled or full every-block):
  latency histogram, slow blocks, bad blocks with LBA, speed/ETA,
  progress + cancel; it only reads `\\.\PhysicalDriveN` (validated
  integer disk number, administrator rights usually required) and
  never writes. Counters the drive does not expose are shown as
  未暴露， never faked as 0; serial numbers are not collected.
- 🧩 **分区管理 Partition** — real-machine layout read live, one-click
  extend (donor, target and GB are your choice) with byte-exact plan,
  safety gates (backup / clean shutdown / typed phrase / BitLocker /
  disk identity) and a PE execution package; execution runs in WinPE
  after an explicit restart (journal resume + rollback). AOMEI-style feature set: resize/move,
  one-click adjust, split, merge, clone, migrate OS (plan + PE script +
  virtual execution), free-up space, check, GPT repair, partition
  recovery scan, create/delete/format, wipe, label/drive letter, align,
  MBR↔GPT convert, rebuild MBR, bad-sector scan, allocate free space
  (donor→target wizard), hide partition, set active (MBR), change
  type ID, partition/disk properties, quick partition (templates),
  initialize disk, create bootable PE disk (plan + script + virtual
  table verification), operation log. Plus duplicate file finder
  (full-hash confirmed, one copy always survives), SSD secure erase
  (strong-gated plan + generated NVMe/ATA commands; real execution is
  a reviewed manual step), Windows To Go (plan + DISM/bcdboot script
  + virtual table), NTFS→FAT32 rebuild-style conversion (manifest
  checked, old volume retained). Both editions implement these
  (Python `aomei_features.py`; Rust `src/aomei.rs` + `src/p1.rs`).
  See `python/FEATURES.md` for the per-feature matrix and honest
  status.

UI: clean black-and-white (white background, black buttons/tabs, gray borders), native window on Windows.

## Python edition (`python/`)

Double-click `python/app.py` — a browser page opens (127.0.0.1 only).
Partition real-execution layer: `partition_real.py` (read-only Windows
layout inventory via PowerShell, byte-level plans, safety gates),
`pe_executor.py` (WinPE executor: block journal, checksums, idempotent
resume, rollback), `gpt_table.py`, `aomei_features.py`. Design and
honest boundaries: `python/PE-DESIGN.md`, `python/FEATURES.md`.

Tests: `cd python && for t in tests/test_*.py; do python3 $t; done`
(virtual disk images / virtual environment only; P0/P1 in
`tests/test_p0_features.py` + `tests/test_p1_features.py`).

## Rust edition (`rust/`)

`cargo build --release` → one binary: on Windows double-click opens a
**native window app** (Win32 + embedded WebView2, no browser shell;
`--web` keeps the old browser page), `--mcp` for agents,
`scan|health|vd` subcommands. Std-only, no
crates.io needed. Tests: `cargo test --release` (parity incl.
`tests/p0_parity.rs` + `tests/p1_parity.rs`, parity with
the Python suites). See `rust/README.md` for the parity table.

## AI agents (MCP)

Both editions expose an MCP server (stdio): `drives`, `scan`, `health`,
`cleanup_plan` (dry run), `cleanup_execute`,
`system_cleanup_options` (function/permission/consequence per item),
`system_cleanup_execute` (only the ticked `options` run, via system
mechanisms), `partition_plan`, `partition_execute`,
`super_cleanup_plan`, `super_cleanup_execute`, `rogue_scan`,
`rogue_cleanup_execute`. Confirm gates:
execute tools require strict boolean `confirm=true` (human approval /
ticked items). Normal cleanup only ever deletes
`SAFE_CACHE_CANDIDATE` after re-classification. Super cleanup /
rogue cleanup are the explicit exception: with the SUPER GATE
(`confirm` + `super_grant` + `second_confirm` all strict boolean true
AND `confirm_phrase` exactly 超级清理， all granted by the human
ticking/typing in the page — agents must never invent them) any
ticked file can be force-deleted; every step is logged.

## Safety invariants & honest status

- Scan and health are read-only. Every deletion/skip is logged.
- Partition execution is verified end-to-end on **virtual disk images**
  (extend-C scenario, power-loss interruption + journal resume,
  rollback, payload hashes unchanged). Real-device execution is
  **disabled by default** (dry-run + full safety gates: verified
  backup, disk identity/fingerprint re-check, BitLocker fully
  decrypted, clean-shutdown confirmation). Physical-disk mode was
  validated 2026-12-17 in QEMU WinPE with the sacrificial disk as a
  whole drive: diskpart real NTFS shrink/extend, automount control +
  FSCTL volume lock/dismount around the raw copy, GPT transition,
  payload hashes and chkdsk verified (see
  disk-manager-pe-validation/REPORT-20261217-PHYSICAL.md in the
  validation workspace). Follow-up VM validation 2026-12-17 also
  passed: Rust PE executor parity in the same physical-disk WinPE
  scenario; 4Kn (NVMe 4096/4096) expand; cache durability at three
  kill -9 writeback points (guest-crash journal ordering — not proof
  of host power-loss durability); a real Windows Server 2025 install
  booting after an expand move with WinRE/BCD intact; and BitLocker
  data-volume gate refusal (protection on) plus suspended same-size
  raw move with resume/lock/unlock and payload hashes intact
  (chkdsk caveats in the reports). Still not validated: real
  hardware (needs a sacrificial real disk), USB bridges, OS-volume
  BitLocker move, true host power-loss cache durability. Nothing
  here has touched a real disk.
- Dynamic disks / Storage Spaces / BitLocker volume moves / cluster
  conversion are explicitly refused (research items), not faked.

Reviewed with Codex (gpt-6.3-astra, high/xhigh) on the partition
executor, journal/rollback protocol and hardening; regression tests in
both editions.

## Icon 图标

Software icon is the pixel-art shark-hood character (像素鲨鱼帽小人）:
`icon.png` (512×512), `favicon.png` (256×256), and `icon.ico`
(multi-size 16–256, for the Windows executable/shortcut). Copies live at
the repo root and in both `python/` and `rust/` so each edition is
standalone; both web UIs serve it at `/icon.png` (page header + favicon).

## Build & run 构建与运行

**Rust edition (recommended, single binary):**

```bat
cd rust
cargo build --release
target\release\sharkdisk.exe
```

Zero third-party crates — no crates.io / network access needed. On
Windows the binary opens a native window (Win32 + embedded WebView2;
`rust/native/WebView2Loader.dll` is Microsoft's redistributable loader,
shipped with its license in `rust/native/WebView2-LICENSE.txt`).
`--web` serves the browser page instead, `--mcp` runs the MCP stdio
server. Tests: `cargo test --release`.

**Python edition:**

```bat
cd python
python app.py
```

Python 3.10+, standard library only. A local page opens on 127.0.0.1.
Tests: run each file under `python/tests/` with `python3`.

## Disclaimer 免责声明

Disk cleanup and especially **partition operations can destroy data if
misused**. Back up important files before any partition change, read
every confirmation prompt, and never interrupt a running operation.
Real-device partition execution is disabled by default and gated
(verified backup, disk identity re-check, BitLocker state, typed
confirmation); it has been validated on virtual disks and in QEMU
WinPE, **not on real hardware system disks**. Super cleanup / rogue
deep clean can force-delete almost anything once you grant the gates —
that power is yours, and so is the responsibility. The software is
provided "as is", without warranty of any kind; the author is not
liable for data loss or damage arising from its use. See LICENSE for
the full terms (GPL-3.0 + Additional Non-Commercial Term).

磁盘清理、尤其是**分区操作，误用可能造成数据丢失**。分区变更前务必
备份重要文件，认真阅读每一道确认提示，运行中切勿中断。真机分区执行
默认禁用并有多重安全门（备份验证、磁盘身份复核、BitLocker 状态、
输入确认语）；已在虚拟盘与 QEMU WinPE 验证，**未在真机系统盘实跑**。
超级清理/流氓深度清理在你授权后几乎能强制删除任何文件——权力归你，
责任也归你。本软件按"原样"提供，不作任何担保；作者不对使用造成的
数据丢失或损坏负责。完整条款见 LICENSE（GPL-3.0 + 非商用附加条款）。
