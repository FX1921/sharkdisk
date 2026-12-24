# Design (Codex gpt-6.3-astra high, stepwise; step1-2 done, step3 relay 503 pending retry)

## Architecture (Codex step 1)
Five layers: GUI drag/one-click -> OperationPlan -> plan validation (simulate layout,
overlap/bounds/4K-align/BitLocker/volume locks, decide PE) -> execution engine
(shared Windows+WinPE core, GUI has no direct disk write) -> journal/rollback
(metadata backup, checkpoints, recovery). Manual drag and one-click extend share
one plan model, both free.

## Data move & power-loss (Codex step 2)
Order for C|Recovery|D extend: precheck+backup+BitLocker suspend -> shrink D from
left (move data right, offline) -> move Recovery right, verify -> extend C partition
then NTFS, verify boot/recovery. Journal written before data, block checksums,
flush barriers, idempotent resume, keep old copy until target verified, GPT main+
backup CRC. Journal != backup. Online: read/simulate, NTFS tail shrink/extend into
adjacent space. PE offline: left-shrink, move partition/Recovery, start-sector
change, system volume. Whole set in PE unified.

## Safety gates & testing (step 3 pending Codex retry; interim)
Virtual image files only in prototype; real-disk execution disabled. Gates before
any future real run: verified backup, BitLocker state + recovery key, SMART/bad
sectors, capacity reconciliation, disk identity re-check, plan simulation pass.
Rollback: journal + metadata backup; full data rollback only with independent backup.

## AOMEI feature feasibility
| Feature | Feasibility | Prototype |
|---|---|---|
| Resize/Move | Core, PE for left/move | engine move/resize tested on image |
| One-click adjust space | Plan generation, free | auto_extend_plan + GUI button |
| Split | Easy when tail free | engine split tested |
| Merge | Adjacent only, target empty first | engine merge tested |
| Clone disk | Sector/file copy + boot fix hard | image clone tested, boot fix TODO |
| Migrate OS | Hardest: BCD/EFI/driver | not in prototype, research phase |
| Free up space | Reuse disk-auditor scan | merged: scan + tick-to-clean tab |
| Check partition | chkdsk/fs verify wrapper | engine check() checksum verify |

## Merge: disk-auditor in (2026-12-16)
Scan/health/cleanup from disk-auditor merged into one SharkDisk:
clickable page (app.py + index.html, no CLI for humans) + MCP server
(mcp_server.py) for AI agents. Free-up-space feature = disk-auditor scan +
tick-to-clean. Confirm gates: cleanup_execute / partition_execute require
confirm=true; cleanup re-classifies at delete time, SAFE_CACHE_CANDIDATE
only; partition execution virtual-image only, real disk refused.

## Real partition layer (2026-12-16)
partition_real.py (read-only PowerShell inventory parser, byte-exact
plans, simulation, safety gates, diskpart/bcdedit generation) +
pe_executor.py (WinPE journaled relocation + GPT transition, dry-run
default, image-verified) + gpt_table.py + aomei_features.py (22-feature
AOMEI matrix, migrate-OS plan/virtual execute, recovery scan, repair,
convert). Design + honest boundaries: PE-DESIGN.md, FEATURES.md.
Real-device execution disabled by default, not yet validated on real
Windows/WinPE hardware.
