# PE execution design — real partition layer

Author: FX1921. GPL-3.0 + non-commercial term. Design reviewed stepwise
with Codex (gpt-6.3-astra, high reasoning, via eeyai) on 2026-12-16;
this document records the decisions adopted from that review. Where the
review and the original sketch disagreed, the review won.

## Maturity boundaries (honest status)

| Component | Status |
|---|---|
| `partition_real.py` discovery (PowerShell JSON) + planning + simulation + gates | Implemented; parser/plan/gates unit-tested with fake JSON on Linux. **Not yet run against real Windows PowerShell output.** |
| `pe_executor.py` on virtual image files | Implemented; end-to-end extend-C, power-loss resume, torn journal, corruption stop, rollback all tested on images. |
| Real-device execution in WinPE | Code path exists behind gates (`allow_device`, Windows-only, dry-run default) but is **disabled by default and NOT validated on real Windows/WinPE hardware**. Do not use on a disk you care about yet. |
| WinPE boot preparation | Command generation only; `prepare_pe_boot(execute=True)` refuses. |
| MBR execution | Refused. MBR discovery/planning and MBR<->GPT conversion on images only. |

## Transaction model (not a sequence of commands)

Extend C in `C | Recovery | D` by Δ, as a recoverable transaction:

1. **Shrink D's filesystem from the right first** (diskpart `shrink`),
   then relocate the shortened volume. There is no "shrink from left"
   primitive; user-facing `shrink_left` = right-shrink + move right.
   Shrink feasibility floor is `Get-PartitionSupportedSize.SizeMin`,
   not `size - used` (unmovable NTFS metadata, shadow copies, page/
   hiber files). Re-checked at gate time; Windows may still refuse.
2. **Raw block copies**, blockers right-to-left, memmove direction
   (backwards when moving right into overlap), `block_size <=
   displacement` so a block never overlaps its own source.
3. **GPT transition**: only first/last LBA of affected entries change;
   unique GUID, type GUID, attributes (e.g. Recovery
   `0x8000000000000001`), name and entry index are preserved. Diskpart
   delete+recreate is rejected for relocation (loses identity, WinRE
   registration, volume associations; its KB/MB units are not
   byte-exact). Write order: backup entries → backup header → primary
   entries → primary header → protective MBR, fsync between regions.
   This is **not atomic**: journal fingerprints of old/new tables
   decide recovery; neither copy is assumed authoritative.
4. **Extend target filesystem** (`diskpart extend filesystem`, since
   the boundary already moved), then verify GPT + payload hashes.
   Filesystem steps are interleaved, never a single final phase:
   shrink = fs first, extend = boundary first.

## Journal & crash consistency

Append-only JSON-lines, monotonic `seq`, per-record SHA-256 checksum,
fsync on every record. Torn final record tolerated; mid-journal
corruption = hard stop. Journal must live on independent persistent
media — never WinPE RAM drive `X:`, never solely on the disk being
modified (executor refuses `X:`).

Per block: `BLOCK_INTENT` (source SHA-256) fsynced **before** the
write → destination write + fsync → read-back verify → `BLOCK_COMMIT`
fsynced. Resume decision table:

| State | Action |
|---|---|
| Commit exists, destination hash matches | skip (verified) |
| Intent only, destination matches | commit it, continue |
| Intent only, source matches | recopy + verify |
| Neither matches | **STOP** — manual recovery / backup restore |
| Journal corrupt / identity changed / table matches no known state | **STOP** |

Never restart an overlapping move from byte zero: earlier writes may
already have overwritten original source sectors. "Keep the old copy
until verified" is impossible for in-place overlapping moves without
extra storage; the achievable invariant is that every uncommitted
block still has an intact source or a durable recovery copy.

Rollback ≠ resume ≠ restore. Automatic rollback is offered only
before the GPT transition with copies fully verified (reverse copy +
table snapshot restore). Partial copies must resume forward. After
the transition, resume forward or restore the independent backup.
**Never blindly restore the original GPT after data has moved** — it
can point Windows at stale locations and let it mount/repair them.
Journal is not a backup.

## Safety gates (any unknown = refusal)

All must pass, checked at plan time and again in the executor
immediately before the first write:

- explicit `confirm=True` (transaction-specific)
- verified-backup marker (acknowledgement only; a backup manifest /
  restore-test reference is future work)
- clean-shutdown confirmation (Fast Startup / hibernation / dirty
  NTFS make on-disk state lie)
- disk identity re-check: serial + exact size + partition style +
  GPT disk GUID; **every** partition (touched or not) still at its
  planned offset/size/GUID. Disk number is informational only — it
  differs between Windows and WinPE.
- BitLocker **fully decrypted** on affected partitions. Suspension is
  not decryption: sectors stay encrypted, protectors can re-arm
  across restarts. Suspended passes only with explicit
  `allow_suspended_bitlocker=True` + recovery key in hand. Unknown
  state (query failed) refuses. Recovery passwords are never stored
  in plan/journal/scripts.
- donor shrink still within current `SizeMin`
- healthy, mutually agreeing GPT copies before start
- refusals: ESP/MSR move or resize, dynamic disk (LDM), Storage
  Spaces, hybrid MBR/GPT, extended/logical MBR, unknown OEM types,
  MBR execution in this version

## WinPE staging & boot

- WinPE has no Python by default: stage a Python runtime + executor
  into the WIM or on independent boot media. Plan + journal + table
  snapshot on independent persistent media; recovery instructions and
  BitLocker recovery key accessible without the installed Windows.
- **One-time `bootsequence` is dangerous for partition work**: if
  power is lost mid-move, the one-time entry is consumed and the next
  boot goes to Windows against a half-moved disk. Prefer making PE
  the default entry until the transaction commits (restore Windows
  default after), or boot PE from USB. Generated commands include
  both; execution of bcdedit is refused in this version.
- Secure Boot requires a Microsoft-signed `boot.wim` (ADK WinPE).
- WinPE drive letters are not identifiers; identity is serial/size/
  GUIDs. Exclusive access is not automatic in PE (automount) — lock/
  dismount handling is required before real-device enablement.
- NTFS relocation: a clean offline NTFS volume is largely
  relocatable (cluster addressing is volume-relative), but the boot
  sector hidden-sectors field, backup boot sector, BCD device
  references, WinRE registration (`reagentc /info` after Recovery
  moves) and MountedDevices letters all need validation. The
  executor verifies and records; it does not blindly patch hidden
  sectors.
- Durability caveat: Python `flush`/`fsync` ≠ guaranteed media
  durability through OS/controller/USB-bridge caches. Real-device
  enablement needs documented Windows flush semantics and
  conservative device eligibility.

## What image tests prove — and do not

Proven: planner math, alignment, blocker order, copy direction,
journal resume/rollback logic, GPT CRC/transition, identity
preservation, payload-hash preservation (including payload at the
tail of the shrunk donor), gate refusals.

Not proven: real NTFS shrink/move behaviour, BitLocker interaction,
BCD/firmware boot transition, WinPE driver/automount behaviour,
storage-cache durability, PowerShell output shape on real Windows.
Those need a sacrificial real machine / VM with a real Windows
install before real-device execution is enabled by default.

## Implementation review round (Codex gpt-6.3-astra, xhigh)

Adversarial review of the executor code found 7 critical / 8 high / 4
medium issues; the copy primitive itself was judged sound. Fixed and
test-covered: torn-journal truncation before append; rollback binding
(plan/journal/snapshot/target), `ROLLBACK_STARTED` direction record,
rollback cutoff at `TABLE_INTENT`, rollback refusal after a real
filesystem shrink; resume classification of both GPT copies (old table
after `TABLE_COMMIT` stops); snapshot exact region lengths + digest
bound into the journal; protective MBR preserved byte-for-byte;
cross-operation copy-order validation; block-record geometry binding;
diskpart shrink geometry verification + intent reconciliation;
device-mode NTFS signature/extent checks; resume-aware preflight.

Physical-disk QEMU/WinPE validation (2026-12-17) closed several of
these: exclusive volume ownership is implemented
(WindowsVolumeSafety: automount disable + letter removal +
FSCTL_LOCK/DISMOUNT around the raw copy; IOCTL_DISK_UPDATE_PROPERTIES
+ automount scrub/enable + rescan + extent re-verification + letter
assignment before fs_extend) and filesystem-level shrink/extend is
verified against NTFS total-sectors. Two resume bugs found by that
validation are fixed: fs-size probing must use the partition's
current GPT offset (not the plan's from_offset after a move), and
post-TABLE_COMMIT resume must not re-verify committed copy blocks
(remounted NTFS legitimately rewrites metadata). A stale-extent
remount corrupting a moved partition was reproduced and is now
guarded by the extent check.

Follow-up VM validation (2026-12-17, reports in the validation
workspace) closed, in QEMU/WinPE only: Rust PE executor parity
(physical-disk scenario, journal cross-compatible with Python);
4Kn expand over NVMe 4096/4096 (device sector-size verification and
NTFS BPB-unit fixes); cache durability at three kill -9 writeback
points with flush-ordering fixes (guest-crash ordering only — host
power-loss/volatile-cache durability is not proven by kill -9);
Windows Server 2025 booting after an expand move with WinRE/BCD
intact; BitLocker data volume: protection-on gate refusal and
suspended same-size raw move (disk must be offlined before raw copy —
lock/dismount does not detach the FVE filter) with resume/lock/
unlock and hashes intact, one stale FVE metadata index chkdsk
caveat after the suspended move.

Still blocking real-device enablement by default (by design, not
oversight): validation on real hardware with a sacrificial disk,
USB bridges, OS-volume BitLocker moves, and true host power-loss
storage durability.
