"""Real-disk partition layer (Windows read-only inventory + plan generation).

Scope and safety contract
-------------------------
- Inventory is READ-ONLY: PowerShell Get-Disk / Get-Partition / Get-Volume /
  Get-BitLockerVolume, parsed from JSON into a unified model. The parser is
  pure and testable on Linux with injected fake JSON; only
  read_real_layout() actually spawns PowerShell, and only on Windows.
- This module NEVER writes to a disk. It generates plans (byte-exact),
  simulates them, checks safety gates, and renders diskpart / bcdedit
  command text for review. Execution lives in pe_executor.py (WinPE side)
  and defaults to dry-run there too. PE boot preparation here is
  generation-only: prepare_pe_boot(execute=True) refuses in this version.
- Plans bind the disk identity (serial + size + style + partition GUIDs /
  offsets) so the executor can re-verify it is touching the planned disk.

Author: FX1921. GPL-3.0 with Additional Non-Commercial Term (see LICENSE).
Stdlib only.
"""
import copy
import hashlib
import json
import os
import re
import subprocess
import sys
import time

try:
    from hidden_process import run_hidden
except ImportError:  # loose script from another cwd
    sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent))
    from hidden_process import run_hidden

MIB = 1024 * 1024
ALIGN = MIB            # preferred alignment for new partition boundaries
MIN_ALIGN = 4096       # hard floor (4K-native sector) for any new boundary
PLAN_VERSION = 1

# GPT partition type GUIDs (well-known, from UEFI spec / Microsoft docs)
GPT_ESP = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
GPT_MSR = "e3c9e316-0b5c-4db8-817d-f92df00215ae"
GPT_BASIC = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"
GPT_RECOVERY = "de94bba4-06d1-4d40-a16a-bfd50179d6ac"
GPT_LDM_METADATA = "5808c8aa-7e8f-42e0-85d2-e1e90434cfb3"
GPT_LDM_DATA = "af9b60a0-1431-4f62-bc68-3311714a69ad"
GPT_STORAGE_SPACES = "e75caf8f-f680-4cee-afa3-b001e56efc2d"

# Partition types we refuse to move/resize in this version: moving the ESP
# invalidates firmware NVRAM boot entries; MSR has no filesystem to verify;
# dynamic-disk (LDM) and Storage Spaces layouts are not plain partition
# tables at all, so raw moves would corrupt their metadata.
REFUSE_MOVE_TYPES = {GPT_ESP, GPT_MSR, GPT_LDM_METADATA, GPT_LDM_DATA,
                     GPT_STORAGE_SPACES}

# --------------------------------------------------------------------------
# Executor primitives + execution-environment grading.
#
# The executor knows ONLY these five primitives; feature generators
# (extend / allocate / queue items) compose them. That split is what
# removes the old "left-donor allocate is plan-only" debt: shrink_right
# and extend_left are primitives like the other three, not a special
# kind the executor has to learn separately.
#
# Every op carries exec_env = the MINIMUM environment that may run it:
#   online          running Windows can do it (diskpart shrink/extend
#                   of an NTFS volume whose start offset does not move)
#   native-restart  start offset of a data partition moves: a mounted
#                   volume must not be raw-copied online, but no boot
#                   component is involved, so a reboot-scheduled
#                   executor suffices in principle (WinPE also
#                   satisfies this tier; it is a superset)
#   winpe           start offset of the Windows/Recovery/system
#                   partition moves, or the filesystem is not one
#                   diskpart can resize online: offline WinPE only
# Grading is recomputed from op + partition identity at validation
# time (validate_exec_env), never trusted from plan JSON, so editing
# exec_env down cannot smuggle an op into a weaker environment.
# --------------------------------------------------------------------------
EXEC_ENVS = ("online", "native-restart", "winpe")
EXEC_ENV_RANK = {name: i for i, name in enumerate(EXEC_ENVS)}
PRIMITIVE_OPS = ("shrink_left", "shrink_right", "move",
                 "extend_left", "extend_right")
COPY_OPS = ("shrink_left", "move", "extend_left")
FS_SHRINK_OPS = ("shrink_left", "shrink_right")
FS_EXTEND_OPS = ("extend_left", "extend_right")


class PlanError(ValueError):
    """Plan generation / validation failure with a human-readable reason."""


def _part_field(partition, key, default=None):
    if partition is None:
        return default
    if isinstance(partition, dict):
        return partition.get(key, default)
    return getattr(partition, key, default)


def classify_exec_env(op, partition=None):
    """(exec_env, reason) for one primitive op. `partition` is the
    RealPartition or layout dict the op touches (role/boot/fs decide
    the tier); without it the op's own fs field is the only evidence
    and start-moving ops grade winpe (unknown = stronger tier)."""
    kind = op.get("op")
    if kind not in PRIMITIVE_OPS:
        raise PlanError(f"unknown primitive op {kind!r}")
    fs = _part_field(partition, "fs", op.get("fs"))
    if kind in ("shrink_right", "extend_right"):
        if fs is not None and str(fs).upper() == "NTFS":
            return ("online",
                    f"{kind}: diskpart resizes an NTFS volume online; "
                    f"start offset does not move")
        if fs is None:
            return ("native-restart",
                    f"{kind}: filesystem unknown, cannot prove the "
                    f"online diskpart path; reboot-scheduled minimum")
        return ("winpe",
                f"{kind}: filesystem {fs} is not resizable by "
                f"diskpart online; offline WinPE minimum")
    # Start-offset-changing primitives: raw relocation.
    role = _part_field(partition, "role")
    if callable(role):
        role = role()
    type_guid = _norm_guid(_part_field(partition, "type_guid"))
    if _part_field(partition, "is_boot") or \
            _part_field(partition, "is_system") or \
            role in ("Windows", "Recovery", "ESP", "MSR") or \
            type_guid in REFUSE_MOVE_TYPES or \
            type_guid == GPT_RECOVERY:
        return ("winpe",
                f"{kind}: start offset of a boot/system/recovery "
                f"partition moves; offline WinPE only")
    if partition is None:
        return ("winpe",
                f"{kind}: partition identity unknown; grading to "
                f"the strongest tier rather than guessing")
    return ("native-restart",
            f"{kind}: start offset of a data partition moves; a "
            f"mounted volume must not be raw-copied online, but no "
            f"boot component is involved (reboot-scheduled "
            f"executor minimum, WinPE satisfies it)")


def group_exec_env(ops):
    """Contiguous exec_env groups in op order. Contiguity matters:
    groups are scheduling phases, and an online op that depends on a
    preceding winpe op must not be pulled ahead of it."""
    groups = []
    for i, op in enumerate(ops):
        env = op.get("exec_env")
        if env not in EXEC_ENV_RANK:
            raise PlanError(f"op {i} ({op.get('op')} {op.get('ref')}) "
                            f"has no valid exec_env")
        if groups and groups[-1]["exec_env"] == env:
            groups[-1]["op_indexes"].append(i)
            groups[-1]["ops"].append(
                f"{op['op']}:{op.get('ref')}")
        else:
            groups.append({"exec_env": env, "op_indexes": [i],
                           "ops": [f"{op['op']}:{op.get('ref')}"]})
    return groups


def required_exec_env(ops):
    if not ops:
        return "online"
    return max((op["exec_env"] for op in ops),
               key=lambda e: EXEC_ENV_RANK[e])


def annotate_exec_env(plan, partitions=None):
    """Stamp exec_env + reason on every op and the grouped summary on
    the plan. partitions: RealPartition list or layout dicts used to
    resolve each op's partition; defaults to plan initial_layout."""
    if partitions is None:
        partitions = plan.get("initial_layout") or []
    by_number, by_guid = {}, {}
    for p in partitions:
        by_number[_part_field(p, "number")] = p
        guid = _norm_guid(_part_field(p, "unique_guid"))
        if guid:
            by_guid[guid] = p
    for op in plan["ops"]:
        part = by_guid.get(_norm_guid(op.get("unique_guid"))) or \
            by_number.get(op.get("partition"))
        env, reason = classify_exec_env(op, part)
        op["exec_env"] = env
        op["exec_env_reason"] = reason
    plan["exec_env_groups"] = group_exec_env(plan["ops"])
    plan["required_exec_env"] = required_exec_env(plan["ops"])
    return plan


def validate_exec_env(plan, current_disk=None):
    """Recompute grading and compare with what the plan claims.
    Legacy plans without exec_env are graded by derivation (safe:
    nothing is trusted). A claimed tier weaker/stronger than the
    recomputed one, or a stale group summary, is a refusal — the
    summary drives which environment Apply schedules, so it must not
    be editable independently of the ops. When current_disk is given
    its fresh partition flags (boot/system/fs) decide, not the
    plan-time layout copy."""
    partitions = current_disk.partitions if current_disk is not None \
        else (plan.get("initial_layout") or [])
    probe = {"ops": copy.deepcopy(plan["ops"])}
    annotate_exec_env(probe, partitions)
    for claimed, derived in zip(plan["ops"], probe["ops"]):
        if "exec_env" in claimed and \
                claimed["exec_env"] != derived["exec_env"]:
            raise PlanError(
                f"exec_env tamper/stale: {claimed['op']} "
                f"{claimed.get('ref')} claims "
                f"{claimed['exec_env']!r}, recomputed "
                f"{derived['exec_env']!r}; re-plan")
    if "exec_env_groups" in plan and \
            plan["exec_env_groups"] != probe["exec_env_groups"]:
        raise PlanError("exec_env_groups do not match the ops; re-plan")
    if "required_exec_env" in plan and \
            plan["required_exec_env"] != probe["required_exec_env"]:
        raise PlanError("required_exec_env does not match the ops; "
                        "re-plan")
    return {"required_exec_env": probe["required_exec_env"],
            "exec_env_groups": probe["exec_env_groups"],
            "op_exec_envs": [o["exec_env"] for o in probe["ops"]]}


def validate_copy_order_ops(ops):
    """Queue-layer copy-order validation: an earlier copy's
    destination must not overwrite a later copy's source (per-copy
    memmove logic cannot see across ops). Runs at queue Apply /
    plan validation, before any executor step exists."""
    copies = [op for op in ops if op.get("copy_length")]
    for i, a in enumerate(copies):
        a_dst = (a["copy_dst"], a["copy_dst"] + a["copy_length"])
        for b in copies[i + 1:]:
            b_src = (b["copy_src"], b["copy_src"] + b["copy_length"])
            if a_dst[0] < b_src[1] and b_src[0] < a_dst[1]:
                raise PlanError(
                    f"unsafe copy order: {a['ref']} destination "
                    f"{a_dst} overwrites {b['ref']} source {b_src} "
                    f"before it is copied; re-plan with safe ordering")
    return True


def validate_op_phase_order(ops):
    """Per-partition phase order inside one transaction. The executor
    compiles fs_shrink -> copies -> table -> fs_extend, so a queue
    whose per-partition order regresses (extend then shrink, move
    after extend_left) would not execute with queue semantics and is
    refused at Apply. At most one shrink and one extend primitive
    per partition: duplicate fs steps would share one journal tag
    and one probe target."""
    phase = {"shrink_right": 0, "shrink_left": 1, "move": 1,
             "extend_left": 2, "extend_right": 2}
    seen_phase, shrinks, extends = {}, set(), set()
    for op in ops:
        kind = op.get("op")
        if kind not in PRIMITIVE_OPS:
            raise PlanError(f"unknown primitive op {kind!r}")
        num = op.get("partition")
        if phase[kind] < seen_phase.get(num, 0):
            raise PlanError(
                f"op phase regression on partition #{num}: {kind} "
                f"after a later-phase op in the same transaction; "
                f"split the queue into separate Applies")
        seen_phase[num] = max(seen_phase.get(num, 0), phase[kind])
        if kind in FS_SHRINK_OPS:
            if num in shrinks:
                raise PlanError(
                    f"partition #{num}: two shrink primitives in one "
                    f"transaction; split the queue")
            shrinks.add(num)
        if kind in FS_EXTEND_OPS:
            if num in extends:
                raise PlanError(
                    f"partition #{num}: two extend primitives in one "
                    f"transaction; split the queue")
            extends.add(num)
    return True


# --------------------------------------------------------------------------
# BCD / ESP template assets (templates/ + manifest.json).
#
# Boot command text and ESP layout parameters live in versioned
# template files, not assembled inline in code: each template is
# sha256-pinned in manifest.json and verified on load, so a template
# change is a reviewed asset change with a version bump, and a
# corrupted/tampered template refuses instead of generating boot
# commands nobody reviewed. Rendering substitutes @TOKEN@ values and
# refuses leftover tokens.
# --------------------------------------------------------------------------
TEMPLATE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "templates")


def boot_template_manifest(template_dir=None):
    path = os.path.join(template_dir or TEMPLATE_DIR, "manifest.json")
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def load_boot_template(name, template_dir=None):
    """Load + verify one template asset. Returns the template dict
    with a `_template` meta entry {name, version, sha256} that plans
    embed, binding the generated commands to the asset version."""
    template_dir = template_dir or TEMPLATE_DIR
    manifest = boot_template_manifest(template_dir)
    entry = (manifest.get("templates") or {}).get(name)
    if entry is None:
        raise PlanError(f"unknown boot template {name!r}; available: "
                        f"{sorted(manifest.get('templates') or {})}")
    # Template file names come from the manifest; never let one
    # escape the template directory.
    if os.path.basename(entry["file"]) != entry["file"]:
        raise PlanError(f"boot template {name}: unsafe file entry "
                        f"{entry['file']!r}")
    path = os.path.join(template_dir, entry["file"])
    with open(path, "rb") as fh:
        blob = fh.read()
    digest = hashlib.sha256(blob).hexdigest()
    if digest != entry.get("sha256"):
        raise PlanError(
            f"boot template {name} sha256 mismatch (manifest "
            f"{entry.get('sha256')}, file {digest}); refusing to "
            f"generate boot commands from an unverified template")
    template = json.loads(blob.decode("utf-8"))
    if template.get("name") != name or \
            template.get("version") != entry.get("version"):
        raise PlanError(f"boot template {name}: name/version inside "
                        f"the file do not match the manifest")
    template["_template"] = {"name": name,
                             "version": entry["version"],
                             "sha256": digest}
    return template


def render_template_text(text, values):
    out = str(text)
    for key, value in values.items():
        out = out.replace(f"@{key}@", str(value))
    leftover = re.findall(r"@[A-Z0-9_]+@", out)
    if leftover:
        raise PlanError(f"template token(s) {sorted(set(leftover))} "
                        f"not supplied; refusing partial render")
    return out


def render_template_lines(lines, values):
    return [render_template_text(line, values) for line in lines]


# --------------------------------------------------------------------------
# Unified model
# --------------------------------------------------------------------------

def _norm_guid(g):
    return str(g).strip().strip("{}").lower() if g else None


class RealPartition:
    def __init__(self, number, offset, size, name="", drive_letter=None,
                 fs=None, label=None, used_bytes=None, type_guid=None,
                 unique_guid=None, mbr_type=None, is_system=False,
                 is_boot=False, is_hidden=False, is_active=False,
                 bitlocker=None, supported_size_min=None,
                 supported_size_max=None, fs_size_bytes=None):
        self.number = number
        self.offset = int(offset)
        self.size = int(size)
        self.name = name or ""
        self.drive_letter = (drive_letter or None)
        if self.drive_letter:
            self.drive_letter = str(self.drive_letter).rstrip(":").upper()
        self.fs = fs
        self.label = label
        self.used_bytes = used_bytes
        self.type_guid = _norm_guid(type_guid)
        self.unique_guid = _norm_guid(unique_guid)
        self.mbr_type = mbr_type
        self.is_system = bool(is_system)
        self.is_boot = bool(is_boot)
        self.is_hidden = bool(is_hidden)
        self.is_active = bool(is_active)
        # bitlocker: None (unknown/not queried) or dict with
        # volume_status / protection_status / encryption_pct / lock_status
        self.bitlocker = bitlocker
        # Get-PartitionSupportedSize: the only trustworthy shrink floor.
        # used_bytes alone is necessary, not sufficient (unmovable NTFS
        # metadata, shadow copies, page/hiber files near the tail).
        self.supported_size_min = supported_size_min
        self.supported_size_max = supported_size_max
        # Get-Volume Size: actual filesystem size (may lag partition
        # size after a table transition until fs_extend runs).
        self.fs_size_bytes = fs_size_bytes

    @property
    def end(self):
        return self.offset + self.size

    @property
    def ref(self):
        """Human reference: drive letter, else role (ESP/MSR/Recovery),
        else #number. Identity never rests on this; GUIDs/offsets do."""
        if self.drive_letter:
            return self.drive_letter
        role = self.role()
        return role if role != "Data" else f"#{self.number}"

    def role(self):
        if self.type_guid == GPT_ESP:
            return "ESP"
        if self.type_guid == GPT_MSR:
            return "MSR"
        if self.type_guid == GPT_RECOVERY:
            return "Recovery"
        if self.type_guid in (GPT_LDM_METADATA, GPT_LDM_DATA):
            return "DynamicDisk"
        if self.type_guid == GPT_STORAGE_SPACES:
            return "StorageSpaces"
        if self.is_boot:
            return "Windows"
        return "Data"

    def bitlocker_state(self):
        """'off' | 'suspended' | 'active' | 'unknown'.

        Suspended = fully encrypted but protection off (protectors cleared);
        that is the only encrypted state in which offsets may change.
        """
        bl = self.bitlocker
        if bl is None:
            return "unknown"
        vs = str(bl.get("volume_status") or "")
        ps = str(bl.get("protection_status") or "")
        if vs.lower().startswith("fullydecrypted") or \
                (bl.get("encryption_pct") in (0, 0.0) and
                 ps.lower() == "off"):
            return "off"
        if ps.lower() == "off" and vs:
            return "suspended"
        if ps.lower() == "on":
            return "active"
        # Locked FVE volume in WinPE: manage-bde reports Conversion/
        # Protection as Unknown, but Lock Status Locked + FVE metadata
        # proves encryption with protection on (observed 2026-12-17
        # winboot blcheck). Classify active so the gate message is
        # truthful; unknown also refused, but for the wrong reason.
        if str(bl.get("lock_status") or "").lower() == "locked":
            return "active"
        return "unknown"

    def to_dict(self):
        return {
            "number": self.number, "offset": self.offset, "size": self.size,
            "name": self.name, "drive_letter": self.drive_letter,
            "fs": self.fs, "label": self.label,
            "used_bytes": self.used_bytes, "type_guid": self.type_guid,
            "unique_guid": self.unique_guid, "mbr_type": self.mbr_type,
            "is_system": self.is_system, "is_boot": self.is_boot,
            "is_hidden": self.is_hidden, "is_active": self.is_active,
            "bitlocker": self.bitlocker, "role": self.role(),
            "supported_size_min": self.supported_size_min,
            "supported_size_max": self.supported_size_max,
            "fs_size_bytes": self.fs_size_bytes,
        }

    @classmethod
    def from_dict(cls, d):
        return cls(
            number=d["number"], offset=d["offset"], size=d["size"],
            name=d.get("name", ""), drive_letter=d.get("drive_letter"),
            fs=d.get("fs"), label=d.get("label"),
            used_bytes=d.get("used_bytes"), type_guid=d.get("type_guid"),
            unique_guid=d.get("unique_guid"), mbr_type=d.get("mbr_type"),
            is_system=d.get("is_system", False), is_boot=d.get("is_boot", False),
            is_hidden=d.get("is_hidden", False),
            is_active=d.get("is_active", False),
            bitlocker=d.get("bitlocker"),
            supported_size_min=d.get("supported_size_min"),
            supported_size_max=d.get("supported_size_max"),
            fs_size_bytes=d.get("fs_size_bytes"))


class RealDisk:
    def __init__(self, number, size_bytes, partition_style, model="",
                 serial="", logical_sector_size=512,
                 physical_sector_size=512, bus_type="", is_boot=False,
                 is_system=False, health="", disk_guid=None, partitions=None):
        self.number = number
        self.size_bytes = int(size_bytes)
        self.partition_style = str(partition_style or "RAW").upper()
        self.model = model or ""
        self.serial = (serial or "").strip()
        self.logical_sector_size = int(logical_sector_size or 512)
        self.physical_sector_size = int(physical_sector_size or 512)
        self.bus_type = bus_type or ""
        self.is_boot = bool(is_boot)
        self.is_system = bool(is_system)
        self.health = health or ""
        self.disk_guid = _norm_guid(disk_guid)
        self.partitions = sorted(partitions or [], key=lambda p: p.offset)

    def identity(self):
        """Fields bound into a plan and re-checked before execution."""
        return {
            "disk_number_at_plan_time": self.number,  # informational only;
            # disk numbers can change between Windows and WinPE, so identity
            # rests on serial + size + style + partition GUIDs/offsets.
            "serial": self.serial,
            "size_bytes": self.size_bytes,
            "partition_style": self.partition_style,
            "model": self.model,
            "disk_guid": self.disk_guid,
            "logical_sector_size": self.logical_sector_size,
        }

    def find(self, ref):
        """Find partition by drive letter ('C'), number (3 / '#3'), or GUID."""
        if isinstance(ref, int):
            for p in self.partitions:
                if p.number == ref:
                    return p
            raise PlanError(f"partition #{ref} not found")
        r = str(ref).strip().rstrip(":")
        if r.startswith("#"):
            return self.find(int(r[1:]))
        if len(r) == 1 and r.isalpha():
            for p in self.partitions:
                if p.drive_letter == r.upper():
                    return p
            raise PlanError(f"drive letter {r.upper()}: not found on disk "
                            f"{self.number}")
        g = _norm_guid(r)
        for p in self.partitions:
            if p.unique_guid == g:
                return p
        raise PlanError(f"partition {ref!r} not found")

    def to_dict(self):
        return {
            "number": self.number, "size_bytes": self.size_bytes,
            "partition_style": self.partition_style, "model": self.model,
            "serial": self.serial,
            "logical_sector_size": self.logical_sector_size,
            "physical_sector_size": self.physical_sector_size,
            "bus_type": self.bus_type, "is_boot": self.is_boot,
            "is_system": self.is_system, "health": self.health,
            "disk_guid": self.disk_guid,
            "partitions": [p.to_dict() for p in self.partitions],
        }

    @classmethod
    def from_dict(cls, d):
        return cls(
            number=d["number"], size_bytes=d["size_bytes"],
            partition_style=d["partition_style"], model=d.get("model", ""),
            serial=d.get("serial", ""),
            logical_sector_size=d.get("logical_sector_size", 512),
            physical_sector_size=d.get("physical_sector_size", 512),
            bus_type=d.get("bus_type", ""), is_boot=d.get("is_boot", False),
            is_system=d.get("is_system", False), health=d.get("health", ""),
            disk_guid=d.get("disk_guid"),
            partitions=[RealPartition.from_dict(p)
                        for p in d.get("partitions", [])])


# --------------------------------------------------------------------------
# Windows inventory: PowerShell generation (read-only) + JSON parser
# --------------------------------------------------------------------------

def powershell_inventory_script():
    """Read-only inventory script. Emits one JSON document on stdout.

    BitLocker query is best-effort (module/admin may be absent -> null, and
    the safety gate then treats state as 'unknown' and refuses). Only key
    protector TYPES are collected, never recovery key material.
    """
    return r"""
$ErrorActionPreference = 'Stop'
$disks = @(Get-Disk | ForEach-Object {
  [pscustomobject]@{
    Number = $_.Number; FriendlyName = $_.FriendlyName
    SerialNumber = $_.SerialNumber; Size = [int64]$_.Size
    PartitionStyle = [string]$_.PartitionStyle
    LogicalSectorSize = $_.LogicalSectorSize
    PhysicalSectorSize = $_.PhysicalSectorSize
    BusType = [string]$_.BusType; IsBoot = [bool]$_.IsBoot
    IsSystem = [bool]$_.IsSystem; HealthStatus = [string]$_.HealthStatus
    Guid = if ($_.Guid) { [string]$_.Guid } else { $null }
  }})
$parts = @(Get-Partition | ForEach-Object {
  [pscustomobject]@{
    DiskNumber = $_.DiskNumber; PartitionNumber = $_.PartitionNumber
    Offset = [int64]$_.Offset; Size = [int64]$_.Size
    Type = [string]$_.Type
    GptType = if ($_.GptType) { [string]$_.GptType } else { $null }
    Guid = if ($_.Guid) { [string]$_.Guid } else { $null }
    DriveLetter = if ($_.DriveLetter) { [string]$_.DriveLetter } else { $null }
    AccessPaths = @($_.AccessPaths | ForEach-Object { [string]$_ })
    IsSystem = [bool]$_.IsSystem; IsBoot = [bool]$_.IsBoot
    IsHidden = [bool]$_.IsHidden; IsActive = [bool]$_.IsActive
    MbrType = $_.MbrType
  }})
$supported = @{}
Get-Partition | ForEach-Object {
  try {
    $sz = Get-PartitionSupportedSize -DiskNumber $_.DiskNumber -PartitionNumber $_.PartitionNumber
    $supported["$($_.DiskNumber):$($_.PartitionNumber)"] = [pscustomobject]@{
      SizeMin = [int64]$sz.SizeMin; SizeMax = [int64]$sz.SizeMax }
  } catch { }
}
$vols = @(Get-Volume | ForEach-Object {
  [pscustomobject]@{
    DriveLetter = if ($_.DriveLetter) { [string]$_.DriveLetter } else { $null }
    FileSystem = [string]$_.FileSystem; FileSystemLabel = $_.FileSystemLabel
    Size = [int64]$_.Size; SizeRemaining = [int64]$_.SizeRemaining
    HealthStatus = [string]$_.HealthStatus; UniqueId = [string]$_.UniqueId
    Path = [string]$_.Path
  }})
$bl = $null
try {
  $bl = @(Get-BitLockerVolume | ForEach-Object {
    [pscustomobject]@{
      MountPoint = [string]$_.MountPoint
      VolumeStatus = [string]$_.VolumeStatus
      ProtectionStatus = [string]$_.ProtectionStatus
      EncryptionPercentage = $_.EncryptionPercentage
      LockStatus = [string]$_.LockStatus
      KeyProtectorTypes = @($_.KeyProtector | ForEach-Object { [string]$_.KeyProtectorType })
    }})
} catch { $bl = $null }
[pscustomobject]@{ disks = $disks; partitions = $parts; volumes = $vols;
                   bitlocker = $bl; supported_sizes = $supported } |
  ConvertTo-Json -Depth 5
""".strip()


def _as_list(v):
    """PowerShell ConvertTo-Json collapses 1-element arrays to an object
    (older versions) and empty arrays to null; normalize all three."""
    if v is None:
        return []
    if isinstance(v, list):
        return v
    return [v]


def _norm_mount(s):
    """Normalize a mount point / access path for matching: 'C:' and
    '\\\\?\\Volume{guid}\\' forms both survive, case/trailing slash do
    not matter. Letterless volumes are identified by volume-GUID path
    (fix #6: they must not slip past the BitLocker gate)."""
    if not s:
        return None
    return str(s).strip().rstrip("\\").upper()


def parse_inventory(data):
    """Parse inventory JSON (str or dict) -> list[RealDisk]. Pure function."""
    if isinstance(data, (str, bytes)):
        data = json.loads(data)
    if not isinstance(data, dict) or "disks" not in data:
        raise PlanError("inventory JSON missing 'disks'")
    vols_by_letter = {}
    vols_by_path = {}
    for v in _as_list(data.get("volumes")):
        letter = v.get("DriveLetter")
        if letter:
            vols_by_letter[str(letter).rstrip(":").upper()] = v
        for key in (v.get("Path"), v.get("UniqueId")):
            norm = _norm_mount(key)
            if norm:
                vols_by_path[norm] = v
    bl_by_mount = {}
    for b in _as_list(data.get("bitlocker")):
        mp = _norm_mount(b.get("MountPoint"))
        if mp:
            # 'C:' key also reachable as bare 'C' for letter matching.
            bl_by_mount[mp] = {
                "volume_status": b.get("VolumeStatus"),
                "protection_status": b.get("ProtectionStatus"),
                "encryption_pct": b.get("EncryptionPercentage"),
                "lock_status": b.get("LockStatus"),
                "key_protector_types": _as_list(b.get("KeyProtectorTypes")),
            }
            if mp.endswith(":"):
                bl_by_mount[mp[:-1]] = bl_by_mount[mp]
    supported = data.get("supported_sizes") or {}
    parts_by_disk = {}
    for p in _as_list(data.get("partitions")):
        parts_by_disk.setdefault(p.get("DiskNumber"), []).append(p)
    disks = []
    for d in _as_list(data["disks"]):
        parts = []
        for p in parts_by_disk.get(d.get("Number"), []):
            letter = p.get("DriveLetter")
            access_paths = [_norm_mount(a)
                            for a in _as_list(p.get("AccessPaths"))]
            vol = vols_by_letter.get(
                str(letter).rstrip(":").upper()) if letter else None
            if vol is None:
                for ap in access_paths:
                    if ap in vols_by_path:
                        vol = vols_by_path[ap]
                        break
            # BitLocker match by letter OR volume-GUID access path, so
            # an encrypted letterless volume is seen by the gate.
            bitlocker = None
            candidates = list(access_paths)
            if letter:
                candidates.append(str(letter).rstrip(":").upper())
            if vol is not None:
                candidates += [_norm_mount(vol.get("Path")),
                               _norm_mount(vol.get("UniqueId"))]
            for cand in candidates:
                if cand and cand in bl_by_mount:
                    bitlocker = bl_by_mount[cand]
                    break
            used = None
            if vol is not None and vol.get("Size") is not None and \
                    vol.get("SizeRemaining") is not None:
                used = int(vol["Size"]) - int(vol["SizeRemaining"])
            parts.append(RealPartition(
                number=p.get("PartitionNumber"),
                offset=p.get("Offset", 0), size=p.get("Size", 0),
                name=p.get("Type") or "",
                drive_letter=letter,
                fs=(vol or {}).get("FileSystem") or None,
                label=(vol or {}).get("FileSystemLabel"),
                used_bytes=used,
                type_guid=p.get("GptType"),
                unique_guid=p.get("Guid"),
                mbr_type=p.get("MbrType"),
                is_system=p.get("IsSystem", False),
                is_boot=p.get("IsBoot", False),
                is_hidden=p.get("IsHidden", False),
                is_active=p.get("IsActive", False),
                bitlocker=bitlocker,
                supported_size_min=(supported.get(
                    f"{p.get('DiskNumber')}:{p.get('PartitionNumber')}")
                    or {}).get("SizeMin"),
                supported_size_max=(supported.get(
                    f"{p.get('DiskNumber')}:{p.get('PartitionNumber')}")
                    or {}).get("SizeMax"),
                fs_size_bytes=(int(vol["Size"])
                               if vol is not None
                               and vol.get("Size") is not None else None)))
        disks.append(RealDisk(
            number=d.get("Number"), size_bytes=d.get("Size", 0),
            partition_style=d.get("PartitionStyle"),
            model=d.get("FriendlyName", ""), serial=d.get("SerialNumber", ""),
            logical_sector_size=d.get("LogicalSectorSize", 512),
            physical_sector_size=d.get("PhysicalSectorSize", 512),
            bus_type=d.get("BusType", ""), is_boot=d.get("IsBoot", False),
            is_system=d.get("IsSystem", False),
            health=d.get("HealthStatus", ""), disk_guid=d.get("Guid"),
            partitions=parts))
    return disks


def read_real_layout(runner=None):
    """Windows only: run the read-only inventory script, return [RealDisk].

    runner(cmd_list) -> stdout str is injectable for tests. On non-Windows
    without an injected runner this refuses (there is no Get-Disk here, and
    silently returning fake data would be worse than failing)."""
    if runner is None:
        if os.name != "nt":
            raise PlanError(
                "read_real_layout requires Windows (Get-Disk/Get-Partition); "
                "on this platform inject fake JSON via parse_inventory()")
        def runner(cmd):
            out = run_hidden(cmd, capture_output=True, text=True,
                                 timeout=120, stdin=subprocess.DEVNULL)
            if out.returncode != 0:
                raise PlanError(f"PowerShell inventory failed: "
                                f"{out.stderr.strip()[:500]}")
            return out.stdout
    stdout = runner(["powershell.exe", "-WindowStyle", "Hidden",
                     "-NoProfile", "-NonInteractive",
                     "-Command", powershell_inventory_script()])
    return parse_inventory(stdout)


# --------------------------------------------------------------------------
# Layout validation / simulation
# --------------------------------------------------------------------------

def validate_layout(partitions, disk_size, require_align=False):
    """Raise PlanError on overlap / out-of-bounds / bad sizes. partitions:
    iterable of RealPartition-like objects with offset/size/ref."""
    prev_end = 0
    for p in sorted(partitions, key=lambda x: x.offset):
        if p.size <= 0:
            raise PlanError(f"{p.ref}: size must be > 0")
        if p.offset < 0 or p.end > disk_size:
            raise PlanError(f"{p.ref}: [{p.offset}, {p.end}) out of bounds "
                            f"for disk size {disk_size}")
        if p.offset < prev_end:
            raise PlanError(f"{p.ref}: overlaps previous partition "
                            f"(offset {p.offset} < {prev_end})")
        if require_align and p.offset % MIN_ALIGN:
            raise PlanError(f"{p.ref}: offset {p.offset} not "
                            f"{MIN_ALIGN}-aligned")
        prev_end = p.end
    return True


def _align_up(n, a=ALIGN):
    return (n + a - 1) // a * a


def _check_movable(p, what="move"):
    if p.type_guid in REFUSE_MOVE_TYPES:
        raise PlanError(
            f"{p.ref} is {p.role()} ({p.type_guid}); refusing to {what} it "
            f"in this version (firmware/metadata risk, see PE-DESIGN.md)")
    if p.bitlocker_state() == "active":
        raise PlanError(
            f"{p.ref}: BitLocker protection is ON; suspend protection "
            f"(and confirm the recovery key is saved) before changing "
            f"offsets, or decrypt first")
    if p.bitlocker_state() == "unknown" and p.drive_letter:
        # Unknown only blocks at gate time for lettered volumes we could
        # have queried; plan generation records a warning instead. The
        # gate (check_gates) is the hard stop.
        pass


# --------------------------------------------------------------------------
# Plan generation: one-click extend (shrink donor left, move blockers,
# extend target) at real byte offsets. Generalizes engine.auto_extend_plan.
# --------------------------------------------------------------------------

def plan_extend(disk, target_ref, donor_ref, amount_bytes,
                headroom_bytes=2 * 1024 ** 3, min_partition_bytes=64 * MIB):
    """Build (but do not execute) an extend plan. Returns plan dict.

    Order of ops mirrors the data-safety argument in PE-DESIGN.md:
    shrink donor from the left first (its data shifts right into its own
    tail), then move blockers right-to-left into freed space, then extend
    the target. Every intermediate layout is simulated and validated.
    """
    if isinstance(amount_bytes, bool) or not isinstance(amount_bytes, int) \
            or amount_bytes <= 0:
        raise PlanError("amount_bytes must be a positive int")
    amount = _align_up(amount_bytes)
    target = disk.find(target_ref)
    donor = disk.find(donor_ref)
    if target is donor:
        raise PlanError("target and donor are the same partition")
    parts = disk.partitions
    ti, di = parts.index(target), parts.index(donor)
    if di <= ti:
        raise PlanError("donor must be to the right of target for this "
                        "operation (left-side donor is a different plan)")
    blockers = parts[ti + 1:di]
    for p in [donor] + blockers:
        _check_movable(p, "move/shrink")
    if target.type_guid in REFUSE_MOVE_TYPES:
        raise PlanError(f"target {target.ref} is {target.role()}; refusing")
    # Donor floor: filesystem used + headroom, and an absolute minimum.
    donor_new_size = donor.size - amount
    floor = min_partition_bytes
    if donor.used_bytes is not None:
        floor = max(floor, donor.used_bytes + headroom_bytes)
    if donor.supported_size_min is not None:
        floor = max(floor, int(donor.supported_size_min))
    if donor_new_size < floor:
        raise PlanError(
            f"{donor.ref} 最多只能让出 "
            f"{max(0, donor.size - floor) / 1e9:.1f} GB"
            f"（不可移动文件/已用空间限制，安全下限 {floor / 1e9:.1f} GB）；"
            f"先清理 {donor.ref} 或填更小")
    warnings = []
    if donor.used_bytes is None:
        warnings.append(
            f"donor {donor.ref}: used space unknown (no volume data); "
            f"floor check used minimum size only — verify free space "
            f"before executing")
    if donor.supported_size_min is None:
        warnings.append(
            f"donor {donor.ref}: Get-PartitionSupportedSize unavailable; "
            f"used-space floor is necessary but NOT sufficient for NTFS "
            f"shrink (unmovable metadata) — gate re-checks before "
            f"execution and shrink may still be refused by Windows")
    for p in [target, donor] + blockers:
        if p.bitlocker_state() == "unknown":
            warnings.append(f"{p.ref}: BitLocker state unknown; gate will "
                            f"require a fresh check before execution")
        if p.bitlocker_state() == "suspended":
            warnings.append(f"{p.ref}: BitLocker suspended; resume "
                            f"protection after the operation and keep the "
                            f"recovery key handy")

    ops = []
    # 1) shrink donor from the left: data shifts right by `amount`.
    ops.append({
        "op": "shrink_left", "partition": donor.number,
        "ref": donor.ref, "unique_guid": donor.unique_guid,
        "from_offset": donor.offset, "to_offset": donor.offset + amount,
        "from_size": donor.size, "to_size": donor_new_size,
        "fs": donor.fs,
        # filesystem is shrunk to to_size first (diskpart shrink), then the
        # whole shrunk filesystem image is raw-copied right.
        "copy_src": donor.offset, "copy_dst": donor.offset + amount,
        "copy_length": donor_new_size,
    })
    # 2) blockers right-to-left, each shifts right by amount.
    for p in reversed(blockers):
        ops.append({
            "op": "move", "partition": p.number, "ref": p.ref,
            "unique_guid": p.unique_guid,
            "from_offset": p.offset, "to_offset": p.offset + amount,
            "from_size": p.size, "to_size": p.size, "fs": p.fs,
            "copy_src": p.offset, "copy_dst": p.offset + amount,
            "copy_length": p.size,
        })
    # 3) extend target into the freed space.
    ops.append({
        "op": "extend_right", "partition": target.number,
        "ref": target.ref, "unique_guid": target.unique_guid,
        "from_offset": target.offset, "to_offset": target.offset,
        "from_size": target.size, "to_size": target.size + amount,
        "fs": target.fs,
    })

    plan = {
        "version": PLAN_VERSION, "kind": "extend",
        "created_unix": int(time.time()),
        "disk_identity": disk.identity(),
        "target": target.ref, "donor": donor.ref, "amount": amount,
        "ops": ops, "warnings": warnings,
        "initial_layout": [p.to_dict() for p in parts],
    }
    plan["final_layout"] = simulate_plan(disk, plan)
    annotate_exec_env(plan, parts)
    validate_plan_geometry(plan, disk.size_bytes,
                           disk.logical_sector_size)
    validate_copy_order_ops(plan["ops"])
    validate_op_phase_order(plan["ops"])
    plan["plan_id"] = plan_hash(plan)
    return plan


def simulate_plan(disk, plan):
    """Apply plan ops step by step on a layout copy, validating every
    intermediate state. Returns final layout as list of dicts."""
    state = {p.number: copy.deepcopy(p) for p in disk.partitions}
    validate_layout(state.values(), disk.size_bytes)
    for op in plan["ops"]:
        p = state.get(op["partition"])
        if p is None:
            raise PlanError(f"op references unknown partition "
                            f"#{op['partition']}")
        if p.offset != op["from_offset"] or p.size != op["from_size"]:
            raise PlanError(
                f"simulation diverged at {op['op']} {op['ref']}: layout "
                f"has offset={p.offset} size={p.size}, op expects "
                f"offset={op['from_offset']} size={op['from_size']}")
        p.offset = op["to_offset"]
        p.size = op["to_size"]
        if p.offset % MIN_ALIGN:
            raise PlanError(f"{op['ref']}: new offset {p.offset} not "
                            f"{MIN_ALIGN}-aligned")
        if p.offset % ALIGN:
            plan.setdefault("warnings", []).append(
                f"{op['ref']}: new offset {p.offset} is 4K-aligned but "
                f"not 1MiB-aligned (legacy layout); performance may suffer")
        validate_layout(state.values(), disk.size_bytes)
    return [state[k].to_dict() for k in
            sorted(state, key=lambda k: state[k].offset)]


def plan_hash(plan):
    """Stable id over the parts of the plan that must not change between
    approval and execution. final_layout is INSIDE the hash (fix #1):
    previously editing only final_layout produced a different GPT with
    the same plan_id. The executor additionally asserts the simulated
    layout equals final_layout, so even a recomputed hash cannot smuggle
    a layout the ops do not produce."""
    core = {k: plan[k] for k in
            ("version", "kind", "disk_identity", "target", "donor",
             "amount", "ops", "initial_layout", "final_layout",
             "exec_env_groups", "required_exec_env", "queue")
            if k in plan}
    blob = json.dumps(core, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


def layout_geometry(layout):
    """Canonical geometry tuples for layout comparison (identity +
    offset/size only; volatile fields like used_bytes/bitlocker are
    deliberately excluded)."""
    return sorted(
        (p["number"], int(p["offset"]), int(p["size"]),
         _norm_guid(p.get("unique_guid")), _norm_guid(p.get("type_guid")))
        for p in layout)


def assert_final_matches_simulated(plan, simulated_layout):
    """Fix #1 second half: the layout that will be written to the GPT
    must be exactly the layout the ops simulate to. Raises PlanError."""
    if "final_layout" not in plan:
        raise PlanError("plan has no final_layout; re-plan")
    if layout_geometry(plan["final_layout"]) != \
            layout_geometry(simulated_layout):
        raise PlanError(
            "final_layout does not match the simulated result of the "
            "plan ops (tampered or stale plan); refusing — re-plan")
    return True


def _ranges_overlap(a0, a1, b0, b1):
    return a0 < b1 and b0 < a1


def validate_plan_geometry(plan, disk_size, sector=512,
                           first_usable_lba=None, last_usable_lba=None):
    """Copy-geometry invariants, checked before any write (fix #12).

    - initial/final layouts: same partition set + GUIDs + types, no
      overlap/out-of-bounds, untouched partitions identical.
    - every op: from_* matches the evolving simulated state, unique
      GUID matches the initial layout, copy_src/dst/length are exactly
      what the op semantics require (shrink_left/move), sector-aligned,
      inside the disk, source inside the partition's initial range,
      destination inside the partition's final range and overlapping
      NO other partition's final range (hence never an untouched
      partition, and never GPT reserved area when usable bounds are
      known: layouts themselves must lie within usable LBAs).
    Raises PlanError on any violation."""
    initial = plan.get("initial_layout")
    final = plan.get("final_layout")
    if not initial or not final:
        raise PlanError("plan missing initial/final layout")
    for label, layout in (("initial", initial), ("final", final)):
        validate_layout([RealPartition.from_dict(p) for p in layout],
                        disk_size)
        numbers = [p["number"] for p in layout]
        if len(set(numbers)) != len(numbers):
            raise PlanError(f"{label} layout: duplicate partition number")
        guids = [_norm_guid(p.get("unique_guid")) for p in layout
                 if p.get("unique_guid")]
        if len(set(guids)) != len(guids):
            raise PlanError(f"{label} layout: duplicate unique GUID")
        if first_usable_lba is not None or last_usable_lba is not None:
            lo = (first_usable_lba or 0) * sector
            hi = ((last_usable_lba + 1) * sector
                  if last_usable_lba is not None else disk_size)
            for p in layout:
                if p["offset"] < lo or p["offset"] + p["size"] > hi:
                    raise PlanError(
                        f"{label} layout: partition #{p['number']} "
                        f"[{p['offset']},{p['offset'] + p['size']}) "
                        f"outside GPT usable area [{lo},{hi}) "
                        f"(reserved area)")
    init_by_num = {p["number"]: p for p in initial}
    final_by_num = {p["number"]: p for p in final}
    if set(init_by_num) != set(final_by_num):
        raise PlanError("initial/final partition sets differ")
    for num, ip in init_by_num.items():
        fp = final_by_num[num]
        if _norm_guid(ip.get("unique_guid")) != \
                _norm_guid(fp.get("unique_guid")) or \
                _norm_guid(ip.get("type_guid")) != \
                _norm_guid(fp.get("type_guid")):
            raise PlanError(f"partition #{num}: identity (GUID/type) "
                            f"changed between initial and final layout")
    touched = {op["partition"] for op in plan["ops"]}
    for num, ip in init_by_num.items():
        if num not in touched:
            fp = final_by_num[num]
            if (ip["offset"], ip["size"]) != (fp["offset"], fp["size"]):
                raise PlanError(
                    f"untouched partition #{num} differs in final "
                    f"layout; refusing")
    state = {num: (p["offset"], p["size"])
             for num, p in init_by_num.items()}
    for op in plan["ops"]:
        num = op["partition"]
        if num not in init_by_num:
            raise PlanError(f"op {op.get('op')} references unknown "
                            f"partition #{num}")
        if _norm_guid(op.get("unique_guid")) != \
                _norm_guid(init_by_num[num].get("unique_guid")):
            raise PlanError(f"op {op['op']} {op.get('ref')}: unique "
                            f"GUID does not match initial layout")
        if state[num] != (op["from_offset"], op["from_size"]):
            raise PlanError(
                f"op {op['op']} {op.get('ref')}: from geometry "
                f"{op['from_offset']}/{op['from_size']} != simulated "
                f"state {state[num]}")
        if op["to_offset"] % sector or op["to_size"] % sector or \
                op["to_size"] <= 0 or op["to_offset"] < 0 or \
                op["to_offset"] + op["to_size"] > disk_size:
            raise PlanError(f"op {op['op']} {op.get('ref')}: target "
                            f"geometry invalid/out of bounds")
        if op["op"] in COPY_OPS:
            if op["op"] == "shrink_left":
                amount = op["to_offset"] - op["from_offset"]
                if amount <= 0 or op["to_size"] != op["from_size"] - amount:
                    raise PlanError(
                        f"shrink_left {op.get('ref')}: to_offset/to_size "
                        f"inconsistent (shift {amount}, "
                        f"{op['from_size']}->{op['to_size']})")
                expect = (op["from_offset"], op["to_offset"],
                          op["to_size"])
            elif op["op"] == "extend_left":
                amount = op["from_offset"] - op["to_offset"]
                if amount <= 0 or op["to_size"] != op["from_size"] + amount:
                    raise PlanError(
                        f"extend_left {op.get('ref')}: to_offset/to_size "
                        f"inconsistent (shift {amount}, "
                        f"{op['from_size']}->{op['to_size']})")
                # The existing filesystem image moves left intact;
                # fs_extend grows it into the enlarged partition
                # after the table transition.
                expect = (op["from_offset"], op["to_offset"],
                          op["from_size"])
            else:
                if op["to_size"] != op["from_size"]:
                    raise PlanError(f"move {op.get('ref')}: size changes "
                                    f"({op['from_size']}->{op['to_size']})")
                expect = (op["from_offset"], op["to_offset"],
                          op["from_size"])
            got = (op.get("copy_src"), op.get("copy_dst"),
                   op.get("copy_length"))
            if got != expect:
                raise PlanError(
                    f"{op['op']} {op.get('ref')}: copy geometry "
                    f"src/dst/length {got} != required {expect}; "
                    f"refusing inconsistent copy")
            src0, dst0, length = expect
            if length <= 0 or src0 % sector or dst0 % sector or \
                    length % sector:
                raise PlanError(f"{op['op']} {op.get('ref')}: copy "
                                f"range not sector-aligned/positive")
            ip, fp = init_by_num[num], final_by_num[num]
            if src0 < ip["offset"] or \
                    src0 + length > ip["offset"] + ip["size"]:
                raise PlanError(f"{op['op']} {op.get('ref')}: copy "
                                f"source outside its initial partition")
            if dst0 < fp["offset"] or \
                    dst0 + length > fp["offset"] + fp["size"]:
                raise PlanError(
                    f"{op['op']} {op.get('ref')}: copy destination "
                    f"outside its final partition (GPT reserved area "
                    f"or another partition)")
            for other_num, other in final_by_num.items():
                if other_num == num:
                    continue
                if _ranges_overlap(dst0, dst0 + length, other["offset"],
                                   other["offset"] + other["size"]):
                    raise PlanError(
                        f"{op['op']} {op.get('ref')}: copy destination "
                        f"overlaps partition #{other_num} in final "
                        f"layout; refusing")
        elif op["op"] == "shrink_right":
            if op["to_offset"] != op["from_offset"] or \
                    op["to_size"] >= op["from_size"]:
                raise PlanError(f"shrink_right {op.get('ref')}: must "
                                f"shrink rightward from same offset")
            if op.get("copy_length"):
                raise PlanError(f"shrink_right {op.get('ref')}: must "
                                f"not carry a copy range (diskpart "
                                f"shrinks filesystem + partition)")
        elif op["op"] == "extend_right":
            if op["to_offset"] != op["from_offset"] or \
                    op["to_size"] <= op["from_size"]:
                raise PlanError(f"extend_right {op.get('ref')}: must "
                                f"grow rightward from same offset")
            if op.get("copy_length"):
                raise PlanError(f"extend_right {op.get('ref')}: must "
                                f"not carry a copy range")
        else:
            raise PlanError(f"unknown op {op.get('op')!r}")
        state[num] = (op["to_offset"], op["to_size"])
    for num, (off, size) in state.items():
        fp = final_by_num[num]
        if (fp["offset"], fp["size"]) != (off, size):
            raise PlanError(
                f"partition #{num}: ops produce {off}/{size} but "
                f"final_layout says {fp['offset']}/{fp['size']}")
    return True


# --------------------------------------------------------------------------
# Operation queue: the engine-level pending-operations object.
#
# Feature generators (plan_extend / plan_allocate / ...) only produce
# op sequences; they enqueue here. The queue is the single commit
# point: Apply() merges every queued item into ONE executor plan
# (one journal transaction, one table transition) after whole-queue
# simulation, geometry, copy-order, phase-order and exec_env
# validation. Order safety is therefore decided at queue layer, not
# discovered by the executor mid-copy. Items are individually
# removable before Apply; after Apply the merged plan is immutable
# (plan_hash binds ops + layouts + queue metadata + env groups).
# Frontends (page / MCP / CLI) share this object; none of them
# executes anything by enqueueing.
# --------------------------------------------------------------------------

class OperationQueue:
    def __init__(self, disk):
        self._disk = copy.deepcopy(disk)
        self._items = []          # validated plan dicts, in order
        self._state_layout = [p.to_dict() for p in disk.partitions]

    def __len__(self):
        return len(self._items)

    @property
    def items(self):
        return copy.deepcopy(self._items)

    def _state_disk(self):
        return RealDisk(
            number=self._disk.number, size_bytes=self._disk.size_bytes,
            partition_style=self._disk.partition_style,
            model=self._disk.model, serial=self._disk.serial,
            logical_sector_size=self._disk.logical_sector_size,
            physical_sector_size=self._disk.physical_sector_size,
            bus_type=self._disk.bus_type, is_boot=self._disk.is_boot,
            is_system=self._disk.is_system, health=self._disk.health,
            disk_guid=self._disk.disk_guid,
            partitions=[RealPartition.from_dict(p)
                        for p in self._state_layout])

    def enqueue(self, plan):
        """Validate and append one generator plan. The plan's
        initial_layout must equal the queue's current simulated
        state (so item N+1 is planned against item N's result, not
        against the original disk), and the merged op sequence must
        stay copy-order/phase safe. Returns the item index."""
        for key in ("ops", "initial_layout", "final_layout",
                    "disk_identity"):
            if key not in plan:
                raise PlanError(f"queue item missing {key}; only "
                                f"executor plans can be queued")
        ident, mine = plan["disk_identity"], self._disk.identity()
        for key in ("serial", "size_bytes", "partition_style",
                    "disk_guid"):
            if ident.get(key) != mine.get(key):
                raise PlanError(
                    f"queue item disk identity {key}={ident.get(key)!r} "
                    f"!= queue disk {mine.get(key)!r}; one queue, "
                    f"one disk")
        if layout_geometry(plan["initial_layout"]) != \
                layout_geometry(self._state_layout):
            raise PlanError(
                "queue item was planned against a different layout "
                "than the queue's current state (plan each item "
                "against the previous item's final_layout, or "
                "re-plan); refusing to guess the intended order")
        item = copy.deepcopy(plan)
        annotate_exec_env(item, self._state_layout)
        validate_plan_geometry(item, self._disk.size_bytes,
                               self._disk.logical_sector_size)
        simulated = simulate_plan(self._state_disk(),
                                  {"ops": item["ops"],
                                   "warnings": []})
        assert_final_matches_simulated(item, simulated)
        merged_ops = [op for it in self._items for op in it["ops"]] \
            + item["ops"]
        validate_copy_order_ops(merged_ops)
        validate_op_phase_order(merged_ops)
        self._items.append(item)
        self._state_layout = copy.deepcopy(item["final_layout"])
        return len(self._items) - 1

    def pop(self, index=-1):
        """Remove one pending item (undo before Apply) and re-derive
        the queue state by replaying the survivors. If removal makes
        a later item's initial layout stale, the whole pop is
        refused and the queue is left unchanged."""
        if not self._items:
            raise PlanError("queue is empty")
        removed = self._items[index]
        survivors = [it for i, it in enumerate(self._items)
                     if i != index % len(self._items)]
        replay = OperationQueue(self._disk)
        try:
            for it in survivors:
                replay.enqueue(it)
        except PlanError as e:
            raise PlanError(
                f"removing queue item {index} would strand a later "
                f"item ({e}); remove later items first") from e
        self._items = replay._items
        self._state_layout = replay._state_layout
        return copy.deepcopy(removed)

    def clear(self):
        self._items = []
        self._state_layout = [p.to_dict()
                              for p in self._disk.partitions]

    def preview(self):
        """Grouped summary for the Apply confirmation UI: items,
        exec_env phases in order, required environment. Writes
        nothing, commits nothing."""
        ops = [op for it in self._items for op in it["ops"]]
        return {
            "item_count": len(self._items),
            "items": [{"index": i, "kind": it.get("kind"),
                       "target": it.get("target"),
                       "donor": it.get("donor"),
                       "amount": it.get("amount"),
                       "required_exec_env":
                           it.get("required_exec_env"),
                       "ops": [f"{o['op']}:{o.get('ref')}"
                               for o in it["ops"]]}
                      for i, it in enumerate(self._items)],
            "exec_env_groups": group_exec_env(ops) if ops else [],
            "required_exec_env": required_exec_env(ops),
            "final_layout": copy.deepcopy(self._state_layout),
        }

    def apply(self, current_disk=None, gate_kwargs=None):
        """THE commit point: merge the queue into one executor plan.
        Whole-queue simulation + geometry + copy-order + phase-order
        + exec_env validation run here, once, before any executor
        exists. Optionally evaluates safety gates against a fresh
        current_disk (gate_kwargs as in check_gates) and attaches
        gate_failures; execution still re-checks gates in the
        executor immediately before writing."""
        if not self._items:
            raise PlanError("cannot Apply an empty queue")
        ops = []
        for idx, item in enumerate(self._items):
            for op in item["ops"]:
                merged = copy.deepcopy(op)
                merged["queue_item"] = idx
                merged["source_plan_id"] = item.get("plan_id")
                ops.append(merged)
        warnings = []
        for item in self._items:
            warnings += item.get("warnings", [])
        plan = {
            "version": PLAN_VERSION, "kind": "queue",
            "created_unix": int(time.time()),
            "disk_identity": self._disk.identity(),
            "target": [it.get("target") for it in self._items],
            "donor": [it.get("donor") for it in self._items],
            "amount": sum(it.get("amount") or 0
                          for it in self._items),
            "ops": ops, "warnings": warnings,
            "initial_layout": [p.to_dict()
                               for p in self._disk.partitions],
            "queue": {"item_count": len(self._items),
                      "items": [{"index": i, "kind": it.get("kind"),
                                 "plan_id": it.get("plan_id"),
                                 "target": it.get("target"),
                                 "donor": it.get("donor"),
                                 "amount": it.get("amount")}
                                for i, it in enumerate(self._items)]},
        }
        initial_disk = self._state_disk()
        initial_disk.partitions = [RealPartition.from_dict(p)
                                   for p in plan["initial_layout"]]
        plan["final_layout"] = simulate_plan(initial_disk,
                                             {"ops": ops,
                                              "warnings": warnings})
        annotate_exec_env(plan, plan["initial_layout"])
        validate_plan_geometry(plan, self._disk.size_bytes,
                               self._disk.logical_sector_size)
        validate_copy_order_ops(ops)
        validate_op_phase_order(ops)
        validate_exec_env(plan)
        plan["plan_id"] = plan_hash(plan)
        if current_disk is not None and gate_kwargs is not None:
            plan["gate_failures"] = check_gates(
                plan, current_disk, **gate_kwargs)
        return plan


# --------------------------------------------------------------------------
# Safety gates
# --------------------------------------------------------------------------

# Partition types that are never BitLocker volumes; an "unknown" state
# for them (no volume to query) is not a gate failure. A basic-data /
# NTFS volume WITHOUT a drive letter is exactly the case that used to
# slip through (fix #6): unknown there now blocks like a lettered one.
BITLOCKER_EXEMPT_TYPES = {GPT_ESP, GPT_MSR, GPT_RECOVERY,
                          GPT_LDM_METADATA, GPT_LDM_DATA,
                          GPT_STORAGE_SPACES}


def _find_current(current_disk, op):
    guid = _norm_guid(op.get("unique_guid"))
    if guid:
        for p in current_disk.partitions:
            if p.unique_guid == guid:
                return p
    for p in current_disk.partitions:
        if p.number == op["partition"]:
            return p
    return None


def bitlocker_gate_failures(plan, current_disk,
                            allow_suspended_bitlocker=False):
    """BitLocker gate over every op partition, matched by GUID (disk /
    partition numbers may drift between Windows and WinPE). Used at
    plan gate time AND re-checked on resume (fix #6: suspension can
    re-arm across the PE reboot; a stale 'suspended' from planning
    must not authorize a copy)."""
    failures = []
    for op in plan["ops"]:
        cur = _find_current(current_disk, op)
        if cur is None:
            failures.append(
                f"bitlocker: {op['ref']} not found on current disk; "
                f"cannot verify encryption state")
            continue
        state = cur.bitlocker_state()
        if state == "active":
            failures.append(
                f"bitlocker: {op['ref']} protection is ON; decrypt fully "
                f"(preferred) or suspend with recovery key saved + "
                f"explicit acknowledgement")
        elif state == "suspended" and not allow_suspended_bitlocker:
            failures.append(
                f"bitlocker: {op['ref']} is suspended, not decrypted; "
                f"raw relocation of encrypted sectors is refused by "
                f"default (allow_suspended_bitlocker=True to override "
                f"with recovery key in hand)")
        elif state == "unknown" and \
                cur.type_guid not in BITLOCKER_EXEMPT_TYPES:
            failures.append(
                f"bitlocker: {op['ref']} state unknown (query failed, "
                f"not run, or letterless volume unmatched); refusing "
                f"to guess")
    return failures


def resolve_disk(disks, plan):
    """Re-resolve the planned disk in a FRESH inventory (e.g. WinPE,
    where disk numbers drift) by serial + size + style + disk GUID.
    Exactly one match or refusal (fix #2). Returns the RealDisk; its
    .number is the only number diskpart may be given."""
    ident = plan["disk_identity"]
    matches = []
    for d in disks:
        if d.size_bytes != ident["size_bytes"]:
            continue
        if d.partition_style != ident["partition_style"]:
            continue
        if ident.get("serial") and d.serial != ident["serial"]:
            continue
        if ident.get("disk_guid") and d.disk_guid and \
                d.disk_guid != ident["disk_guid"]:
            continue
        matches.append(d)
    if len(matches) != 1:
        raise PlanError(
            f"identity re-resolution: {len(matches)} disks match plan "
            f"serial/size/style/GUID; refusing (wrong or ambiguous disk)")
    return matches[0]

def check_gates(plan, current_disk, confirm=False, backup_verified=False,
                allow_weak_identity=False, allow_suspended_bitlocker=False,
                clean_shutdown_confirmed=False):
    """Return list of gate failures ([] == all gates pass).

    Gates (any unknown = refusal, per PE-DESIGN.md / Codex review):
    explicit confirm; verified-backup marker; clean-shutdown confirmation
    (Fast Startup / hibernation / dirty NTFS make on-disk state lie);
    disk identity re-check (serial + size + style + disk GUID); EVERY
    partition on the disk (touched or not) still at its planned offset /
    size / GUID; BitLocker fully decrypted on affected partitions
    (suspended is NOT decryption: raw sectors stay encrypted and
    protectors can re-arm across restarts, so suspension only passes
    with an explicit allow_suspended_bitlocker acknowledgement);
    donor shrink still within Get-PartitionSupportedSize if known.
    Dry-run is the default everywhere; gates are re-checked in the
    executor immediately before the first write.
    """
    failures = []
    if confirm is not True:
        failures.append("confirm: explicit confirm=True not given")
    if backup_verified is not True:
        failures.append("backup: no verified-backup marker "
                        "(journal is not a backup)")
    if clean_shutdown_confirmed is not True:
        failures.append("environment: clean shutdown not confirmed "
                        "(disable Fast Startup/hibernation, chkdsk clean)")
    ident = plan["disk_identity"]
    if current_disk.size_bytes != ident["size_bytes"]:
        failures.append(
            f"identity: disk size {current_disk.size_bytes} != planned "
            f"{ident['size_bytes']}")
    if current_disk.partition_style != ident["partition_style"]:
        failures.append(
            f"identity: partition style {current_disk.partition_style} != "
            f"planned {ident['partition_style']}")
    if ident.get("serial"):
        if current_disk.serial != ident["serial"]:
            failures.append("identity: disk serial mismatch "
                            "(wrong disk, or disk swapped since planning)")
    elif not allow_weak_identity:
        failures.append("identity: plan has no disk serial (weak identity); "
                        "refusing unless allow_weak_identity=True after "
                        "manual verification")
    if ident.get("disk_guid") and current_disk.disk_guid and \
            current_disk.disk_guid != ident["disk_guid"]:
        failures.append("identity: GPT disk GUID mismatch")
    # Whole-layout fingerprint: untouched partitions drifting means the
    # disk changed since planning just as surely as touched ones.
    cur_by_num = {p.number: p for p in current_disk.partitions}
    if len(cur_by_num) != len(plan["initial_layout"]):
        failures.append("identity: partition count changed since planning")
    for init in plan["initial_layout"]:
        cur = cur_by_num.get(init["number"])
        if cur is None:
            failures.append(f"identity: partition #{init['number']} "
                            f"no longer exists")
            continue
        if cur.offset != init["offset"] or cur.size != init["size"]:
            failures.append(
                f"identity: partition {cur.ref} moved/resized since "
                f"planning (offset {cur.offset} vs {init['offset']}, "
                f"size {cur.size} vs {init['size']}); re-plan")
        if init.get("unique_guid") and cur.unique_guid and \
                cur.unique_guid != init["unique_guid"]:
            failures.append(f"identity: partition {cur.ref} GUID mismatch")
    failures += bitlocker_gate_failures(
        plan, current_disk,
        allow_suspended_bitlocker=allow_suspended_bitlocker)
    for op in plan["ops"]:
        cur = cur_by_num.get(op["partition"])
        if cur is None:
            continue
        if op["op"] in FS_SHRINK_OPS and \
                cur.supported_size_min is not None and \
                op["to_size"] < int(cur.supported_size_min):
            failures.append(
                f"shrink: donor {op['ref']} target size {op['to_size']} "
                f"below current supported minimum "
                f"{cur.supported_size_min}; re-plan with a smaller amount")
    return failures


# --------------------------------------------------------------------------
# diskpart / bcdedit generation (text only; never executed here)
# --------------------------------------------------------------------------

def diskpart_fs_script(plan, disk_number):
    """diskpart script for the filesystem steps diskpart CAN do.

    Honest limits (see PE-DESIGN.md): diskpart cannot move a partition and
    cannot shrink from the left. It can shrink a volume from the right
    (filesystem + partition) and extend a volume into adjacent free space
    (filesystem + partition). Raw moves and the partition-table rewrite are
    done by pe_executor; this script covers shrink/extend filesystem steps
    in the order the executor invokes them.
    """
    if isinstance(disk_number, bool) or not isinstance(disk_number, int) \
            or disk_number < 0:
        raise PlanError(f"disk_number must be a non-negative int, got "
                        f"{disk_number!r}")
    ident = plan.get("disk_identity") or {}
    lines = [f"rem SharkDisk plan {plan.get('plan_id', '?')}",
             f"rem disk serial={ident.get('serial', '?')} "
             f"guid={ident.get('disk_guid', '?')} "
             f"size={ident.get('size_bytes', '?')} "
             f"(number below re-resolved in this environment; "
             f"plan-time number was "
             f"{ident.get('disk_number_at_plan_time', '?')})",
             f"select disk {disk_number}"]
    for op in plan["ops"]:
        if op["op"] in FS_SHRINK_OPS:
            shrink_mb = (op["from_size"] - op["to_size"]) // MIB
            lines += [f"select partition {op['partition']}",
                      f"shrink desired={shrink_mb} minimum={shrink_mb}",
                      f"rem filesystem shrunk from the right"
                      + ("; raw copy + table rewrite by pe_executor "
                         "moves it right"
                         if op["op"] == "shrink_left" else
                         "; freed tail is used by later queue ops")]
        elif op["op"] in FS_EXTEND_OPS:
            lines += [f"select partition {op['partition']}",
                      "extend filesystem",
                      "rem partition boundary already enlarged by the "
                      "executor's GPT transition; extend only the "
                      "filesystem into it (plain 'extend' would hunt for "
                      "adjacent free space that no longer exists)"]
    lines.append("list partition")
    return "\r\n".join(lines) + "\r\n"


def _ramdisk_token(path, what):
    """'C:\\SharkDiskPE\\boot.wim' -> '[C:]\\SharkDiskPE\\boot.wim'
    (BCD ramdisk device syntax). Non-drive-letter paths refuse:
    guessing a BCD device string is how unbootable entries happen."""
    m = re.match(r"^([A-Za-z]:)(\\.*)$", str(path))
    if not m:
        raise PlanError(f"{what} must be a drive-letter path like "
                        f"C:\\SharkDiskPE\\boot.wim, got {path!r}")
    return f"[{m.group(1).upper()}]{m.group(2)}", m.group(1).upper(), m.group(2)


def pe_boot_commands(wim_path=r"C:\SharkDiskPE\boot.wim",
                     sdi_path=r"C:\SharkDiskPE\boot.sdi",
                     description="SharkDisk PE (one-time)"):
    """Render WinPE ramdisk BCD commands from the versioned
    bcd_uefi_pe template asset (templates/, sha256-pinned in the
    manifest) instead of assembling them inline. Returns setup
    commands, the bootsequence (one-time) command, the safer
    persistent-until-complete commands, undo commands, and the
    template identity they were rendered from. Generation only —
    prepare_pe_boot() refuses to run them in this version."""
    if '"' in str(description) or "\n" in str(description):
        raise PlanError("description must not contain quotes/newlines")
    template = load_boot_template("bcd_uefi_pe")
    wim_ramdisk, _wim_drive, _wim_rest = _ramdisk_token(wim_path, "wim_path")
    _sdi_ramdisk, sdi_drive, sdi_rest = _ramdisk_token(sdi_path, "sdi_path")
    values = {"DESCRIPTION": description, "WIM_RAMDISK": wim_ramdisk,
              "SDI_DRIVE": sdi_drive, "SDI_PATH": sdi_rest}
    return {
        "wim_path": wim_path, "sdi_path": sdi_path,
        "template": template["_template"],
        "setup_commands": render_template_lines(
            template["setup_commands"], values),
        "one_time_boot_command": render_template_text(
            template["one_time_boot_command"], values),
        "persistent_until_complete_commands": render_template_lines(
            template["persistent_until_complete_commands"], values),
        "undo_commands": render_template_lines(
            template["undo_commands"], values),
        "notes": list(template["notes"]),
    }

def prepare_pe_boot(execute=False, **kwargs):
    """Default dry-run: return the generated commands. Executing bcdedit
    from this codebase is refused in this version (绝不真执行)."""
    cmds = pe_boot_commands(**kwargs)
    if execute:
        raise PlanError(
            "refusing to execute bcdedit in this version; review the "
            "generated commands and run them manually, or wait for the "
            "gated executor release")
    return {"dry_run": True, "executed": False, **cmds}
