"""AOMEI Partition Assistant feature matrix — Python implementation status.

Every headline AOMEI feature is either implemented and verified on
virtual disk images, implemented as validated plan + generated script
(real execution gated in pe_executor / dry-run generation), or explicitly
marked research with the reason. Nothing here touches a real disk:
virtual operations run on engine.VirtualDisk image files; real-layout
functions only plan and generate command text.

Status vocabulary:
  implemented          works today (read-only or virtual, as noted)
  implemented_virtual  full logic verified end-to-end on image files;
                       real-disk execution goes through pe_executor gates
                       and is NOT yet validated on real Windows/WinPE hw
  implemented_plan     validated plan + generated script; execution is
                       an external Windows tool step (diskpart/chkdsk/...)
  research             not implemented; refusal + reason documented

Author: FX1921. GPL-3.0 with Additional Non-Commercial Term. Stdlib only.
"""
import copy
import hashlib
import json
import os
import struct
import sys
import uuid
from decimal import Decimal, ROUND_CEILING, ROUND_FLOOR

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gpt_table
import partition_real as pr
from engine import Partition, VirtualDisk, _validate_layout, align
from pe_executor import CopyEngine, Journal, ExecutorError, open_target, \
    range_hash

MIB = 1024 * 1024

FEATURES = [
    {"id": "resize_move", "name": "调整/移动分区 Resize/Move",
     "status": "implemented_virtual",
     "where": "engine.VirtualDisk.move/resize; pe_executor journaled raw "
              "relocation + GPT transition on image",
     "test": "tests/test_engine.py, tests/test_partition_real.py"},
    {"id": "one_click_extend", "name": "一键调整空间 One-click extend",
     "status": "implemented_virtual",
     "where": "engine.auto_extend_plan; partition_real.plan_extend "
              "(byte-exact, simulation, gates)",
     "test": "tests/test_engine.py, tests/test_partition_real.py"},
    {"id": "split", "name": "切割分区 Split",
     "status": "implemented_virtual",
     "where": "engine.VirtualDisk.split; aomei_features.plan_split",
     "test": "tests/test_engine.py, tests/test_aomei_features.py"},
    {"id": "merge", "name": "合并分区 Merge",
     "status": "implemented_virtual",
     "where": "engine.VirtualDisk.merge (adjacent, empty target); "
              "aomei_features.plan_merge",
     "test": "tests/test_engine.py, tests/test_aomei_features.py"},
    {"id": "clone_disk", "name": "克隆磁盘 Clone disk",
     "status": "implemented_virtual",
     "where": "engine.clone_to; aomei_features.plan_clone + "
              "execute_clone_virtual (journaled copy, GUID regeneration)",
     "test": "tests/test_aomei_features.py"},
    {"id": "migrate_os", "name": "迁移系统 Migrate OS to SSD/HDD",
     "status": "implemented_virtual",
     "where": "aomei_features.plan_migrate_os (validate ESP/MSR/Windows/"
              "Recovery, target layout, bcdboot script) + "
              "execute_migrate_virtual on images. Real-hardware BCD/driver "
              "validation remains research (see PE-DESIGN.md)",
     "test": "tests/test_aomei_features.py"},
    {"id": "free_space", "name": "释放空间 Free up space",
     "status": "implemented",
     "where": "disk_audit scan + classification + tick-to-clean in app.py",
     "test": "tests/test_app_mcp.py, tests/test_hardening.py"},
    {"id": "check_partition", "name": "检测分区 Check partition",
     "status": "implemented",
     "where": "engine.check (payload hashes); gpt_table.check_gpt "
              "(CRC/agreement/protective MBR); chkdsk command generation",
     "test": "tests/test_aomei_features.py"},
    {"id": "repair", "name": "修复 Repair",
     "status": "implemented_virtual",
     "where": "aomei_features.repair_gpt (restore bad copy from good "
              "copy, refuse ambiguous disagreement); fs repair = "
              "generated chkdsk /f (external step)",
     "test": "tests/test_aomei_features.py"},
    {"id": "partition_recovery", "name": "分区恢复 Partition recovery",
     "status": "implemented_virtual",
     "where": "aomei_features.scan_image_for_partitions (NTFS/FAT32/"
              "exFAT boot-sector signatures) + GPT backup restore",
     "test": "tests/test_aomei_features.py"},
    {"id": "create_delete_format", "name": "创建/删除/格式化 Create/Delete/Format",
     "status": "implemented_virtual",
     "where": "aomei_features.create/delete/format_partition on virtual "
              "disk; diskpart script generation for real layout",
     "test": "tests/test_aomei_features.py"},
    {"id": "wipe", "name": "擦除分区/磁盘 Wipe",
     "status": "implemented_virtual",
     "where": "aomei_features.wipe_partition (overwrite + verify)",
     "test": "tests/test_aomei_features.py"},
    {"id": "label_letter", "name": "卷标/盘符 Label & drive letter",
     "status": "implemented_virtual",
     "where": "virtual metadata + diskpart assign/label script generation",
     "test": "tests/test_aomei_features.py"},
    {"id": "align", "name": "4K/1MiB 对齐 Align partition",
     "status": "implemented_virtual",
     "where": "aomei_features.plan_align + pe_executor move",
     "test": "tests/test_aomei_features.py"},
    {"id": "convert_mbr_gpt", "name": "MBR/GPT 互转 Convert MBR<->GPT",
     "status": "implemented_virtual",
     "where": "aomei_features.convert_mbr_to_gpt / convert_gpt_to_mbr "
              "on image files; real-disk conversion plan-only (boot mode "
              "BIOS/UEFI must match)",
     "test": "tests/test_aomei_features.py"},
    {"id": "rebuild_mbr", "name": "重建 MBR Rebuild MBR",
     "status": "implemented_virtual",
     "where": "protective/boot MBR rewrite on image preserving table + "
              "signature; bootsect command generation for real Windows",
     "test": "tests/test_aomei_features.py"},
    {"id": "surface_test", "name": "坏道检测 Surface test",
     "status": "implemented_virtual",
     "where": "aomei_features.surface_scan (full read scan, error map)",
     "test": "tests/test_aomei_features.py"},
    {"id": "defrag_optimize", "name": "碎片整理/优化 Defrag/Optimize",
     "status": "implemented_plan",
     "where": "Optimize-Volume command generation (Windows does the work; "
              "never defrag SSDs — ReTrim instead)",
     "test": "tests/test_aomei_features.py"},
    {"id": "allocate", "name": "分配空闲空间 Allocate free space",
     "status": "implemented_virtual",
     "where": "aomei_features.plan_allocate (both directions: donor "
              "right reuses partition_real.plan_extend ops; donor left "
              "generates shrink_right/move/extend_left) + simulation + "
              "execute_allocate_virtual on VirtualDisk. Real execution: "
              "right-donor ops are pe_executor-compatible; left-donor "
              "real execution is plan-only until pe_executor learns "
              "shrink_right/extend_left",
     "test": "tests/test_p0_features.py"},
    {"id": "hide_partition", "name": "隐藏分区 Hide partition",
     "status": "implemented_virtual",
     "where": "aomei_features.plan_hide + execute_hide_virtual (GPT "
              "hidden/no-drive-letter attributes; MBR hidden type bit) "
              "on image files, dry-run default + confirm gate; diskpart "
              "script generated for real layout",
     "test": "tests/test_p0_features.py"},
    {"id": "active_partition", "name": "设活动分区 Set active partition",
     "status": "implemented_virtual",
     "where": "aomei_features.plan_set_active + "
              "execute_set_active_virtual (MBR boot flag, exactly one "
              "active) on image files; GPT refused with reason (UEFI "
              "boots via ESP, there is no active flag)",
     "test": "tests/test_p0_features.py"},
    {"id": "type_id", "name": "改分区类型 ID Change partition type ID",
     "status": "implemented_virtual",
     "where": "aomei_features.plan_set_type_id + "
              "execute_set_type_id_virtual (MBR type byte / GPT type "
              "GUID, alias+hex+GUID parsing, protective/extended/zero "
              "refused) on image files; diskpart set id script generated",
     "test": "tests/test_p0_features.py"},
    {"id": "properties", "name": "分区属性 Partition/disk properties",
     "status": "implemented",
     "where": "aomei_features.partition_properties / disk_properties "
              "(read-only, real-layout model) + image_properties "
              "(GPT/MBR image files)",
     "test": "tests/test_p0_features.py"},
    {"id": "quick_partition", "name": "快速分区 Quick partition",
     "status": "implemented_virtual",
     "where": "aomei_features.plan_quick_partition (templates + "
              "custom fixed/percent/rest specs, layout math, diskpart "
              "script) + execute_quick_partition_virtual (table + "
              "boot-sector stub on image, overwrite/confirm gates; "
              "real formatting is the generated diskpart step)",
     "test": "tests/test_p0_features.py"},
    {"id": "init_disk", "name": "初始化磁盘 Initialize disk",
     "status": "implemented_virtual",
     "where": "aomei_features.plan_init_disk + "
              "execute_init_disk_virtual (empty GPT/MBR table on image, "
              "stale GPT headers zeroed, system/boot disk refused in "
              "plan, overwrite/confirm gates); diskpart clean+convert "
              "script generated",
     "test": "tests/test_p0_features.py"},
    {"id": "pe_boot_disk", "name": "制作启动 PE 盘 Create bootable PE disk",
     "status": "implemented_plan",
     "where": "aomei_features.plan_pe_boot_disk (UEFI GPT-ESP or "
              "UEFI+BIOS MBR-active FAT32 layout, PE file manifest "
              "validation incl. FAT32 4GiB limit, diskpart/copy/bcdedit "
              "scripts) + execute_pe_boot_disk_virtual (table + FAT32 "
              "boot-sector stub on image, verified by re-parse). "
              "Boundary: no Microsoft PE binaries shipped, no real "
              "FAT32 file placement, not boot-tested on hardware",
     "test": "tests/test_p0_features.py"},
    {"id": "operation_log", "name": "操作日志 Operation log",
     "status": "implemented",
     "where": "aomei_features.read_operation_log / "
              "operation_log_sources (structured read of cleanup / "
              "super-cleanup / rogue-cleanup logs incl. rotation, plus "
              "pe_executor/engine journals; filter/limit/summary)",
     "test": "tests/test_p0_features.py"},
    {"id": "duplicate_finder", "name": "重复文件查找 Duplicate file finder",
     "status": "implemented",
     "where": "aomei_features.find_duplicates (size -> sample hash -> "
              "full SHA-256 confirm, symlink-safe) + "
              "plan/execute_duplicate_cleanup (one copy always "
              "survives, re-hash before delete)",
     "test": "tests/test_p1_features.py"},
    {"id": "ssd_secure_erase", "name": "SSD 安全擦除 SSD secure erase",
     "status": "implemented_plan",
     "where": "aomei_features.plan_secure_erase (NVMe sanitize / ATA "
              "secure erase / overwrite fallback, system/USB/frozen "
              "blockers, typed-phrase+ack gates, generated commands; "
              "real execution is a reviewed manual step) + "
              "execute_secure_erase_virtual (zero+verify on image)",
     "test": "tests/test_p1_features.py"},
    {"id": "wintogo", "name": "Windows To Go",
     "status": "implemented_plan",
     "where": "aomei_features.plan_wintogo (GPT ESP+MSR+NTFS or MBR "
              "active, diskpart+DISM+bcdboot scripts) + "
              "execute_wintogo_virtual (table+stubs verified by "
              "re-parse; no Windows image shipped, not boot-tested)",
     "test": "tests/test_p1_features.py"},
    {"id": "ntfs_to_fat32", "name": "NTFS 转 FAT32 NTFS->FAT32 (rebuild)",
     "status": "implemented_plan",
     "where": "aomei_features.plan_convert_ntfs_to_fat32 (rebuild "
              "only, >4GiB/illegal-name manifest check, metadata-loss "
              "warnings, old volume retained) + "
              "execute_convert_virtual (payload hash preserved)",
     "test": "tests/test_p1_features.py"},
    {"id": "dynamic_disk", "name": "动态磁盘 Dynamic disk / LDM",
     "status": "research",
     "where": "refused: LDM metadata is not a plain partition table; raw "
              "moves would corrupt it",
     "test": "refusal covered in tests/test_partition_real.py"},
    {"id": "storage_spaces_raid", "name": "存储空间/RAID Storage Spaces/RAID",
     "status": "research",
     "where": "refused: pooled/virtualized topology; use vendor/Windows "
              "storage management",
     "test": "refusal covered in tests/test_partition_real.py"},
    {"id": "bitlocker_move", "name": "BitLocker 卷移动 Encrypted volume move",
     "status": "research",
     "where": "refused by default: decrypt fully first (suspension is "
              "not decryption); see PE-DESIGN.md",
     "test": "gate covered in tests/test_partition_real.py"},
    {"id": "cluster_convert", "name": "簇大小/文件系统转换 Cluster size, NTFS<->FAT32",
     "status": "implemented_plan",
     "where": "NTFS->FAT32 rebuild-style: plan_convert_ntfs_to_fat32 + "
              "execute_convert_virtual (see ntfs_to_fat32). In-place "
              "cluster-size change remains refused: no lossless "
              "in-place conversion exists",
     "test": "tests/test_p1_features.py"},
]


def feature_matrix():
    return copy.deepcopy(FEATURES)


# --------------------------------------------------------------------------
# Virtual-disk operations (engine.VirtualDisk image files only)
# --------------------------------------------------------------------------

def _mutate(vd, fn):
    old = copy.deepcopy(vd.parts)
    try:
        result = fn()
        vd.validate()
        vd.save_meta()
        return result
    except BaseException:
        vd.parts = old
        raise


def create_partition(vd, name, size, fs="NTFS"):
    """Create in the first aligned free gap that fits."""
    size = align(size)
    gaps, prev = [], 0
    for p in sorted(vd.parts, key=lambda x: x.start):
        gaps.append((prev, p.start))
        prev = max(prev, p.start + p.size)
    gaps.append((prev, vd.size))
    for start, end in gaps:
        start = align(start)
        if end - start >= size:
            part = Partition(name, start, size, fs=fs, used=0)
            return _mutate(vd, lambda: (vd.parts.append(part),
                                        vd.parts.sort(
                                            key=lambda x: x.start),
                                        part)[-1])
    raise ValueError(f"no free gap fits {size} bytes")


def delete_partition(vd, name):
    """Remove metadata only (data remains recoverable until overwritten,
    exactly like real partition deletion — see recovery scan)."""
    def fn():
        p = vd._get(name)
        vd.parts.remove(p)
        return p
    return _mutate(vd, fn)


def _boot_sector(fs, size_bytes, sector=512):
    """Minimal boot-sector signature stub for format/recovery tests.
    NOT a real filesystem: real formatting is a Windows/diskpart step."""
    bs = bytearray(512)
    bs[0:3] = b"\xeb\x52\x90"
    total_sectors = size_bytes // sector
    if fs.upper() == "NTFS":
        bs[3:11] = b"NTFS    "
        struct.pack_into("<H", bs, 0x0B, sector)
        struct.pack_into("<Q", bs, 0x28, total_sectors - 1)
    elif fs.upper() == "FAT32":
        bs[3:11] = b"MSWIN4.1"
        struct.pack_into("<H", bs, 0x0B, sector)
        struct.pack_into("<I", bs, 0x20, total_sectors)
        bs[82:90] = b"FAT32   "
    elif fs.upper() == "EXFAT":
        bs[3:11] = b"EXFAT   "
        struct.pack_into("<Q", bs, 0x48, total_sectors)
    else:
        raise ValueError(f"unsupported fs for virtual format: {fs}")
    bs[510:512] = b"\x55\xaa"
    return bytes(bs)


def format_partition(vd, name, fs="NTFS", label=""):
    p = vd._get(name)
    with open(vd.path, "r+b") as f:
        f.seek(p.start)
        f.write(_boot_sector(fs, p.size))
        f.flush()
        os.fsync(f.fileno())

    def fn():
        p.fs = fs.upper()
        p.used = 0
        p.label = label
        return p
    return _mutate(vd, fn)


def wipe_partition(vd, name, passes=1):
    """Overwrite the whole partition range and verify zeros. Virtual only."""
    p = vd._get(name)
    patterns = [b"\x00", b"\xff", b"\x55"]
    with open(vd.path, "r+b") as f:
        for i in range(passes):
            pat = patterns[i % len(patterns)] * MIB
            f.seek(p.start)
            remaining = p.size
            while remaining > 0:
                n = min(remaining, len(pat))
                f.write(pat[:n])
                remaining -= n
            f.flush()
            os.fsync(f.fileno())
        # final zero pass + verify
        f.seek(p.start)
        remaining = p.size
        zero = b"\x00" * MIB
        while remaining > 0:
            n = min(remaining, MIB)
            f.write(zero[:n])
            remaining -= n
        f.flush()
        os.fsync(f.fileno())
        f.seek(p.start)
        remaining = p.size
        while remaining > 0:
            n = min(remaining, MIB)
            if f.read(n) != b"\x00" * n:
                raise OSError("wipe verification failed")
            remaining -= n

    def fn():
        p.used = 0
        return {"wiped_bytes": p.size, "passes": passes, "verified": True}
    return _mutate(vd, fn)


def set_label_letter(vd, name, label=None, letter=None):
    p = vd._get(name)

    def fn():
        if label is not None:
            p.label = label
        if letter is not None:
            letter_u = str(letter).rstrip(":").upper()
            if len(letter_u) != 1 or not letter_u.isalpha():
                raise ValueError("drive letter must be a single letter")
            for q in vd.parts:
                if q is not p and getattr(q, "letter", None) == letter_u:
                    raise ValueError(f"letter {letter_u}: already in use")
            p.letter = letter_u
        return p
    return _mutate(vd, fn)


def diskpart_label_letter_script(disk_number, partition_number,
                                 letter=None, label=None):
    lines = [f"select disk {disk_number}",
             f"select partition {partition_number}"]
    if letter:
        lines.append(f"assign letter={str(letter).rstrip(':').upper()}")
    if label:
        lines.append(f'rem label is set by: label {letter or "X"}: "{label}"')
    return "\r\n".join(lines) + "\r\n"


# --------------------------------------------------------------------------
# Real-layout plans: split / merge / align / clone / migrate
# --------------------------------------------------------------------------

def plan_split(disk, ref, at_bytes, headroom_bytes=512 * MIB):
    p = disk.find(ref)
    at = align(at_bytes)
    floor = (p.used_bytes or 0) + headroom_bytes
    if at < floor or at >= p.size:
        raise pr.PlanError(
            f"split point {at} must be >= used+headroom {floor} and "
            f"< size {p.size}")
    return {"kind": "split", "partition": p.number, "ref": p.ref,
            "ops": [
                {"op": "shrink_right", "partition": p.number,
                 "from_size": p.size, "to_size": at},
                {"op": "create", "offset": p.offset + at,
                 "size": p.size - at}],
            "note": "shrink_right is a supported diskpart operation; "
                    "create uses the freed tail"}


def plan_merge(disk, ref_a, ref_b):
    a, b = disk.find(ref_a), disk.find(ref_b)
    if a.end != b.offset:
        raise pr.PlanError("merge requires adjacent partitions (A then B)")
    if b.used_bytes:
        raise pr.PlanError(
            f"merge target {b.ref} has {b.used_bytes} used bytes; move "
            f"its data into {a.ref} first (file-level), then merge — "
            f"raw merge of two filesystems is not a thing")
    return {"kind": "merge", "ops": [
        {"op": "delete", "partition": b.number, "ref": b.ref},
        {"op": "extend_right", "partition": a.number, "ref": a.ref,
         "from_size": a.size, "to_size": a.size + b.size}]}


def plan_align(disk, ref):
    p = disk.find(ref)
    aligned = align(p.offset)
    if aligned == p.offset:
        return {"kind": "align", "ref": p.ref, "ops": [],
                "note": "already 1MiB-aligned"}
    delta = aligned - p.offset
    nxt = min([q.offset for q in disk.partitions if q.offset > p.offset]
              or [disk.size_bytes])
    if p.end + delta > nxt:
        raise pr.PlanError(
            f"aligning {p.ref} right by {delta} would hit the next "
            f"partition; free space or a full extend-style plan needed")
    pr._check_movable(p, "align-move")
    return {"kind": "align", "ref": p.ref, "ops": [
        {"op": "move", "partition": p.number, "ref": p.ref,
         "from_offset": p.offset, "to_offset": aligned,
         "from_size": p.size, "to_size": p.size, "fs": p.fs,
         "copy_src": p.offset, "copy_dst": aligned,
         "copy_length": p.size}]}


def plan_clone(source, target_size_bytes, regenerate_guids=True):
    if target_size_bytes < source.size_bytes:
        # Allow clone to smaller disk only if partitions fit with the
        # last partition shrunk to used+headroom; otherwise refuse.
        last = source.partitions[-1]
        needed = last.offset + max(
            (last.used_bytes or last.size) + 2 * 1024 ** 3, 64 * MIB)
        if target_size_bytes < needed:
            raise pr.PlanError(
                f"target {target_size_bytes} too small: partitions need "
                f"at least {needed} even after shrinking the last one")
        shrink_last_to = target_size_bytes - last.offset - MIB
        shrink_last_to -= shrink_last_to % MIB
    else:
        shrink_last_to = None
    return {
        "kind": "clone", "source_identity": source.identity(),
        "target_size_bytes": target_size_bytes,
        "regenerate_guids": regenerate_guids,
        "shrink_last_partition_to": shrink_last_to,
        "steps": [
            "verify target identity + empty/approved overwrite",
            "journaled raw copy of partition ranges (pe_executor "
            "CopyEngine) or whole-disk copy when sizes match",
            "write GPT on target" + (" with regenerated disk/partition "
                                     "GUIDs (avoids signature collision "
                                     "when both disks are attached)"
                                     if regenerate_guids else
                                     " preserving GUIDs (source will be "
                                     "removed)"),
            "verify per-partition hashes + GPT CRCs",
            "if boot disk: bcdboot fix + firmware boot entry check",
        ],
        "warnings": ["cloning a running Windows disk needs VSS/snapshot "
                     "or WinPE offline copy; a live raw copy is "
                     "inconsistent"],
    }


def execute_clone_virtual(src_path, dst_path, journal_path,
                          regenerate_guids=True):
    """Whole-image clone with journaled copy; optionally regenerate GPT
    GUIDs on the clone. Refuses to overwrite an existing destination."""
    if os.path.exists(dst_path):
        raise ExecutorError(f"destination exists, refusing: {dst_path}")
    size = os.path.getsize(src_path)
    with open(dst_path, "wb") as f:
        f.truncate(size)
    journal = Journal(journal_path)
    with open(src_path, "rb") as sf, open(dst_path, "r+b") as df:
        # CopyEngine copies within one file; clone copies across files
        # with the same intent/commit discipline via a two-file adapter.
        engine = _CrossFileCopy(sf, df, journal)
        result = engine.copy_range("clone", 0, 0, size)
        if range_hash(sf, 0, size) != range_hash(df, 0, size):
            # GUID regeneration below intentionally changes table bytes;
            # hash equality is checked BEFORE that step.
            raise ExecutorError("clone hash mismatch")
        guid_info = None
        if regenerate_guids:
            try:
                table = gpt_table.parse_gpt(df, size, 512, "primary")
            except gpt_table.TableError:
                table = None
            if table is not None:
                table.disk_guid = str(uuid.uuid4())
                for e in table.entries:
                    e.unique_guid = str(uuid.uuid4())
                gpt_table.write_gpt(df, table)
                guid_info = {"disk_guid": table.disk_guid,
                             "entries": len(table.entries)}
    journal.append("COMPLETE", plan_id="clone-virtual")
    return {"cloned_bytes": size, "copy": result,
            "regenerated_guids": guid_info}


class _CrossFileCopy:
    """CopyEngine variant reading src file, writing dst file, same
    journal protocol (no overlap possible across files)."""

    def __init__(self, sf, df, journal):
        self.sf, self.df, self.journal = sf, df, journal

    def copy_range(self, op_id, src, dst, length):
        from pe_executor import _read_exact, _sha256, _write_exact
        block = MIB
        nblocks = (length + block - 1) // block
        intents = {r["block"]: r for r in
                   self.journal.find("BLOCK_INTENT", op=op_id)}
        commits = {r["block"]: r for r in
                   self.journal.find("BLOCK_COMMIT", op=op_id)}
        written = skipped = 0
        for idx in range(nblocks):
            off = idx * block
            blen = min(block, length - off)
            if idx in commits:
                if _sha256(_read_exact(self.df, dst + off, blen)) != \
                        commits[idx]["sha256"]:
                    raise ExecutorError("clone committed block mismatch")
                skipped += 1
                continue
            data = _read_exact(self.sf, src + off, blen)
            digest = _sha256(data)
            if idx in intents and intents[idx]["sha256"] != digest:
                raise ExecutorError("clone source changed since intent")
            if idx not in intents:
                self.journal.append("BLOCK_INTENT", op=op_id, block=idx,
                                    src=src + off, dst=dst + off,
                                    length=blen, sha256=digest)
            if _sha256(_read_exact(self.df, dst + off, blen)) != digest:
                _write_exact(self.df, dst + off, data)
                written += 1
            if _sha256(_read_exact(self.df, dst + off, blen)) != digest:
                raise ExecutorError("clone read-back verification failed")
            self.journal.append("BLOCK_COMMIT", op=op_id, block=idx,
                                sha256=digest)
        return {"blocks": nblocks, "written": written, "skipped": skipped}


# --------------------------------------------------------------------------
# Migrate OS: plan + validate + PE script + virtual execution
# --------------------------------------------------------------------------

def plan_migrate_os(source, target_size_bytes,
                    windows_headroom=20 * 1024 ** 3,
                    esp_min_bytes=260 * MIB, windows_min_bytes=None):
    """Plan migrating Windows (ESP + MSR + Windows + Recovery) to a new
    disk. Returns plan with target layout, copy ops, diskpart PE script
    and bcdboot commands. Validation failures raise PlanError."""
    if source.partition_style != "GPT":
        raise pr.PlanError("OS migration plan requires a GPT/UEFI source "
                           "(MBR/BIOS migration is a separate research "
                           "item)")
    by_role = {}
    for p in source.partitions:
        by_role.setdefault(p.role(), []).append(p)
    esp = (by_role.get("ESP") or [None])[0]
    windows = (by_role.get("Windows") or
               [p for p in source.partitions
                if p.drive_letter == "C"] or [None])[0]
    recovery = (by_role.get("Recovery") or [None])[0]
    msr = (by_role.get("MSR") or [None])[0]
    if esp is None:
        raise pr.PlanError("no EFI System Partition found on source")
    if windows is None:
        raise pr.PlanError("no Windows partition found on source "
                           "(is_boot / C:)")
    for p in (esp, windows, recovery):
        if p is not None and p.bitlocker_state() == "active":
            raise pr.PlanError(
                f"{p.ref}: BitLocker active; decrypt fully before "
                f"migration (suspension does not survive a disk swap "
                f"reliably)")
    esp_size = max(esp.size, esp_min_bytes)
    msr_size = msr.size if msr else 16 * MIB
    recovery_size = recovery.size if recovery else 0
    windows_min = windows_min_bytes or max(
        (windows.used_bytes or 0) + windows_headroom,
        64 * 1024 ** 3 if (windows.used_bytes or 0) > 0
        else 32 * 1024 ** 3)
    fixed = MIB + esp_size + msr_size + recovery_size + MIB
    if target_size_bytes < fixed + windows_min:
        raise pr.PlanError(
            f"target {target_size_bytes} too small: ESP {esp_size} + "
            f"MSR {msr_size} + Recovery {recovery_size} + Windows "
            f"minimum {windows_min} + alignment/GPT reserve {2 * MIB}")
    windows_size = align(target_size_bytes - fixed)
    # Target layout: ESP | MSR | Windows | Recovery (Microsoft layout)
    layout, offset = [], MIB
    for role, src, size in (("ESP", esp, esp_size), ("MSR", msr, msr_size),
                            ("Windows", windows, windows_size),
                            ("Recovery", recovery, recovery_size)):
        if size == 0:
            continue
        layout.append({
            "role": role, "offset": offset, "size": size,
            "type_guid": src.type_guid if src else None,
            "unique_guid": str(uuid.uuid4()),  # new disk, new GUIDs
            "name": src.name if src else role,
            "fs": src.fs if src else None,
            "source_offset": src.offset if src else None,
            "source_size": src.size if src else None,
            "copy_length": min(src.size, size) if src else 0,
            "drive_letter": src.drive_letter if src else None,
        })
        offset += size
    diskpart = ["select disk <TARGET_DISK_NUMBER_IN_PE>",
                "clean",
                "convert gpt",
                f"create partition efi size={esp_size // MIB}",
                "format quick fs=fat32 label=\"System\"",
                "assign letter=S",
                f"create partition msr size={msr_size // MIB}",
                f"create partition primary size={windows_size // MIB}",
                "format quick fs=ntfs label=\"Windows\"",
                "assign letter=W"]
    if recovery_size:
        diskpart += [f"create partition primary size="
                     f"{recovery_size // MIB}",
                     "format quick fs=ntfs label=\"Recovery\"",
                     "assign letter=R",
                     "set id=de94bba4-06d1-4d40-a16a-bfd50179d6ac",
                     "gpt attributes=0x8000000000000001"]
    return {
        "kind": "migrate_os", "version": pr.PLAN_VERSION,
        "source_identity": source.identity(),
        "target_size_bytes": target_size_bytes,
        "target_layout": layout,
        "diskpart_script": "\r\n".join(diskpart) + "\r\n",
        "bcdboot_commands": [
            r"bcdboot W:\Windows /s S: /f UEFI",
            r"reagentc /setreimage /path R:\Recovery\WindowsRE /target W:\Windows",
            r"reagentc /enable",
        ],
        "pe_steps": [
            "boot WinPE (persistent entry until migration commits)",
            "re-verify source AND target disk identity (serial/size); "
            "disk numbers differ in PE",
            "run diskpart script on TARGET only (clean is destructive — "
            "identity check first)",
            "journaled raw copy of ESP/Windows/Recovery ranges "
            "(pe_executor CopyEngine); MSR is created empty",
            "bcdboot to write UEFI boot files + BCD on new ESP",
            "reagentc re-register WinRE on new Recovery partition",
            "shutdown, remove/keep source as fallback, first boot with "
            "source detached if possible",
        ],
        "warnings": [
            "storage drivers: if target is NVMe/RAID and source Windows "
            "lacks the boot driver, first boot fails INACCESSIBLE_BOOT_"
            "DEVICE — inject driver (DISM) before migration",
            "BitLocker must be fully decrypted on source; re-enable on "
            "target after successful boot, save new recovery key",
            "Secure Boot / firmware boot order must point at the new ESP",
            "virtual execution verifies layout/copy/GPT only; real BCD/"
            "driver/firmware behaviour is NOT proven by image tests",
        ],
        "plan_id": hashlib.sha256(json.dumps(
            {"src": source.identity(), "layout": layout,
             "target": target_size_bytes}, sort_keys=True).encode()
        ).hexdigest(),
    }


def execute_migrate_virtual(plan, src_path, dst_path, journal_path,
                            fault_hook=None):
    """Execute a migrate_os plan between image files: create target image,
    journaled copy of each partition range, write target GPT, verify
    per-partition hashes against source."""
    if os.path.exists(dst_path):
        raise ExecutorError(f"destination exists, refusing: {dst_path}")
    target_size = plan["target_size_bytes"]
    with open(dst_path, "wb") as f:
        f.truncate(target_size)
    journal = Journal(journal_path)
    journal.append("PLAN", plan_id=plan["plan_id"], kind="migrate_os")
    results = {}
    with open(src_path, "rb") as sf, open(dst_path, "r+b") as df:
        engine = _CrossFileCopy(sf, df, journal)
        for part in plan["target_layout"]:
            if not part["copy_length"]:
                continue
            op_id = f"migrate:{part['role']}"
            src_hash = range_hash(sf, part["source_offset"],
                                  part["copy_length"])
            results[part["role"]] = engine.copy_range(
                op_id, part["source_offset"], part["offset"],
                part["copy_length"])
            if fault_hook:
                fault_hook("after_partition_copy", {"role": part["role"]})
            dst_hash = range_hash(df, part["offset"], part["copy_length"])
            if dst_hash != src_hash:
                raise ExecutorError(
                    f"migrate {part['role']}: hash mismatch after copy")
            results[part["role"]]["sha256"] = src_hash
        entries = gpt_table.entries_from_layout(
            [{"offset": p["offset"], "size": p["size"],
              "type_guid": p["type_guid"], "unique_guid": p["unique_guid"],
              "name": p["name"]} for p in plan["target_layout"]], 512)
        table = gpt_table.GptTable(str(uuid.uuid4()), entries,
                                   disk_size_bytes=target_size)
        gpt_table.write_gpt(df, table)
        health = gpt_table.check_gpt(df, target_size, 512)
        if not health["ok"]:
            raise ExecutorError(f"migrated GPT check failed: {health}")
    journal.append("COMPLETE", plan_id=plan["plan_id"])
    return {"migrated": results, "gpt_ok": True,
            "target_layout": plan["target_layout"]}


# --------------------------------------------------------------------------
# Check / repair / recovery / convert / surface (image files only)
# --------------------------------------------------------------------------

def scan_image_for_partitions(path, step=MIB, sector=512):
    """Find filesystem boot-sector signatures at aligned offsets —
    deleted partitions whose data has not been overwritten show up here.
    Returns candidates with fs type and size from the boot sector."""
    f, size, _ = open_target(path)
    candidates = []
    try:
        offset = 0
        while offset + 512 <= size:
            bs = f.read(512) if offset == 0 else None
            f.seek(offset)
            bs = f.read(512)
            if len(bs) == 512 and bs[510:512] == b"\x55\xaa":
                fs, total = None, None
                if bs[3:11] == b"NTFS    ":
                    fs = "NTFS"
                    total = struct.unpack_from("<Q", bs, 0x28)[0] + 1
                elif bs[82:90] == b"FAT32   ":
                    fs = "FAT32"
                    total = struct.unpack_from("<I", bs, 0x20)[0]
                elif bs[3:11] == b"EXFAT   ":
                    fs = "exFAT"
                    total = struct.unpack_from("<Q", bs, 0x48)[0]
                if fs:
                    candidates.append({
                        "offset": offset, "fs": fs,
                        "size_bytes": (total * sector) if total else None,
                        "confidence": "boot-sector signature + 0x55AA"})
            offset += step
    finally:
        f.close()
    return candidates


def repair_gpt(path, sector=512):
    """Restore a damaged GPT copy from the healthy one. If both copies
    are valid but DISAGREE, refuse: that is either an interrupted table
    transition (journal decides) or real damage — never guess."""
    f, size, _ = open_target(path)
    try:
        health = gpt_table.check_gpt(f, size, sector)
        if health["ok"]:
            return {"repaired": False, "health": health,
                    "note": "both copies healthy and in agreement"}
        tables = {}
        for which in ("primary", "backup"):
            try:
                tables[which] = gpt_table.parse_gpt(f, size, sector, which)
            except gpt_table.TableError:
                pass
        if len(tables) == 2:
            raise ExecutorError(
                "both GPT copies valid but disagree; refusing to guess "
                "which is authoritative (interrupted transition? check "
                "the executor journal)")
        if not tables:
            raise ExecutorError("both GPT copies damaged; partition "
                                "recovery scan + manual rebuild required")
        good = next(iter(tables.values()))
        gpt_table.write_gpt(f, good)
        health2 = gpt_table.check_gpt(f, size, sector)
        if not health2["ok"]:
            raise ExecutorError(f"repair verification failed: {health2}")
        return {"repaired": True, "restored_from":
                next(iter(tables.keys())), "health": health2}
    finally:
        f.close()


_MBR_TO_GPT = {0x07: pr.GPT_BASIC, 0xEF: pr.GPT_ESP, 0x27: pr.GPT_RECOVERY,
               0x0B: pr.GPT_BASIC, 0x0C: pr.GPT_BASIC}
_GPT_TO_MBR = {pr.GPT_BASIC: 0x07, pr.GPT_ESP: 0xEF,
               pr.GPT_RECOVERY: 0x27}


def convert_mbr_to_gpt(path, sector=512):
    f, size, _ = open_target(path)
    try:
        mbr = gpt_table.parse_mbr(f, sector)
        if mbr["protective"]:
            raise ExecutorError("already GPT (protective MBR present)")
        entries = []
        for i, p in enumerate(mbr["partitions"]):
            if p["type"] in (0x05, 0x0F, 0x85):
                raise ExecutorError(
                    "extended/logical partitions present; conversion "
                    "refused (flatten first)")
            entries.append(gpt_table.GptEntry(
                i, _MBR_TO_GPT.get(p["type"], pr.GPT_BASIC),
                str(uuid.uuid4()), p["first_lba"],
                p["first_lba"] + p["sectors"] - 1, 0, ""))
        table = gpt_table.GptTable(str(uuid.uuid4()), entries,
                                   sector_size=sector,
                                   disk_size_bytes=size)
        # Partitions must not collide with GPT structures.
        for e in entries:
            if e.first_lba < table.first_usable_lba or \
                    e.last_lba > table.last_usable_lba:
                raise ExecutorError(
                    "partition overlaps GPT header/entry area; cannot "
                    "convert in place")
        gpt_table.write_gpt(f, table)
        return {"converted": "MBR->GPT", "entries": len(entries),
                "health": gpt_table.check_gpt(f, size, sector),
                "warning": "boot mode must switch BIOS->UEFI; Windows "
                           "needs ESP + bcdboot to boot from GPT"}
    finally:
        f.close()


def convert_gpt_to_mbr(path, sector=512):
    f, size, _ = open_target(path)
    try:
        table = gpt_table.parse_gpt(f, size, sector, "primary")
        if len(table.entries) > 4:
            raise ExecutorError("more than 4 partitions; MBR cannot "
                                "represent this layout")
        parts = [{"offset": e.offset(sector), "size": e.size(sector),
                  "type": _GPT_TO_MBR.get(e.type_guid, 0x07),
                  "bootable": e.type_guid == pr.GPT_BASIC}
                 for e in table.entries]
        mbr = gpt_table.build_mbr(parts, sector)
        f.seek(0)
        f.write(mbr)
        # Zero GPT headers so nothing mistakes this for a GPT disk.
        total_lbas = size // sector
        for lba in (1, total_lbas - 1):
            f.seek(lba * sector)
            f.write(b"\x00" * sector)
        f.flush()
        os.fsync(f.fileno())
        return {"converted": "GPT->MBR", "partitions": len(parts),
                "warning": "boot mode must switch UEFI->BIOS; ESP/MSR/"
                           "Recovery semantics are lost"}
    finally:
        f.close()


def rebuild_mbr(path, sector=512):
    """Rewrite MBR boot area preserving partition table + disk signature
    (image only). Real Windows equivalent: bootsect /nt60 — generated,
    not executed here."""
    f, size, _ = open_target(path)
    try:
        mbr = gpt_table.parse_mbr(f, sector)
        parts = [{"offset": p["offset"], "size": p["size"],
                  "type": p["type"], "bootable": p["bootable"]}
                 for p in mbr["partitions"]]
        rebuilt = gpt_table.build_mbr(
            parts, sector, disk_signature=mbr["disk_signature"])
        f.seek(0)
        f.write(rebuilt)
        f.flush()
        os.fsync(f.fileno())
        return {"rebuilt": True, "partitions_preserved": len(parts),
                "disk_signature_preserved": mbr["disk_signature"],
                "real_windows_equivalent":
                    "bootsect.exe /nt60 SYS /mbr (generated only)"}
    finally:
        f.close()


def surface_scan(path, block=MIB):
    """Read every block; report unreadable ranges. On image files this
    verifies readability end-to-end; on real disks it belongs in PE with
    the same code path (device access gated there)."""
    f, size, _ = open_target(path)
    errors, scanned = [], 0
    try:
        offset = 0
        while offset < size:
            n = min(block, size - offset)
            try:
                f.seek(offset)
                data = f.read(n)
                if len(data) != n:
                    errors.append({"offset": offset, "length": n,
                                   "error": f"short read {len(data)}"})
            except OSError as e:
                errors.append({"offset": offset, "length": n,
                               "error": str(e)})
            scanned += n
            offset += n
    finally:
        f.close()
    return {"size_bytes": size, "scanned_bytes": scanned,
            "errors": errors, "ok": not errors}


def chkdsk_commands(disk):
    cmds = []
    for p in disk.partitions:
        if p.drive_letter and (p.fs or "").upper() in ("NTFS", "FAT32",
                                                        "EXFAT"):
            cmds.append({"ref": p.ref,
                         "readonly": f"chkdsk {p.drive_letter}:",
                         "repair": f"chkdsk {p.drive_letter}: /f",
                         "note": "repair variant needs volume dismount / "
                                 "reboot scheduling for system volume"})
    return cmds


def optimize_commands(disk):
    cmds = []
    for p in disk.partitions:
        if p.drive_letter:
            cmds.append({
                "ref": p.ref,
                "command": f"Optimize-Volume -DriveLetter "
                           f"{p.drive_letter} -Verbose",
                "note": "Windows picks ReTrim for SSD / defrag for HDD; "
                        "never force defrag on SSD"})
    return cmds


# --------------------------------------------------------------------------
# P0 additions (AOMEI observation gap list): allocate / hide / active /
# type-id / properties / quick-partition / init-disk / PE boot disk /
# operation log. Same contract as above: plans are pure, virtual
# execution touches image files only, every destructive virtual execute
# defaults to dry_run=True and requires confirm=True to write, and
# real-disk steps are generated script text for the gated executor /
# human review — never executed here.
# --------------------------------------------------------------------------

import re
import time as _time

GPT_ATTR_PLATFORM_REQUIRED = 0x0000000000000001
GPT_ATTR_LEGACY_BIOS_BOOTABLE = 0x0000000000000004
GPT_ATTR_READ_ONLY = 0x1000000000000000
GPT_ATTR_HIDDEN = 0x4000000000000000
GPT_ATTR_NO_DRIVE_LETTER = 0x8000000000000000

GPT_TYPE_NAMES = {
    pr.GPT_BASIC: "Microsoft basic data",
    pr.GPT_ESP: "EFI System Partition",
    pr.GPT_MSR: "Microsoft Reserved (MSR)",
    pr.GPT_RECOVERY: "Windows Recovery Environment",
    pr.GPT_LDM_METADATA: "LDM metadata (dynamic disk)",
    pr.GPT_LDM_DATA: "LDM data (dynamic disk)",
    pr.GPT_STORAGE_SPACES: "Microsoft Storage Spaces",
    "0fc63daf-8483-4772-8e79-3d69d8477de4": "Linux filesystem",
    "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f": "Linux swap",
    "21686148-6449-6e6f-744e-656564454649": "BIOS boot",
    "933ac7e1-2eb4-4f13-b844-0e14e2aef915": "Linux /home",
}
MBR_TYPE_NAMES = {
    0x01: "FAT12", 0x04: "FAT16 (<32MiB)", 0x05: "Extended (CHS)",
    0x06: "FAT16", 0x07: "NTFS/exFAT", 0x0B: "FAT32 (CHS)",
    0x0C: "FAT32 (LBA)", 0x0E: "FAT16 (LBA)", 0x0F: "Extended (LBA)",
    0x11: "Hidden FAT12", 0x14: "Hidden FAT16", 0x16: "Hidden FAT16",
    0x17: "Hidden NTFS/exFAT", 0x1B: "Hidden FAT32 (CHS)",
    0x1C: "Hidden FAT32 (LBA)", 0x1E: "Hidden FAT16 (LBA)",
    0x27: "Windows Recovery (hidden NTFS)", 0x82: "Linux swap",
    0x83: "Linux filesystem", 0x8E: "Linux LVM",
    0xA5: "FreeBSD", 0xEE: "GPT protective", 0xEF: "EFI System",
}
# MBR base types whose +0x10 variant is the conventional "hidden" type.
_MBR_HIDEABLE = {0x01, 0x04, 0x06, 0x07, 0x0B, 0x0C, 0x0E}


def _align_down(n, a=MIB):
    return n // a * a


def _check_confirm(confirm, dry_run, what):
    """Dangerous-op gate: dry-run previews always pass; writing needs
    an explicit boolean confirm=True (truthy strings do not count)."""
    if not dry_run and confirm is not True:
        raise pr.PlanError(
            f"{what}: refusing to write without confirm=True "
            f"(dry_run=True is the default preview)")


def _plan_id(core):
    blob = json.dumps(core, sort_keys=True,
                      separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


def _open_image_ro(path):
    """Read-only image open with the same device refusal as
    pe_executor.open_target (dry-run previews never open r+b)."""
    p = os.fspath(path)
    low = p.replace("/", "\\").lower()
    if low.startswith("\\dev\\") or p.startswith("/dev/") or \
            low.startswith("\\\\.\\physicaldrive") or \
            low.startswith("\\\\.\\volume"):
        raise ExecutorError(f"refusing device path {p} (image files only)")
    if not os.path.isfile(p):
        raise ExecutorError(f"target image file not found: {p}")
    return open(p, "rb"), os.path.getsize(p)


def _image_table(f, size, sector=512):
    """Classify an image: ("GPT", GptTable) | ("MBR", mbr dict) |
    ("RAW", None). A protective MBR with a damaged GPT raises — that is
    damage to repair, not a blank disk to initialise over."""
    try:
        mbr = gpt_table.parse_mbr(f, sector)
    except gpt_table.TableError:
        return "RAW", None
    if mbr["protective"]:
        return "GPT", gpt_table.parse_gpt(f, size, sector, "primary")
    if mbr["partitions"]:
        return "MBR", mbr
    return "RAW", mbr


def _image_existing_partitions(path, sector=512):
    """Partition count already on an image (0 for missing/blank)."""
    if not os.path.isfile(os.fspath(path)):
        return 0, "MISSING"
    f, size = _open_image_ro(path)
    try:
        style, table = _image_table(f, size, sector)
        if style == "GPT":
            return len(table.entries), style
        if style == "MBR":
            return len(table["partitions"]), style
        return 0, style
    finally:
        f.close()


def _prepare_image_write(path, size_bytes, dry_run, confirm,
                         overwrite_existing, what, sector=512):
    """Shared gate for destructive virtual executes (quick-partition /
    init / PE disk). Returns info dict; `blocked` lists reasons a real
    write would be refused (dry-run reports them instead of raising).
    Creates/truncates the image only on a confirmed real execute."""
    path = os.fspath(path)
    existing, style = _image_existing_partitions(path, sector)
    blocked = []
    if existing and not overwrite_existing:
        blocked.append(
            f"image already has {existing} partition(s) ({style}); "
            f"pass overwrite_existing=True (with confirm=True) to "
            f"replace its partition table")
    if os.path.isfile(path) and size_bytes is not None and \
            os.path.getsize(path) != size_bytes:
        blocked.append(
            f"image size {os.path.getsize(path)} != planned size "
            f"{size_bytes} (wrong image?)")
    info = {"path": path, "existing_partitions": existing,
            "existing_style": style, "blocked": blocked,
            "would_create": not os.path.isfile(path)}
    if dry_run:
        return info
    _check_confirm(confirm, dry_run, what)
    if blocked:
        raise pr.PlanError(f"{what}: " + "; ".join(blocked))
    if not os.path.isfile(path):
        if not size_bytes:
            raise pr.PlanError(
                f"{what}: image does not exist and no size_bytes given "
                f"to create it")
        with open(path, "wb") as f:
            f.truncate(size_bytes)
            f.flush()
            os.fsync(f.fileno())
        info["created"] = True
    return info


# --------------------------------------------------------------------------
# Allocate free space: donor partition -> target partition (wizard)
# --------------------------------------------------------------------------

def _donor_floor(donor, headroom_bytes, min_partition_bytes):
    floor = min_partition_bytes
    if donor.used_bytes is not None:
        floor = max(floor, donor.used_bytes + headroom_bytes)
    if donor.supported_size_min is not None:
        floor = max(floor, int(donor.supported_size_min))
    return floor


def allocate_capacity(disk, donor_ref, target_ref,
                      headroom_bytes=2 * 1024 ** 3,
                      min_partition_bytes=64 * MIB):
    """Wizard step 1: how much can donor give target, and what blocks
    it. Read-only; the UI slider max is max_amount_bytes."""
    donor, target = disk.find(donor_ref), disk.find(target_ref)
    if donor is target:
        raise pr.PlanError("donor and target are the same partition")
    parts = disk.partitions
    di, ti = parts.index(donor), parts.index(target)
    blockers = parts[min(di, ti) + 1:max(di, ti)]
    floor = _donor_floor(donor, headroom_bytes, min_partition_bytes)
    max_amount = _align_down(donor.size - floor)
    blocked = []
    for p in [donor, target] + blockers:
        if p.type_guid in pr.REFUSE_MOVE_TYPES:
            blocked.append(f"{p.ref} is {p.role()}; refusing to "
                           f"move/resize it in this version")
        if p.bitlocker_state() == "active":
            blocked.append(f"{p.ref}: BitLocker protection is ON; "
                           f"decrypt (preferred) or suspend with the "
                           f"recovery key saved first")
    if max_amount <= 0:
        blocked.append(
            f"donor {donor.ref} has nothing to give: size {donor.size} "
            f"<= floor {floor} (used={donor.used_bytes}, "
            f"headroom={headroom_bytes})")
    return {
        "donor": donor.ref, "target": target.ref,
        "direction": "donor_right_of_target" if di > ti
                     else "donor_left_of_target",
        "blockers": [p.ref for p in blockers],
        "donor_size": donor.size, "donor_used_bytes": donor.used_bytes,
        "donor_floor_bytes": floor,
        "max_amount_bytes": max(0, max_amount),
        "target_size": target.size,
        "can_allocate": not blocked,
        "blocked": blocked,
    }


def plan_allocate(disk, donor_ref, target_ref, amount_bytes,
                  headroom_bytes=2 * 1024 ** 3,
                  min_partition_bytes=64 * MIB):
    """Allocate `amount_bytes` from donor directly to target.

    Donor right of target: exactly partition_real.plan_extend's ops
    (shrink donor from left, move blockers right-to-left, extend
    target) — pe_executor-compatible. Donor left of target: shrink
    donor from right, move blockers left-to-right, move+extend target
    leftwards — simulated here, but real execution is plan-only until
    pe_executor.compile_steps learns shrink_right/extend_left.
    Every intermediate layout is simulation-validated either way."""
    cap = allocate_capacity(disk, donor_ref, target_ref, headroom_bytes,
                            min_partition_bytes)
    if cap["blocked"]:
        raise pr.PlanError("allocate refused: " + "; ".join(cap["blocked"]))
    if isinstance(amount_bytes, bool) or \
            not isinstance(amount_bytes, int) or amount_bytes <= 0:
        raise pr.PlanError("amount_bytes must be a positive int")
    amount = align(amount_bytes)
    if amount > cap["max_amount_bytes"]:
        raise pr.PlanError(
            f"amount {amount} exceeds donor capacity "
            f"{cap['max_amount_bytes']} (donor floor "
            f"{cap['donor_floor_bytes']}); pick a smaller amount")
    donor, target = disk.find(donor_ref), disk.find(target_ref)
    wizard = [
        {"step": 1, "title": "选择捐赠分区",
         "detail": f"{donor.ref} 当前 {donor.size} 字节，"
                   f"最多可分出 {cap['max_amount_bytes']} 字节"},
        {"step": 2, "title": "选择接收分区",
         "detail": f"{target.ref} 当前 {target.size} 字节"},
        {"step": 3, "title": "确认分配量",
         "detail": f"分配 {amount} 字节：{donor.ref} -> "
                   f"{donor.size - amount}，{target.ref} -> "
                   f"{target.size + amount}"},
        {"step": 4, "title": "模拟校验与确认",
         "detail": "每一步中间布局已模拟校验；真盘执行前仍需备份确认"
                   "与磁盘身份复核（check_gates）"},
    ]
    if cap["direction"] == "donor_right_of_target":
        plan = pr.plan_extend(disk, target_ref, donor_ref, amount,
                              headroom_bytes=headroom_bytes,
                              min_partition_bytes=min_partition_bytes)
        plan["kind"] = "allocate"
        plan["executor_compatible"] = True
    else:
        parts = disk.partitions
        di, ti = parts.index(donor), parts.index(target)
        blockers = parts[di + 1:ti]
        ops = [{
            "op": "shrink_right", "partition": donor.number,
            "ref": donor.ref, "unique_guid": donor.unique_guid,
            "from_offset": donor.offset, "to_offset": donor.offset,
            "from_size": donor.size, "to_size": donor.size - amount,
            "fs": donor.fs,
        }]
        for p in blockers:  # left-to-right into the freed tail gap
            ops.append({
                "op": "move", "partition": p.number, "ref": p.ref,
                "unique_guid": p.unique_guid,
                "from_offset": p.offset, "to_offset": p.offset - amount,
                "from_size": p.size, "to_size": p.size, "fs": p.fs,
                "copy_src": p.offset, "copy_dst": p.offset - amount,
                "copy_length": p.size,
            })
        ops.append({
            "op": "extend_left", "partition": target.number,
            "ref": target.ref, "unique_guid": target.unique_guid,
            "from_offset": target.offset,
            "to_offset": target.offset - amount,
            "from_size": target.size, "to_size": target.size + amount,
            "fs": target.fs,
            "copy_src": target.offset,
            "copy_dst": target.offset - amount,
            "copy_length": target.size,
        })
        warnings = []
        if donor.used_bytes is None:
            warnings.append(
                f"donor {donor.ref}: used space unknown; floor check "
                f"used minimum size only — verify free space first")
        if donor.supported_size_min is None:
            warnings.append(
                f"donor {donor.ref}: Get-PartitionSupportedSize "
                f"unavailable; NTFS shrink may still be refused by "
                f"Windows (unmovable metadata)")
        for p in [target, donor] + blockers:
            if p.bitlocker_state() == "unknown":
                warnings.append(f"{p.ref}: BitLocker state unknown; "
                                f"gate will require a fresh check")
        plan = {
            "version": pr.PLAN_VERSION, "kind": "allocate",
            "created_unix": int(_time.time()),
            "disk_identity": disk.identity(),
            "target": target.ref, "donor": donor.ref, "amount": amount,
            "ops": ops, "warnings": warnings,
            "initial_layout": [p.to_dict() for p in parts],
            "executor_compatible": False,
        }
        plan["final_layout"] = pr.simulate_plan(disk, plan)
    plan["direction"] = cap["direction"]
    plan["capacity"] = cap
    plan["wizard_steps"] = wizard
    plan["before_after"] = {
        donor.ref: {"from_size": donor.size,
                    "to_size": donor.size - amount},
        target.ref: {"from_size": target.size,
                     "to_size": target.size + amount},
    }
    plan["dry_run"] = True
    plan["confirm_required"] = True
    if not plan["executor_compatible"]:
        plan.setdefault("warnings", []).append(
            "left-donor allocate: real-disk execution is plan-only in "
            "this version (pe_executor does not yet compile "
            "shrink_right/extend_left); plan + simulation + virtual "
            "execution are verified")
    plan["plan_id"] = pr.plan_hash(plan)
    return plan


def execute_allocate_virtual(vd, donor_name, target_name, amount_bytes,
                             confirm=False, dry_run=True):
    """Allocate on an engine.VirtualDisk image: shrink donor, shift
    blockers, grow target, verifying every payload hash survives.
    The whole sequence is pre-validated on a layout copy before any
    byte moves; dry-run (default) only reports before/after."""
    donor, target = vd._get(donor_name), vd._get(target_name)
    if donor is target:
        raise pr.PlanError("donor and target are the same partition")
    if isinstance(amount_bytes, bool) or \
            not isinstance(amount_bytes, int) or amount_bytes <= 0:
        raise pr.PlanError("amount_bytes must be a positive int")
    amount = align(amount_bytes)
    if donor.size - amount < donor.used:
        raise pr.PlanError(
            f"donor {donor_name}: shrinking by {amount} leaves "
            f"{donor.size - amount} < used {donor.used}")
    parts = sorted(vd.parts, key=lambda p: p.start)
    di, ti = parts.index(donor), parts.index(target)
    blockers = parts[min(di, ti) + 1:max(di, ti)]
    # (name, new_start, new_size) in data-safe order.
    if di > ti:  # donor right: shrink+shift right, blockers R->L, grow
        seq = [(donor.name, donor.start + amount, donor.size - amount)]
        seq += [(p.name, p.start + amount, p.size)
                for p in reversed(blockers)]
        seq.append((target.name, target.start, target.size + amount))
    else:        # donor left: shrink, blockers L->R, shift+grow target
        seq = [(donor.name, donor.start, donor.size - amount)]
        seq += [(p.name, p.start - amount, p.size) for p in blockers]
        seq.append((target.name, target.start - amount,
                    target.size + amount))
    # Pre-validate every intermediate layout before writing anything.
    candidate = copy.deepcopy(vd.parts)
    for name, new_start, new_size in seq:
        cp = next(x for x in candidate if x.name == name)
        cp.start, cp.size = new_start, new_size
        _validate_layout(candidate, vd.size)
    before = {p.name: {"start": p.start, "size": p.size}
              for p in vd.parts}
    result = {"dry_run": dry_run, "executed": False, "amount": amount,
              "donor": donor_name, "target": target_name,
              "sequence": [{"name": n, "to_start": s, "to_size": z}
                           for n, s, z in seq],
              "before": before,
              "after": {p.name: {"start": p.start, "size": p.size}
                        for p in candidate}}
    if dry_run:
        return result
    _check_confirm(confirm, dry_run, "allocate (virtual)")
    hashes = {p.name: vd.payload_hash(p) for p in vd.parts if p.used}
    for name, new_start, new_size in seq:
        p = vd._get(name)
        if new_size < p.size:
            vd.resize(name, new_size)
        if new_start != p.start:
            vd.move(name, new_start)
        if new_size > vd._get(name).size:
            vd.resize(name, new_size)
    vd.validate()
    for name, digest in hashes.items():
        if vd.payload_hash(vd._get(name)) != digest:
            raise ExecutorError(f"allocate: payload hash changed for "
                                f"{name}")
    result["executed"] = True
    result["payload_hashes_preserved"] = sorted(hashes)
    return result


# --------------------------------------------------------------------------
# Properties (read-only)
# --------------------------------------------------------------------------

def _type_info(p):
    if p.type_guid:
        return {"kind": "gpt", "type_guid": p.type_guid,
                "type_name": GPT_TYPE_NAMES.get(p.type_guid, "unknown")}
    if p.mbr_type is not None:
        return {"kind": "mbr", "mbr_type": p.mbr_type,
                "mbr_type_hex": f"0x{p.mbr_type:02X}",
                "type_name": MBR_TYPE_NAMES.get(p.mbr_type, "unknown"),
                "hidden_variant": p.mbr_type in
                {t | 0x10 for t in _MBR_HIDEABLE}}
    return {"kind": "unknown", "type_name": "unknown"}


def partition_properties(disk, ref):
    """Full property sheet for one partition of a real-layout disk."""
    p = disk.find(ref)
    parts = disk.partitions
    idx = parts.index(p)
    prev_end = parts[idx - 1].end if idx else 0
    next_start = (parts[idx + 1].offset if idx + 1 < len(parts)
                  else disk.size_bytes)
    free = (p.size - p.used_bytes) if p.used_bytes is not None else None
    warnings = []
    if p.offset % MIB:
        warnings.append("offset is not 1MiB-aligned")
    if p.used_bytes is None:
        warnings.append("used space unknown (no volume data)")
    if p.bitlocker_state() == "unknown" and p.drive_letter:
        warnings.append("BitLocker state unknown")
    if p.is_hidden:
        warnings.append("partition is hidden")
    if not p.drive_letter and p.role() == "Data":
        warnings.append("no drive letter assigned")
    return {
        "ref": p.ref, "number": p.number, "name": p.name,
        "label": p.label, "drive_letter": p.drive_letter,
        "role": p.role(), "fs": p.fs,
        "offset": p.offset, "size": p.size, "end": p.end,
        "used_bytes": p.used_bytes, "free_bytes": free,
        "used_pct": (round(100.0 * p.used_bytes / p.size, 2)
                     if p.used_bytes is not None and p.size else None),
        "offset_aligned_1mib": p.offset % MIB == 0,
        "size_aligned_1mib": p.size % MIB == 0,
        "free_before_bytes": p.offset - prev_end,
        "free_after_bytes": next_start - p.end,
        "type": _type_info(p),
        "unique_guid": p.unique_guid,
        "flags": {"is_system": p.is_system, "is_boot": p.is_boot,
                  "is_hidden": p.is_hidden, "is_active": p.is_active},
        "bitlocker_state": p.bitlocker_state(),
        "supported_size_min": p.supported_size_min,
        "supported_size_max": p.supported_size_max,
        "movable": p.type_guid not in pr.REFUSE_MOVE_TYPES and
                   p.bitlocker_state() != "active",
        "disk_number": disk.number,
        "partition_style": disk.partition_style,
        "warnings": warnings,
    }


def disk_properties(disk):
    """Property sheet for a whole real-layout disk, incl. free gaps."""
    gaps, prev = [], 0
    for p in disk.partitions:
        if p.offset > prev:
            gaps.append({"offset": prev, "size": p.offset - prev})
        prev = max(prev, p.end)
    if disk.size_bytes > prev:
        gaps.append({"offset": prev, "size": disk.size_bytes - prev})
    warnings = []
    if disk.partition_style == "RAW":
        warnings.append("disk is RAW/uninitialised (no partition table)")
    if not disk.serial:
        warnings.append("no serial number (weak identity for planning)")
    return {
        "identity": disk.identity(), "model": disk.model,
        "bus_type": disk.bus_type, "health": disk.health,
        "is_boot": disk.is_boot, "is_system": disk.is_system,
        "physical_sector_size": disk.physical_sector_size,
        "partition_count": len(disk.partitions),
        "allocated_bytes": sum(p.size for p in disk.partitions),
        "unallocated_bytes": sum(g["size"] for g in gaps),
        "free_gaps": gaps,
        "largest_gap_bytes": max([g["size"] for g in gaps] or [0]),
        "partitions": [partition_properties(disk, p.number)
                       for p in disk.partitions],
        "warnings": warnings,
    }


def image_properties(path, sector=512):
    """Property sheet for a virtual image file (GPT/MBR/RAW)."""
    f, size = _open_image_ro(path)
    try:
        style, table = _image_table(f, size, sector)
        out = {"path": os.fspath(path), "size_bytes": size,
               "partition_style": style, "sector_size": sector,
               "partitions": []}
        if style == "GPT":
            out["disk_guid"] = table.disk_guid
            out["gpt_health"] = gpt_table.check_gpt(f, size, sector)
            for e in table.entries:
                out["partitions"].append({
                    "entry_index": e.index, "name": e.name,
                    "offset": e.offset(sector), "size": e.size(sector),
                    "type_guid": e.type_guid,
                    "type_name": GPT_TYPE_NAMES.get(e.type_guid,
                                                    "unknown"),
                    "unique_guid": e.unique_guid,
                    "attributes": e.attributes,
                    "attributes_hex": f"0x{e.attributes:016X}",
                    "flags": {
                        "hidden": bool(e.attributes & GPT_ATTR_HIDDEN),
                        "no_drive_letter": bool(
                            e.attributes & GPT_ATTR_NO_DRIVE_LETTER),
                        "read_only": bool(e.attributes &
                                          GPT_ATTR_READ_ONLY),
                        "platform_required": bool(
                            e.attributes & GPT_ATTR_PLATFORM_REQUIRED),
                        "legacy_bios_bootable": bool(
                            e.attributes &
                            GPT_ATTR_LEGACY_BIOS_BOOTABLE),
                    },
                    "offset_aligned_1mib": e.offset(sector) % MIB == 0,
                })
        elif style == "MBR":
            out["disk_signature"] = table["disk_signature"]
            for p in table["partitions"]:
                out["partitions"].append({
                    "entry_index": p["index"], "offset": p["offset"],
                    "size": p["size"], "mbr_type": p["type"],
                    "mbr_type_hex": f"0x{p['type']:02X}",
                    "type_name": MBR_TYPE_NAMES.get(p["type"],
                                                    "unknown"),
                    "flags": {"active": p["bootable"],
                              "hidden": p["type"] in
                              {t | 0x10 for t in _MBR_HIDEABLE}},
                    "offset_aligned_1mib": p["offset"] % MIB == 0,
                })
        return out
    finally:
        f.close()


# --------------------------------------------------------------------------
# Hide / active / type-id: plan (real layout) + virtual execute (image)
# Virtual executes address a partition by GPT entry_index (0-based slot)
# or unique_guid, or by MBR slot entry_index — NOT by Windows partition
# number, which is not a stable slot identity. Plans carry both the
# Windows number (for diskpart text) and the unique GUID (for the
# executor) so the page/MCP layer never has to guess.
# --------------------------------------------------------------------------

def plan_hide(disk, ref, hidden=True):
    """Plan hiding/unhiding a partition. Hiding the system/boot
    partition is refused; hiding a lettered data partition warns that
    the letter goes away and paths through it break."""
    p = disk.find(ref)
    if hidden and (p.is_system or p.is_boot or p.drive_letter == "C"):
        raise pr.PlanError(
            f"{p.ref}: refusing to hide the system/boot partition")
    if hidden and p.role() in ("ESP", "MSR"):
        raise pr.PlanError(
            f"{p.ref} is {p.role()}; it already has no drive letter, "
            f"hiding it further risks firmware/boot confusion")
    warnings = []
    if hidden and p.drive_letter:
        warnings.append(
            f"hiding removes drive letter {p.drive_letter}:; shortcuts, "
            f"services and paths using it will break until unhidden")
    if not hidden:
        warnings.append(
            "unhiding clears hidden/no-letter flags; assigning a drive "
            "letter afterwards is a separate step")
    if disk.partition_style == "MBR":
        if p.mbr_type is None:
            raise pr.PlanError(f"{p.ref}: MBR type unknown, cannot plan "
                               f"hide via type bit")
        base = p.mbr_type & ~0x10
        if base not in _MBR_HIDEABLE:
            raise pr.PlanError(
                f"{p.ref}: MBR type 0x{p.mbr_type:02X} has no "
                f"conventional hidden variant; refusing")
        new_type = base | 0x10 if hidden else base
        script = (f"select disk {disk.number}\r\n"
                  f"select partition {p.number}\r\n"
                  f"set id={new_type:02x} override\r\n")
        change = {"mbr_type_from": p.mbr_type, "mbr_type_to": new_type}
    elif disk.partition_style == "GPT":
        verb = "set" if hidden else "clear"
        lines = [f"select disk {disk.number}",
                 f"select partition {p.number}"]
        if hidden and p.drive_letter:
            lines.append(f"remove letter={p.drive_letter}")
        lines += [f"attributes volume {verb} hidden",
                  f"attributes volume {verb} nodefaultdriveletter"]
        script = "\r\n".join(lines) + "\r\n"
        change = {"gpt_attributes_set": ["hidden", "no_drive_letter"]
                  if hidden else [],
                  "gpt_attributes_clear": [] if hidden else
                  ["hidden", "no_drive_letter"]}
    else:
        raise pr.PlanError(f"hide needs GPT or MBR disk, got "
                           f"{disk.partition_style}")
    plan = {"kind": "hide" if hidden else "unhide",
            "version": pr.PLAN_VERSION, "dry_run": True,
            "confirm_required": True, "destructive": False,
            "disk_identity": disk.identity(), "ref": p.ref,
            "partition": p.number, "unique_guid": p.unique_guid,
            "hidden": hidden, "change": change, "warnings": warnings,
            "diskpart_script": script}
    plan["plan_id"] = _plan_id({k: plan[k] for k in
                                ("kind", "disk_identity", "partition",
                                 "unique_guid", "change")})
    return plan


def _find_gpt_entry(table, entry_index, unique_guid):
    for e in table.entries:
        if unique_guid and e.unique_guid == \
                str(unique_guid).strip("{}").lower():
            return e
        if entry_index is not None and e.index == entry_index:
            return e
    raise pr.PlanError(
        f"GPT entry not found (entry_index={entry_index}, "
        f"unique_guid={unique_guid})")


def _mbr_slot(f, entry_index, sector=512):
    if entry_index is None or not (0 <= int(entry_index) <= 3):
        raise pr.PlanError("MBR operations need entry_index 0..3")
    f.seek(0)
    raw = bytearray(f.read(512))
    if len(raw) != 512 or raw[510:512] != b"\x55\xaa":
        raise pr.PlanError("MBR signature missing")
    off = 446 + int(entry_index) * 16
    if raw[off + 4] == 0:
        raise pr.PlanError(f"MBR slot {entry_index} is empty")
    return raw, off


def _write_mbr_sector(f, raw):
    f.seek(0)
    f.write(bytes(raw))
    f.flush()
    os.fsync(f.fileno())


def execute_hide_virtual(path, entry_index=None, unique_guid=None,
                         hidden=True, confirm=False, dry_run=True,
                         sector=512):
    """Hide/unhide on an image file. GPT: hidden + no-drive-letter
    attribute bits. MBR: type byte hidden variant. Dry-run default."""
    if dry_run:
        f, size = _open_image_ro(path)
    else:
        _check_confirm(confirm, dry_run, "hide/unhide (virtual)")
        f, size, _ = open_target(path)
    try:
        style, table = _image_table(f, size, sector)
        if style == "GPT":
            e = _find_gpt_entry(table, entry_index, unique_guid)
            before = e.attributes
            if hidden:
                e.attributes |= GPT_ATTR_HIDDEN | \
                    GPT_ATTR_NO_DRIVE_LETTER
            else:
                e.attributes &= ~(GPT_ATTR_HIDDEN |
                                  GPT_ATTR_NO_DRIVE_LETTER)
            result = {"style": style, "entry_index": e.index,
                      "unique_guid": e.unique_guid, "hidden": hidden,
                      "attributes_before": before,
                      "attributes_after": e.attributes,
                      "changed": before != e.attributes}
            if not dry_run and result["changed"]:
                gpt_table.write_gpt(f, table)
                health = gpt_table.check_gpt(f, size, sector)
                if not health["ok"]:
                    raise ExecutorError(f"GPT check failed after hide: "
                                        f"{health}")
                result["gpt_health"] = health
        elif style == "MBR":
            raw, off = _mbr_slot(f, entry_index, sector)
            before = raw[off + 4]
            base = before & ~0x10
            if base not in _MBR_HIDEABLE:
                raise pr.PlanError(
                    f"MBR type 0x{before:02X} has no conventional "
                    f"hidden variant; refusing")
            after = base | 0x10 if hidden else base
            raw[off + 4] = after
            result = {"style": style, "entry_index": int(entry_index),
                      "hidden": hidden, "mbr_type_before": before,
                      "mbr_type_after": after,
                      "changed": before != after}
            if not dry_run and result["changed"]:
                _write_mbr_sector(f, raw)
        else:
            raise pr.PlanError("hide: image has no partition table "
                               "(RAW); initialise it first")
        result.update({"dry_run": dry_run,
                       "executed": not dry_run})
        return result
    finally:
        f.close()


def plan_set_active(disk, ref):
    """Plan setting the MBR active (boot) flag. GPT has no active
    flag — UEFI firmware boots the ESP — so GPT is refused, not
    silently mapped to something else."""
    if disk.partition_style == "GPT":
        raise pr.PlanError(
            "GPT disks have no active-partition flag; UEFI boots via "
            "the EFI System Partition + firmware boot entries. "
            "Refusing to fake it")
    if disk.partition_style != "MBR":
        raise pr.PlanError(f"active flag needs an MBR disk, got "
                           f"{disk.partition_style}")
    p = disk.find(ref)
    if p.mbr_type in (0x05, 0x0F, 0x85):
        raise pr.PlanError(f"{p.ref}: extended partition cannot be "
                           f"the active boot partition")
    warnings = []
    if (p.fs or "").upper() not in ("NTFS", "FAT32", "FAT", "EXFAT"):
        warnings.append(
            f"{p.ref} filesystem {p.fs!r} is not a usual Windows boot "
            f"filesystem; active flag alone does not make it bootable "
            f"(boot code + bootmgr/BCD must exist on it)")
    if p.is_hidden:
        warnings.append(f"{p.ref} is hidden; unhide it before booting "
                        f"from it")
    others = [q.ref for q in disk.partitions
              if q is not p and q.is_active]
    if others:
        warnings.append(f"active flag moves from {others} to {p.ref}; "
                        f"exactly one partition stays active")
    plan = {"kind": "set_active", "version": pr.PLAN_VERSION,
            "dry_run": True, "confirm_required": True,
            "destructive": False, "disk_identity": disk.identity(),
            "ref": p.ref, "partition": p.number,
            "unique_guid": p.unique_guid, "warnings": warnings,
            "diskpart_script":
                f"select disk {disk.number}\r\n"
                f"select partition {p.number}\r\nactive\r\n"}
    plan["plan_id"] = _plan_id({k: plan[k] for k in
                                ("kind", "disk_identity", "partition")})
    return plan


def execute_set_active_virtual(path, entry_index, confirm=False,
                               dry_run=True, sector=512):
    """Set exactly one MBR slot active on an image. GPT refused."""
    if dry_run:
        f, size = _open_image_ro(path)
    else:
        _check_confirm(confirm, dry_run, "set active (virtual)")
        f, size, _ = open_target(path)
    try:
        style, _table = _image_table(f, size, sector)
        if style == "GPT":
            raise pr.PlanError(
                "GPT image has no active flag; UEFI boots via ESP")
        if style != "MBR":
            raise pr.PlanError("set active: image has no MBR partition "
                               "table (RAW)")
        raw, off = _mbr_slot(f, entry_index, sector)
        if raw[off + 4] in (0x05, 0x0F, 0x85):
            raise pr.PlanError("extended partition cannot be active")
        before = [i for i in range(4)
                  if raw[446 + i * 16] == 0x80]
        for i in range(4):
            slot = 446 + i * 16
            if raw[slot + 4] != 0:
                raw[slot] = 0x80 if i == int(entry_index) else 0x00
        result = {"style": style, "entry_index": int(entry_index),
                  "active_before": before,
                  "active_after": [int(entry_index)],
                  "changed": before != [int(entry_index)],
                  "dry_run": dry_run, "executed": not dry_run}
        if not dry_run and result["changed"]:
            _write_mbr_sector(f, raw)
        return result
    finally:
        f.close()


_TYPE_ALIASES = {
    "basic": ("gpt", pr.GPT_BASIC), "ntfs": ("mbr", 0x07),
    "exfat": ("mbr", 0x07), "fat32": ("mbr", 0x0C),
    "fat32_chs": ("mbr", 0x0B), "fat16": ("mbr", 0x06),
    "esp": ("gpt", pr.GPT_ESP), "efi": ("gpt", pr.GPT_ESP),
    "msr": ("gpt", pr.GPT_MSR), "recovery": ("gpt", pr.GPT_RECOVERY),
    "linux": ("gpt", "0fc63daf-8483-4772-8e79-3d69d8477de4"),
    "linux_swap": ("gpt", "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f"),
    "swap": ("gpt", "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f"),
    "bios_boot": ("gpt", "21686148-6449-6e6f-744e-656564454649"),
    "hidden_ntfs": ("mbr", 0x17), "hidden_fat32": ("mbr", 0x1C),
}


def parse_type_id(value, style):
    """Parse a type-id request for a GPT or MBR disk. Accepts alias
    names, MBR hex (0x07 / '07'), ints, and GPT GUID strings. Returns
    the GUID (GPT) or int byte (MBR). Refuses zero/protective/
    extended types: those are structural, not a partition identity."""
    style = str(style or "").upper()
    if isinstance(value, str):
        v = value.strip().strip("{}").lower()
        if v in _TYPE_ALIASES:
            alias_style, alias_value = _TYPE_ALIASES[v]
            if style == "GPT" and alias_style == "gpt":
                return alias_value
            if style == "MBR" and alias_style == "mbr":
                return alias_value
            # Cross-style alias: map the common identities.
            cross = {("MBR", "esp"): 0xEF, ("MBR", "recovery"): 0x27,
                     ("MBR", "linux"): 0x83, ("MBR", "swap"): 0x82,
                     ("MBR", "linux_swap"): 0x82,
                     ("GPT", "ntfs"): pr.GPT_BASIC,
                     ("GPT", "exfat"): pr.GPT_BASIC,
                     ("GPT", "fat32"): pr.GPT_BASIC,
                     ("GPT", "fat16"): pr.GPT_BASIC}
            if (style, v) in cross:
                return cross[(style, v)]
            raise pr.PlanError(
                f"type alias {value!r} has no {style} equivalent")
        if style == "GPT":
            try:
                return str(uuid.UUID(v))
            except ValueError:
                raise pr.PlanError(f"not a valid GPT type GUID: "
                                   f"{value!r}")
        try:
            value = int(v, 16)
        except ValueError:
            raise pr.PlanError(f"not a valid MBR type id: {value!r}")
    if style == "GPT":
        raise pr.PlanError("GPT type id must be a GUID or alias, not "
                           "a number")
    if style != "MBR":
        raise pr.PlanError(f"type id needs GPT or MBR disk, got {style}")
    if isinstance(value, bool) or not isinstance(value, int) or \
            not (0 <= value <= 0xFF):
        raise pr.PlanError("MBR type id must be an int in 0..255")
    if value == 0x00:
        raise pr.PlanError("type 0x00 means empty slot; refusing "
                           "(that is delete, not retype)")
    if value == 0xEE:
        raise pr.PlanError("type 0xEE is the GPT protective entry; "
                           "refusing")
    if value in (0x05, 0x0F, 0x85):
        raise pr.PlanError(f"type 0x{value:02X} is an extended-"
                           f"partition container; refusing")
    return value


def plan_set_type_id(disk, ref, new_type):
    """Plan changing a partition's type ID (MBR byte / GPT GUID).
    Changing system-role types (ESP/MSR/Recovery) or retyping the
    boot partition is allowed only as an explicit, warned plan —
    execution still needs confirm at the executor gate."""
    p = disk.find(ref)
    parsed = parse_type_id(new_type, disk.partition_style)
    warnings = [
        "changing the type ID does not convert the filesystem; the "
        "contents stay exactly as they are"]
    if disk.partition_style == "GPT":
        change = {"type_guid_from": p.type_guid,
                  "type_guid_to": parsed,
                  "type_name_to": GPT_TYPE_NAMES.get(parsed, "custom")}
        if p.type_guid in (pr.GPT_ESP, pr.GPT_MSR, pr.GPT_RECOVERY) \
                and parsed != p.type_guid:
            warnings.append(
                f"{p.ref} is currently {p.role()}; retyping it away "
                f"can make the disk unbootable / lose WinRE")
        if parsed == pr.GPT_ESP and (p.fs or "").upper() != "FAT32":
            warnings.append("ESP partitions must be FAT32; this one "
                            f"is {p.fs!r}")
        if parsed == pr.GPT_MSR and p.drive_letter:
            warnings.append("MSR must have no filesystem/drive letter")
        script = (f"select disk {disk.number}\r\n"
                  f"select partition {p.number}\r\n"
                  f"set id={parsed} override\r\n")
    else:
        change = {"mbr_type_from": p.mbr_type, "mbr_type_to": parsed,
                  "type_name_to": MBR_TYPE_NAMES.get(parsed, "custom")}
        script = (f"select disk {disk.number}\r\n"
                  f"select partition {p.number}\r\n"
                  f"set id={parsed:02x} override\r\n")
    if p.is_boot or p.is_system:
        warnings.append(f"{p.ref} is the boot/system partition; "
                        f"retyping it risks an unbootable system")
    plan = {"kind": "set_type_id", "version": pr.PLAN_VERSION,
            "dry_run": True, "confirm_required": True,
            "destructive": False, "disk_identity": disk.identity(),
            "ref": p.ref, "partition": p.number,
            "unique_guid": p.unique_guid, "change": change,
            "warnings": warnings, "diskpart_script": script}
    plan["plan_id"] = _plan_id({k: plan[k] for k in
                                ("kind", "disk_identity", "partition",
                                 "unique_guid", "change")})
    return plan


def execute_set_type_id_virtual(path, new_type, entry_index=None,
                                unique_guid=None, confirm=False,
                                dry_run=True, sector=512):
    """Change type ID on an image file (GPT type GUID / MBR byte).
    Unique GUID, geometry, attributes and contents are untouched."""
    if dry_run:
        f, size = _open_image_ro(path)
    else:
        _check_confirm(confirm, dry_run, "set type id (virtual)")
        f, size, _ = open_target(path)
    try:
        style, table = _image_table(f, size, sector)
        if style == "RAW":
            raise pr.PlanError("set type id: image has no partition "
                               "table (RAW)")
        parsed = parse_type_id(new_type, style)
        if style == "GPT":
            e = _find_gpt_entry(table, entry_index, unique_guid)
            before = e.type_guid
            e.type_guid = parsed
            result = {"style": style, "entry_index": e.index,
                      "unique_guid": e.unique_guid,
                      "type_before": before, "type_after": parsed,
                      "changed": before != parsed}
            if not dry_run and result["changed"]:
                gpt_table.write_gpt(f, table)
                health = gpt_table.check_gpt(f, size, sector)
                if not health["ok"]:
                    raise ExecutorError(f"GPT check failed after "
                                        f"type-id change: {health}")
                result["gpt_health"] = health
        else:
            raw, off = _mbr_slot(f, entry_index, sector)
            before = raw[off + 4]
            raw[off + 4] = parsed
            result = {"style": style, "entry_index": int(entry_index),
                      "type_before": before, "type_after": parsed,
                      "changed": before != parsed}
            if not dry_run and result["changed"]:
                _write_mbr_sector(f, raw)
        result.update({"dry_run": dry_run, "executed": not dry_run})
        return result
    finally:
        f.close()


# --------------------------------------------------------------------------
# Quick partition (templates) + initialise disk
# --------------------------------------------------------------------------

QUICK_PARTITION_TEMPLATES = {
    "single_ntfs": {
        "title": "单分区 NTFS（整盘数据盘）", "style": "GPT",
        "partitions": [{"label": "Data", "fs": "NTFS", "rest": True}]},
    "two_equal_ntfs": {
        "title": "双分区 NTFS（各占一半）", "style": "GPT",
        "partitions": [{"label": "Data1", "fs": "NTFS", "percent": 50},
                       {"label": "Data2", "fs": "NTFS", "rest": True}]},
    "system_plus_data": {
        "title": "系统+数据（ESP/MSR/Windows 50%/Data）", "style": "GPT",
        "partitions": [
            {"label": "System", "fs": "FAT32", "role": "ESP",
             "size_bytes": 260 * MIB},
            {"label": "Reserved", "fs": None, "role": "MSR",
             "size_bytes": 16 * MIB},
            {"label": "Windows", "fs": "NTFS", "percent": 50,
             "letter": "C"},
            {"label": "Data", "fs": "NTFS", "rest": True}]},
    "single_fat32": {
        "title": "单分区 FAT32（交换/兼容盘）", "style": "MBR",
        "partitions": [{"label": "EXCHANGE", "fs": "FAT32",
                        "rest": True, "active": True}]},
}

_FS_MBR_TYPE = {"NTFS": 0x07, "EXFAT": 0x07, "FAT32": 0x0C,
                "FAT16": 0x06}
_ROLE_GPT_TYPE = {"ESP": pr.GPT_ESP, "MSR": pr.GPT_MSR,
                  "RECOVERY": pr.GPT_RECOVERY, "BASIC": pr.GPT_BASIC}


def quick_partition_templates():
    return copy.deepcopy(QUICK_PARTITION_TEMPLATES)


def plan_quick_partition(disk_size_bytes, template_id=None,
                         partitions=None, style=None, disk_number=None):
    """Quick-partition plan for a (new/blank) disk: template or custom
    spec list. Each spec: label, fs, letter?, role? (ESP/MSR/Recovery/
    basic), and exactly one of size_bytes / percent (of usable space)
    / rest=True (at most one). Layout is 1MiB-aligned; GPT keeps 1MiB
    head+tail reserve. Destructive on a non-blank disk (diskpart
    clean) — the plan says so, execution gates enforce it."""
    if isinstance(disk_size_bytes, bool) or \
            not isinstance(disk_size_bytes, int) or \
            disk_size_bytes < 64 * MIB:
        raise pr.PlanError("disk_size_bytes must be an int >= 64MiB")
    if partitions is None:
        if template_id not in QUICK_PARTITION_TEMPLATES:
            raise pr.PlanError(
                f"unknown template {template_id!r}; available: "
                f"{sorted(QUICK_PARTITION_TEMPLATES)}")
        tpl = QUICK_PARTITION_TEMPLATES[template_id]
        partitions = copy.deepcopy(tpl["partitions"])
        style = style or tpl["style"]
    else:
        # Normalize letters on a private copy; planning must not mutate the
        # caller's reusable specification objects.
        partitions = copy.deepcopy(partitions)
    style = str(style or "GPT").upper()
    if style not in ("GPT", "MBR"):
        raise pr.PlanError(f"quick partition style must be GPT/MBR, "
                           f"got {style}")
    if not partitions:
        raise pr.PlanError("no partitions in quick-partition spec")
    if style == "MBR" and len(partitions) > 4:
        raise pr.PlanError("MBR supports at most 4 primary partitions; "
                           "use GPT or fewer partitions")
    if style == "MBR" and disk_size_bytes > 2 * 1024 ** 4:
        raise pr.PlanError("disk exceeds MBR 2TiB limit; use GPT")
    usable_start = MIB
    usable_end = _align_down(disk_size_bytes - MIB) if style == "GPT" \
        else _align_down(disk_size_bytes)
    usable = usable_end - usable_start
    if usable <= 0:
        raise pr.PlanError("disk too small for a partition layout")
    # Resolve sizes.
    sizes, rest_idx, letters = [], None, set()
    percent_specs = []
    for i, spec in enumerate(partitions):
        kinds = [k for k in ("size_bytes", "percent", "rest")
                 if spec.get(k)]
        if len(kinds) != 1:
            raise pr.PlanError(
                f"partition spec {i} ({spec.get('label')}): exactly "
                f"one of size_bytes/percent/rest required")
        if spec.get("rest"):
            if rest_idx is not None:
                raise pr.PlanError("at most one rest=True partition")
            rest_idx = i
            sizes.append(None)
        elif spec.get("percent"):
            pct = spec["percent"]
            if isinstance(pct, bool) or not isinstance(pct, (int, float)) \
                    or not (0 < pct < 100):
                raise pr.PlanError(f"spec {i}: percent must be 0..100")
            percent_specs.append((i, Decimal(str(pct))))
            sizes.append(None)
        else:
            if isinstance(spec["size_bytes"], bool) or \
                    not isinstance(spec["size_bytes"], int) or \
                    spec["size_bytes"] <= 0:
                raise pr.PlanError(f"spec {i}: size_bytes must be a "
                                   f"positive int")
            sizes.append(align(spec["size_bytes"]))
        letter = spec.get("letter")
        if letter:
            letter = str(letter).rstrip(":").upper()
            if len(letter) != 1 or not letter.isalpha():
                raise pr.PlanError(f"spec {i}: bad drive letter "
                                   f"{letter!r}")
            if letter in letters:
                raise pr.PlanError(f"duplicate drive letter {letter}:")
            letters.add(letter)
            spec["letter"] = letter
        fs = spec.get("fs")
        if fs is not None and str(fs).upper() not in \
                ("NTFS", "FAT32", "EXFAT", "FAT16"):
            raise pr.PlanError(f"spec {i}: unsupported fs {fs!r} "
                               f"(NTFS/FAT32/exFAT/FAT16)")
    percent_total = sum((pct for _, pct in percent_specs), Decimal(0))
    if percent_total > Decimal(100):
        raise pr.PlanError(
            f"percentage specs total {percent_total}% exceeds 100%")
    if percent_specs:
        exact_mib = [(i, Decimal(usable) * pct / Decimal(100 * MIB))
                     for i, pct in percent_specs]
        base_mib = {i: int(value.to_integral_value(rounding=ROUND_FLOOR))
                    for i, value in exact_mib}
        # Round the aggregate requested percentage upward, then distribute
        # those whole MiB by largest remainder. Capping at available whole
        # MiB keeps the aligned layout inside the usable interval.
        available_mib = usable // MIB
        target_mib = min(
            available_mib,
            int((Decimal(usable) * percent_total /
                 Decimal(100 * MIB)).to_integral_value(
                     rounding=ROUND_CEILING)))
        remainder_mib = target_mib - sum(base_mib.values())
        ranked = sorted(exact_mib,
                        key=lambda pair: (-(pair[1] - base_mib[pair[0]]),
                                          pair[0]))
        for i, _ in ranked[:remainder_mib]:
            base_mib[i] += 1
        for i, _ in percent_specs:
            sizes[i] = base_mib[i] * MIB
    fixed_total = sum(s for s in sizes if s is not None)
    if fixed_total > usable:
        raise pr.PlanError(f"specs total {fixed_total} exceeds usable "
                           f"{usable}")
    warnings = []
    if rest_idx is not None:
        rest_size = _align_down(usable - fixed_total)
        if rest_size < 16 * MIB:
            raise pr.PlanError(
                f"specs exceed usable space: fixed {fixed_total} of "
                f"{usable} leaves {rest_size} for the rest partition")
        sizes[rest_idx] = rest_size
    elif usable - fixed_total >= MIB:
        warnings.append(f"{usable - fixed_total} bytes left "
                        f"unallocated at the end (no rest partition)")
    layout, offset = [], usable_start
    for spec, size in zip(partitions, sizes):
        role = str(spec.get("role") or "BASIC").upper()
        fs = str(spec["fs"]).upper() if spec.get("fs") else None
        if role == "ESP" and fs != "FAT32":
            raise pr.PlanError("ESP partition must be FAT32")
        if role == "MSR" and fs is not None:
            raise pr.PlanError("MSR partition has no filesystem")
        if style == "MBR" and role in ("MSR", "RECOVERY"):
            raise pr.PlanError(f"role {role} needs GPT")
        if fs == "FAT32" and size > 32 * 1024 ** 3:
            warnings.append(
                f"{spec.get('label')}: FAT32 volume {size} bytes "
                f"exceeds Windows' 32GiB format-tool limit (diskpart "
                f"may still refuse); consider exFAT/NTFS")
        layout.append({
            "label": spec.get("label") or role.title(),
            "offset": offset, "size": size, "fs": fs,
            "letter": spec.get("letter"), "role": role,
            "type_guid": _ROLE_GPT_TYPE.get(role, pr.GPT_BASIC)
                         if style == "GPT" else None,
            "mbr_type": (0xEF if role == "ESP"
                         else _FS_MBR_TYPE.get(fs, 0x07))
                        if style == "MBR" else None,
            "active": bool(spec.get("active")) and style == "MBR",
            "attributes": (GPT_ATTR_PLATFORM_REQUIRED |
                           GPT_ATTR_NO_DRIVE_LETTER)
                          if role == "RECOVERY" else 0,
        })
        offset += size
    # diskpart script (real-disk step; generated, never run here)
    dn = disk_number if disk_number is not None else "<DISK_NUMBER>"
    lines = [f"select disk {dn}", "clean", f"convert {style.lower()}"]
    for part in layout:
        size_mb = part["size"] // MIB
        if part["role"] == "ESP":
            lines.append(f"create partition efi size={size_mb}")
        elif part["role"] == "MSR":
            lines.append(f"create partition msr size={size_mb}")
        else:
            lines.append(f"create partition primary size={size_mb}")
        if part["fs"]:
            lines.append(f'format quick fs={part["fs"].lower()} '
                         f'label="{part["label"]}"')
        if part["letter"]:
            lines.append(f'assign letter={part["letter"]}')
        if part["role"] == "RECOVERY":
            lines.append(f"set id={pr.GPT_RECOVERY}")
            lines.append("gpt attributes=0x8000000000000001")
        if part["active"]:
            lines.append("active")
    lines.append("list partition")
    plan = {"kind": "quick_partition", "version": pr.PLAN_VERSION,
            "dry_run": True, "confirm_required": True,
            "destructive": True,
            "template_id": template_id, "style": style,
            "disk_size_bytes": disk_size_bytes,
            "usable_bytes": usable, "layout": layout,
            "warnings": warnings + [
                "quick partition starts with diskpart clean: every "
                "existing partition on the target disk is removed"],
            "diskpart_script": "\r\n".join(lines) + "\r\n"}
    plan["plan_id"] = _plan_id({k: plan[k] for k in
                                ("kind", "style", "disk_size_bytes",
                                 "layout")})
    return plan


def _write_layout_table(f, size, style, layout, sector=512):
    """Write a plan layout as GPT/MBR table on an open image file.
    Returns verification info from re-parsing what was written."""
    if style == "GPT":
        entries = gpt_table.entries_from_layout(
            [{"offset": p["offset"], "size": p["size"],
              "type_guid": p["type_guid"],
              "name": p["label"],
              "attributes": p.get("attributes", 0)}
             for p in layout], sector)
        table = gpt_table.GptTable(str(uuid.uuid4()), entries,
                                   sector_size=sector,
                                   disk_size_bytes=size)
        gpt_table.write_gpt(f, table)
        health = gpt_table.check_gpt(f, size, sector)
        if not health["ok"]:
            raise ExecutorError(f"GPT verification failed: {health}")
        return {"gpt_health": health, "disk_guid": table.disk_guid}
    parts = [{"offset": p["offset"], "size": p["size"],
              "type": p["mbr_type"], "bootable": p.get("active", False)}
             for p in layout]
    sig = uuid.uuid4().int & 0xFFFFFFFF or 1
    f.seek(0)
    f.write(gpt_table.build_mbr(parts, sector, disk_signature=sig))
    # Zero stale GPT headers so nothing mistakes this for a GPT disk.
    total_lbas = size // sector
    for lba in (1, total_lbas - 1):
        f.seek(lba * sector)
        f.write(b"\x00" * sector)
    f.flush()
    os.fsync(f.fileno())
    mbr = gpt_table.parse_mbr(f, sector)
    if len(mbr["partitions"]) != len(layout) or mbr["protective"]:
        raise ExecutorError(f"MBR verification failed: {mbr}")
    return {"disk_signature": sig, "mbr_partitions":
            len(mbr["partitions"])}


def execute_quick_partition_virtual(path, plan, confirm=False,
                                    dry_run=True,
                                    overwrite_existing=False,
                                    sector=512):
    """Apply a quick-partition plan to an image file: partition table
    + boot-sector signature stubs (virtual format; real formatting is
    the generated diskpart step). Existing partitions block the write
    unless overwrite_existing=True; dry-run default."""
    if plan.get("kind") != "quick_partition":
        raise pr.PlanError("not a quick_partition plan")
    info = _prepare_image_write(path, plan["disk_size_bytes"], dry_run,
                                confirm, overwrite_existing,
                                "quick partition (virtual)", sector)
    result = {"dry_run": dry_run, "executed": False,
              "style": plan["style"], "layout": plan["layout"],
              **info}
    if dry_run:
        return result
    f, size, _ = open_target(path)
    try:
        result.update(_write_layout_table(f, size, plan["style"],
                                          plan["layout"], sector))
        for part in plan["layout"]:
            if part["fs"] in ("NTFS", "FAT32", "EXFAT"):
                f.seek(part["offset"])
                f.write(_boot_sector(part["fs"], part["size"], sector))
        f.flush()
        os.fsync(f.fileno())
    finally:
        f.close()
    result["executed"] = True
    result["properties"] = image_properties(path, sector)
    return result


def plan_init_disk(style="GPT", disk=None, size_bytes=None,
                   disk_number=None):
    """Plan initialising a disk (empty GPT/MBR table). A disk that
    already has partitions loses them (diskpart clean); the system/
    boot disk is refused outright at plan time."""
    style = str(style or "GPT").upper()
    if style not in ("GPT", "MBR"):
        raise pr.PlanError(f"init style must be GPT/MBR, got {style}")
    warnings, current = [], None
    if disk is not None:
        if disk.is_system or disk.is_boot:
            raise pr.PlanError(
                "refusing to initialise the system/boot disk")
        size_bytes = disk.size_bytes
        disk_number = disk.number
        current = {"partition_style": disk.partition_style,
                   "partition_count": len(disk.partitions),
                   "identity": disk.identity()}
        if disk.partitions:
            warnings.append(
                f"disk already has {len(disk.partitions)} partition(s) "
                f"({disk.partition_style}); initialising removes "
                f"every one of them")
    if style == "MBR" and size_bytes and size_bytes > 2 * 1024 ** 4:
        raise pr.PlanError("disk exceeds MBR 2TiB limit; use GPT")
    dn = disk_number if disk_number is not None else "<DISK_NUMBER>"
    script = (f"select disk {dn}\r\n"
              f"attributes disk clear readonly\r\n"
              f"clean\r\nconvert {style.lower()}\r\n"
              f"online\r\nlist disk\r\n")
    plan = {"kind": "init_disk", "version": pr.PLAN_VERSION,
            "dry_run": True, "confirm_required": True,
            "destructive": True, "style": style,
            "size_bytes": size_bytes, "current": current,
            "warnings": warnings, "diskpart_script": script}
    plan["plan_id"] = _plan_id({"kind": "init_disk", "style": style,
                                "size_bytes": size_bytes,
                                "current": current})
    return plan


def execute_init_disk_virtual(path, style="GPT", size_bytes=None,
                              confirm=False, dry_run=True,
                              overwrite_existing=False, sector=512):
    """Initialise an image file to an empty GPT/MBR table. Stale GPT
    header/entry areas are zeroed on MBR init so the image cannot be
    misread as GPT afterwards. Dry-run default + confirm/overwrite
    gates, same as quick-partition."""
    style = str(style or "GPT").upper()
    if style not in ("GPT", "MBR"):
        raise pr.PlanError(f"init style must be GPT/MBR, got {style}")
    if size_bytes is None and os.path.isfile(os.fspath(path)):
        size_bytes = os.path.getsize(os.fspath(path))
    info = _prepare_image_write(path, size_bytes, dry_run, confirm,
                                overwrite_existing,
                                "init disk (virtual)", sector)
    result = {"dry_run": dry_run, "executed": False, "style": style,
              **info}
    if dry_run:
        return result
    f, size, _ = open_target(path)
    try:
        # Zero old table areas first (head + tail GPT structures).
        head = min(size, 34 * sector)
        f.seek(0)
        f.write(b"\x00" * head)
        tail = min(size, 33 * sector)
        f.seek(size - tail)
        f.write(b"\x00" * tail)
        f.flush()
        os.fsync(f.fileno())
        result.update(_write_layout_table(f, size, style, [], sector))
    finally:
        f.close()
    result["executed"] = True
    result["properties"] = image_properties(path, sector)
    return result


# --------------------------------------------------------------------------
# Bootable PE disk: layout + manifest validation + scripts.
# Boundary (honest): we ship no Microsoft PE binaries and implement no
# FAT32 filesystem, so file placement on a real USB stick is the
# generated Windows script step (diskpart + robocopy + bcdedit store),
# run by a human/gated executor on Windows. Virtual execution writes
# and re-verifies the partition table + FAT32 boot-sector stub on an
# image file; it does not prove the stick boots on hardware.
# --------------------------------------------------------------------------

PE_REQUIRED_FILES = {
    "uefi": ["EFI/Boot/bootx64.efi", "sources/boot.wim"],
    "uefi+bios": ["EFI/Boot/bootx64.efi", "sources/boot.wim",
                  "bootmgr", "Boot/boot.sdi"],
}
PE_TEMPLATE_MANIFEST = [
    {"path": "EFI/Boot/bootx64.efi", "required": True,
     "purpose": "UEFI fallback boot loader (from Windows/ADK media)"},
    {"path": "EFI/Microsoft/Boot/BCD", "required": False,
     "purpose": "UEFI BCD store (copied or generated by script)"},
    {"path": "sources/boot.wim", "required": True,
     "purpose": "WinPE image (ADK copype / MakeWinPEMedia output)"},
    {"path": "Boot/BCD", "required": False,
     "purpose": "BIOS BCD store (uefi+bios only)"},
    {"path": "Boot/boot.sdi", "required": False,
     "purpose": "RAM-disk SDI (uefi+bios / BCD ramdisk options)"},
    {"path": "bootmgr", "required": False,
     "purpose": "BIOS boot manager (uefi+bios only)"},
    {"path": "bootmgr.efi", "required": False,
     "purpose": "UEFI boot manager (optional with fallback loader)"},
]
FAT32_MAX_FILE = 4 * 1024 ** 3 - 1


def _validate_pe_files(pe_files, firmware, capacity):
    """Validate a supplied PE file manifest. Returns (files, warnings,
    total_known_bytes). Path traversal, duplicates, FAT32 4GiB file
    limit and missing required boot files are hard refusals."""
    required = PE_REQUIRED_FILES[firmware]
    files, seen, warnings, total, unknown = [], set(), [], 0, 0
    for item in pe_files:
        if isinstance(item, str):
            item = {"path": item}
        raw = str(item.get("path") or "")
        path = raw.replace("\\", "/").strip("/")
        if not path or ".." in path.split("/") or \
                re.match(r"^[A-Za-z]:", raw) or raw.startswith(("/", "\\")):
            raise pr.PlanError(f"unsafe PE file path: {raw!r}")
        key = path.lower()
        if key in seen:
            raise pr.PlanError(f"duplicate PE file in manifest: {path}")
        seen.add(key)
        size = item.get("size_bytes")
        if size is not None:
            if isinstance(size, bool) or not isinstance(size, int) \
                    or size < 0:
                raise pr.PlanError(f"{path}: size_bytes must be a "
                                   f"non-negative int")
            if size > FAT32_MAX_FILE:
                raise pr.PlanError(
                    f"{path} is {size} bytes: FAT32 cannot hold a "
                    f"single file over 4GiB; split the WIM "
                    f"(DISM /Split-Image -> .swm) or use an NTFS "
                    f"data partition layout instead")
            total += size
        else:
            unknown += 1
        files.append({"path": path, "size_bytes": size,
                      "sha256": item.get("sha256")})
    missing = [r for r in required if r.lower() not in seen]
    if missing:
        raise pr.PlanError(
            f"PE manifest missing required boot file(s): {missing} "
            f"(supply them from Windows installation media / ADK "
            f"WinPE; SharkDisk ships no Microsoft binaries)")
    if "efi/microsoft/boot/bcd" not in seen:
        warnings.append("no EFI/Microsoft/Boot/BCD in manifest; the "
                        "generated script creates a BCD store with "
                        "bcdedit — verify it before relying on boot")
    reserve = max(32 * MIB, capacity // 20)
    if total > capacity - reserve:
        raise pr.PlanError(
            f"PE files total {total} bytes, exceeding usable FAT32 "
            f"capacity {capacity - reserve} (partition {capacity} "
            f"minus filesystem reserve {reserve})")
    if unknown:
        warnings.append(f"{unknown} manifest file(s) have unknown "
                        f"size; capacity check covered known sizes "
                        f"only")
    return files, warnings, total


def plan_pe_boot_disk(target_size_bytes, firmware="uefi",
                      pe_files=None, label="SHARKPE",
                      disk_number=None):
    """Plan a bootable PE USB/disk: single FAT32 partition (GPT ESP
    for UEFI, MBR active 0x0C for UEFI+BIOS), validated PE file
    manifest, diskpart + copy + BCD scripts. Plan/script only for
    real media — see boundary note above."""
    firmware = str(firmware or "uefi").lower()
    if firmware not in PE_REQUIRED_FILES:
        raise pr.PlanError(f"firmware must be uefi or uefi+bios, got "
                           f"{firmware!r}")
    if isinstance(target_size_bytes, bool) or \
            not isinstance(target_size_bytes, int) or \
            target_size_bytes < 256 * MIB:
        raise pr.PlanError("PE target must be at least 256MiB")
    label = str(label or "SHARKPE").upper()
    if len(label) > 11 or not re.fullmatch(r"[A-Z0-9 _\-]+", label):
        raise pr.PlanError("FAT32 label must be <=11 chars of "
                           "A-Z 0-9 space _ -")
    style = "GPT" if firmware == "uefi" else "MBR"
    offset = MIB
    size = _align_down(target_size_bytes - 2 * MIB) if style == "GPT" \
        else _align_down(target_size_bytes - MIB)
    layout = [{"label": label, "offset": offset, "size": size,
               "fs": "FAT32", "letter": None,
               "role": "ESP" if style == "GPT" else "BASIC",
               "type_guid": pr.GPT_ESP if style == "GPT" else None,
               "mbr_type": None if style == "GPT" else 0x0C,
               "active": style == "MBR", "attributes": 0}]
    warnings = []
    if target_size_bytes < 1024 ** 3:
        warnings.append("target under 1GiB: a full WinPE boot.wim "
                        "plus tools may not fit")
    if pe_files is None:
        files = copy.deepcopy(PE_TEMPLATE_MANIFEST)
        total = None
        warnings.append(
            "no PE file manifest supplied: using the template "
            "manifest; supply real bootx64.efi/boot.wim from Windows "
            "media or ADK WinPE before making media")
    else:
        files, file_warnings, total = _validate_pe_files(
            pe_files, firmware, size)
        warnings += file_warnings
    dn = disk_number if disk_number is not None else "<DISK_NUMBER>"
    diskpart = [f"select disk {dn}", "clean",
                f"convert {style.lower()}",
                f"create partition {'efi' if style == 'GPT' else 'primary'} "
                f"size={size // MIB}",
                f'format quick fs=fat32 label="{label}"',
                "assign letter=P"]
    if style == "MBR":
        diskpart.append("active")
    diskpart.append("list partition")
    copy_script = [
        "rem Run on Windows AFTER reviewing the diskpart output and",
        "rem confirming P: is the intended USB target (identity check).",
        r"robocopy <PE_SOURCE_DIR> P:\ /E /R:1 /W:1",
        r"rem If EFI\Microsoft\Boot\BCD was not copied, create it:",
        r"bcdedit /createstore P:\EFI\Microsoft\Boot\BCD",
        r"bcdedit /store P:\EFI\Microsoft\Boot\BCD /create {bootmgr} /d ""SharkDisk PE""",
        r"bcdedit /store P:\EFI\Microsoft\Boot\BCD /create /d ""SharkDisk PE"" /application osloader",
        r"rem capture the {guid} above as %PE_GUID%, then set device/",
        r"rem osdevice to ramdisk=[P:]\sources\boot.wim,{ramdiskoptions},",
        r"rem path \windows\system32\boot\winload.efi, systemroot",
        r"rem \windows, winpe yes; create {ramdiskoptions} with",
        r"rem ramdisksdidevice partition=P: and ramdisksdipath",
        r"rem \Boot\boot.sdi (see partition_real.pe_boot_commands).",
    ]
    if firmware == "uefi+bios":
        copy_script += [
            r"rem BIOS boot code (Windows tool step):",
            r"bootsect.exe /nt60 P: /mbr",
        ]
    plan = {"kind": "pe_boot_disk", "version": pr.PLAN_VERSION,
            "dry_run": True, "confirm_required": True,
            "destructive": True, "firmware": firmware,
            "style": style, "label": label,
            "target_size_bytes": target_size_bytes,
            "layout": layout, "files": files,
            "files_total_bytes": total, "warnings": warnings,
            "diskpart_script": "\r\n".join(diskpart) + "\r\n",
            "copy_script": "\r\n".join(copy_script) + "\r\n",
            "verify_steps": [
                "re-read the partition table: single FAT32 "
                + ("ESP (GPT)" if style == "GPT"
                   else "active 0x0C (MBR)"),
                "confirm EFI/Boot/bootx64.efi and sources/boot.wim "
                "exist on the stick with expected sizes/hashes",
                "Secure Boot: boot loader/WIM must be "
                "Microsoft-signed (ADK/Windows media) or Secure Boot "
                "refuses it",
                "test-boot on the target machine class before relying "
                "on it for partition work; keep a second rescue medium",
            ],
            "boundary": "plan + script + virtual table verification "
                        "only; no Microsoft binaries shipped, no "
                        "FAT32 file placement implemented, not "
                        "boot-tested on hardware"}
    plan["plan_id"] = _plan_id({k: plan[k] for k in
                                ("kind", "firmware", "style",
                                 "target_size_bytes", "layout")})
    return plan


def verify_pe_boot_image(path, plan, sector=512):
    """Re-parse an image and check it matches a PE boot-disk plan's
    table layout (style, single FAT32 partition, ESP type or active
    flag, FAT32 boot-sector signature)."""
    props = image_properties(path, sector)
    problems = []
    if props["partition_style"] != plan["style"]:
        problems.append(f"style {props['partition_style']} != "
                        f"{plan['style']}")
    if len(props["partitions"]) != 1:
        problems.append(f"expected 1 partition, found "
                        f"{len(props['partitions'])}")
    else:
        part, want = props["partitions"][0], plan["layout"][0]
        if part["offset"] != want["offset"] or \
                part["size"] != want["size"]:
            problems.append(f"geometry {part['offset']}+{part['size']} "
                            f"!= planned {want['offset']}+"
                            f"{want['size']}")
        if plan["style"] == "GPT" and \
                part.get("type_guid") != pr.GPT_ESP:
            problems.append("partition is not an EFI System Partition")
        if plan["style"] == "MBR" and not part["flags"]["active"]:
            problems.append("MBR partition is not marked active")
        f, _size = _open_image_ro(path)
        try:
            f.seek(want["offset"])
            bs = f.read(512)
        finally:
            f.close()
        if bs[82:90] != b"FAT32   " or bs[510:512] != b"\x55\xaa":
            problems.append("FAT32 boot-sector signature stub missing")
    return {"ok": not problems, "problems": problems,
            "properties": props}


def execute_pe_boot_disk_virtual(path, plan, confirm=False,
                                 dry_run=True,
                                 overwrite_existing=False, sector=512):
    """Write a PE boot-disk plan's table + FAT32 boot-sector stub to
    an image and verify by re-parse. File placement stays the
    generated Windows script step (see boundary)."""
    if plan.get("kind") != "pe_boot_disk":
        raise pr.PlanError("not a pe_boot_disk plan")
    info = _prepare_image_write(path, plan["target_size_bytes"],
                                dry_run, confirm, overwrite_existing,
                                "PE boot disk (virtual)", sector)
    result = {"dry_run": dry_run, "executed": False,
              "style": plan["style"], "layout": plan["layout"],
              "boundary": plan["boundary"], **info}
    if dry_run:
        return result
    f, size, _ = open_target(path)
    try:
        result.update(_write_layout_table(f, size, plan["style"],
                                          plan["layout"], sector))
        part = plan["layout"][0]
        f.seek(part["offset"])
        f.write(_boot_sector("FAT32", part["size"], sector))
        f.flush()
        os.fsync(f.fileno())
    finally:
        f.close()
    check = verify_pe_boot_image(path, plan, sector)
    if not check["ok"]:
        raise ExecutorError(f"PE image verification failed: "
                            f"{check['problems']}")
    result["executed"] = True
    result["verification"] = check
    return result


# --------------------------------------------------------------------------
# Operation log: structured read of the existing logs/journals
# (cleanup.log / super-cleanup.log / rogue-cleanup.log written by
# app.py + super_cleanup.py as "<ISO ts> <KIND> <detail> \"<json path>\"",
# plus pe_executor/engine JSON-lines journals). Read-only.
# --------------------------------------------------------------------------

_LOG_NAMES = ("cleanup.log", "super-cleanup.log", "rogue-cleanup.log")
_LOG_LINE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}) (\S+) (.*) "
    r"(\"(?:[^\"\\]|\\.)*\")$")


def _default_data_dir():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "sharkdisk-data")


def operation_log_sources(data_dir=None, journal_paths=None):
    """List the log/journal files the operation-log page can read,
    with existence/size/mtime. Missing files are reported, not hidden."""
    data_dir = os.fspath(data_dir) if data_dir else _default_data_dir()
    paths = []
    for name in _LOG_NAMES:
        paths.append(os.path.join(data_dir, name))
        paths.append(os.path.join(data_dir, name + ".1"))
    for jp in journal_paths or []:
        paths.append(os.fspath(jp))
    sources = []
    for p in paths:
        entry = {"path": p, "name": os.path.basename(p),
                 "exists": os.path.isfile(p)}
        if entry["exists"]:
            st = os.stat(p)
            entry.update({"size_bytes": st.st_size,
                          "mtime_unix": int(st.st_mtime)})
        sources.append(entry)
    return {"data_dir": data_dir, "sources": sources}


def _read_tail(path, max_bytes=16 * 1024 * 1024):
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        if size > max_bytes:
            f.seek(size - max_bytes)
            f.readline()  # drop the partial first line
        return f.read().decode("utf-8", "replace")


def _parse_log_file(path):
    """Parse one log/journal file into structured entries.
    Unparseable lines are counted and kept as kind=UNPARSED with the
    raw text, never silently dropped."""
    entries, parse_errors = [], 0
    source = os.path.basename(path)
    for line in _read_tail(path).splitlines():
        if not line.strip():
            continue
        if line.lstrip().startswith("{"):
            try:
                rec = json.loads(line)
            except ValueError:
                rec = None
            if isinstance(rec, dict):
                ts_unix = rec.get("ts")
                detail = {k: v for k, v in rec.items()
                          if k not in ("crc", "ts", "type", "seq")}
                entries.append({
                    "ts": _time.strftime(
                        "%Y-%m-%dT%H:%M:%S",
                        _time.localtime(ts_unix))
                    if isinstance(ts_unix, (int, float)) else None,
                    "ts_unix": ts_unix, "source": source,
                    "kind": str(rec.get("type") or rec.get("op")
                                or "JOURNAL"),
                    "detail": json.dumps(detail, ensure_ascii=False,
                                         sort_keys=True),
                    "path": rec.get("path") or ""})
                continue
        m = _LOG_LINE.match(line)
        if m:
            ts, kind, detail, raw_path = m.groups()
            try:
                parsed_path = json.loads(raw_path)
            except ValueError:
                parsed_path = raw_path.strip('"')
            entries.append({"ts": ts, "ts_unix": None,
                            "source": source, "kind": kind,
                            "detail": detail.strip(),
                            "path": parsed_path})
        else:
            parse_errors += 1
            entries.append({"ts": None, "ts_unix": None,
                            "source": source, "kind": "UNPARSED",
                            "detail": line, "path": ""})
    return entries, parse_errors


def read_operation_log(data_dir=None, journal_paths=None, limit=200,
                       kinds=None, query=None, order="desc"):
    """Structured operation-log page data: newest-first entries from
    the existing cleanup/super/rogue logs (incl. rotated .log.1) and
    any journal files passed in, with per-kind/source summary counts.
    Read-only; missing directory/files yield an empty result with the
    sources that were checked."""
    if isinstance(limit, bool) or not isinstance(limit, int) or \
            limit <= 0:
        raise pr.PlanError("limit must be a positive int")
    limit = min(limit, 5000)
    if order not in ("desc", "asc"):
        raise pr.PlanError("order must be desc or asc")
    for jp in journal_paths or []:
        if not str(jp).endswith((".journal", ".log", ".log.1")):
            raise pr.PlanError(
                f"refusing to read {jp!r} as an operation log "
                f"(only .journal/.log files)")
    info = operation_log_sources(data_dir, journal_paths)
    entries, parse_errors, files_read = [], 0, []
    for src in info["sources"]:
        if not src["exists"]:
            continue
        parsed, errors = _parse_log_file(src["path"])
        entries += parsed
        parse_errors += errors
        files_read.append(src["name"])
    # Chronological merge: ISO ts strings sort correctly; journal
    # entries carry a formatted ts too. Undated (unparsed) entries
    # keep file order and always sort after dated ones, in both
    # directions — they must not pose as the newest operation.
    dated = sorted([e for e in entries if e["ts"]],
                   key=lambda e: e["ts"])
    undated = [e for e in entries if not e["ts"]]
    entries = dated + undated
    if kinds:
        wanted = {str(k) for k in kinds}
        entries = [e for e in entries if e["kind"] in wanted]
    if query:
        q = str(query).lower()
        entries = [e for e in entries
                   if q in e["kind"].lower()
                   or q in e["detail"].lower()
                   or q in str(e["path"]).lower()]
    total = len(entries)
    by_kind, by_source = {}, {}
    for e in entries:
        by_kind[e["kind"]] = by_kind.get(e["kind"], 0) + 1
        by_source[e["source"]] = by_source.get(e["source"], 0) + 1
    if order == "desc":
        dated = [e for e in entries if e["ts"]][::-1]
        entries = dated + [e for e in entries if not e["ts"]]
    return {"entries": entries[:limit], "total": total,
            "returned": min(limit, total),
            "truncated": total > limit,
            "summary": {"by_kind": by_kind, "by_source": by_source},
            "parse_errors": parse_errors, "files_read": files_read,
            "sources": info["sources"], "data_dir": info["data_dir"]}


# --------------------------------------------------------------------------
# P1 additions (AOMEI observation gap list): duplicate file finder /
# SSD secure erase (gated plan + virtual) / WinToGo (plan + virtual) /
# NTFS->FAT32 rebuild-style conversion (plan + virtual).
# Same honesty rules as P0: real-disk destructive steps are validated
# plans + generated scripts behind explicit gates; virtual executes run
# on image files / VirtualDisk only and verify by re-reading.
# --------------------------------------------------------------------------

# --- Duplicate file finder -------------------------------------------------

_DUP_SAMPLE = 64 * 1024


def _hash_file(path, sample_only=False):
    """SHA-256 of a file; sample_only hashes head+tail+size (nomination
    only — never proof of duplication)."""
    size = os.path.getsize(path)
    h = hashlib.sha256()
    with open(path, "rb") as f:
        if sample_only and size > 2 * _DUP_SAMPLE:
            h.update(f.read(_DUP_SAMPLE))
            f.seek(size - _DUP_SAMPLE)
            h.update(f.read(_DUP_SAMPLE))
            h.update(str(size).encode())
        else:
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
    return h.hexdigest()


def find_duplicates(roots, min_size_bytes=1, max_files=200000):
    """Duplicate file finder (AOMEI 'duplicate file' page equivalent).

    Three stages so false positives cannot survive: group by exact
    size, nominate by head+tail sample hash, confirm by full SHA-256.
    Symlinks/reparse points are never followed or reported; unreadable
    files are counted as errors, never silently treated as unique.
    Read-only: deletion is a separate gated plan/execute below.
    Keeper suggestion per group = shortest path (then oldest mtime);
    it is a suggestion only, the user ticks what to delete.
    """
    if isinstance(min_size_bytes, bool) or \
            not isinstance(min_size_bytes, int) or min_size_bytes < 0:
        raise pr.PlanError("min_size_bytes must be a non-negative int")
    roots = [os.fspath(r) for r in (roots or [])]
    if not roots:
        raise pr.PlanError("find_duplicates needs at least one root")
    by_size, errors, scanned, skipped_links = {}, [], 0, 0
    for root in roots:
        if not os.path.isdir(root):
            raise pr.PlanError(f"root is not a directory: {root}")
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames
                           if not os.path.islink(os.path.join(dirpath, d))]
            for name in filenames:
                path = os.path.join(dirpath, name)
                if os.path.islink(path):
                    skipped_links += 1
                    continue
                scanned += 1
                if scanned > max_files:
                    raise pr.PlanError(
                        f"scan exceeded max_files={max_files}; narrow "
                        f"the roots or raise the cap explicitly")
                try:
                    size = os.path.getsize(path)
                except OSError as e:
                    errors.append({"path": path, "error": str(e)})
                    continue
                if size < min_size_bytes or size == 0:
                    continue
                by_size.setdefault(size, []).append(path)
    groups = []
    for size, paths in by_size.items():
        if len(paths) < 2:
            continue
        by_sample = {}
        for path in paths:
            try:
                by_sample.setdefault(_hash_file(path, True),
                                     []).append(path)
            except OSError as e:
                errors.append({"path": path, "error": str(e)})
        for sample_paths in by_sample.values():
            if len(sample_paths) < 2:
                continue
            by_full = {}
            for path in sample_paths:
                try:
                    by_full.setdefault(_hash_file(path), []).append(path)
                except OSError as e:
                    errors.append({"path": path, "error": str(e)})
            for digest, dup_paths in by_full.items():
                if len(dup_paths) < 2:
                    continue
                files = []
                for path in sorted(dup_paths):
                    st = os.stat(path)
                    files.append({"path": path, "size_bytes": size,
                                  "mtime_unix": int(st.st_mtime)})
                keeper = min(files, key=lambda x: (len(x["path"]),
                                                   x["mtime_unix"],
                                                   x["path"]))
                groups.append({
                    "sha256": digest, "size_bytes": size,
                    "count": len(files), "files": files,
                    "keeper_suggestion": keeper["path"],
                    "reclaimable_bytes": size * (len(files) - 1)})
    groups.sort(key=lambda g: -g["reclaimable_bytes"])
    return {"kind": "duplicate_scan", "roots": roots,
            "min_size_bytes": min_size_bytes,
            "files_scanned": scanned, "skipped_symlinks": skipped_links,
            "errors": errors, "groups": groups,
            "group_count": len(groups),
            "duplicate_files": sum(g["count"] - 1 for g in groups),
            "reclaimable_bytes": sum(g["reclaimable_bytes"]
                                      for g in groups)}


def plan_duplicate_cleanup(scan, delete_paths=None):
    """Plan duplicate deletion. Default deletes every non-keeper copy;
    an explicit delete_paths list is validated so at least one copy of
    every group always survives (deleting all copies is refused)."""
    if scan.get("kind") != "duplicate_scan":
        raise pr.PlanError("not a duplicate_scan result")
    known = {}
    for g in scan["groups"]:
        for f in g["files"]:
            known[f["path"]] = g
    if delete_paths is None:
        delete = [f["path"] for g in scan["groups"] for f in g["files"]
                  if f["path"] != g["keeper_suggestion"]]
    else:
        delete = [os.fspath(p) for p in delete_paths]
        unknown = [p for p in delete if p not in known]
        if unknown:
            raise pr.PlanError(
                f"delete_paths not in scan results: {unknown}")
        if len(set(delete)) != len(delete):
            raise pr.PlanError("duplicate entries in delete_paths")
    for g in scan["groups"]:
        remaining = [f["path"] for f in g["files"]
                     if f["path"] not in set(delete)]
        if not remaining:
            raise pr.PlanError(
                f"refusing to delete every copy of sha256 "
                f"{g['sha256'][:12]}...; one copy must survive")
    entries = [{"path": p, "size_bytes": known[p]["size_bytes"],
                "sha256": known[p]["sha256"]} for p in sorted(delete)]
    plan = {"kind": "duplicate_cleanup", "dry_run": True,
            "confirm_required": True, "delete": entries,
            "delete_count": len(entries),
            "reclaimable_bytes": sum(e["size_bytes"] for e in entries)}
    plan["plan_id"] = _plan_id({"kind": plan["kind"],
                                "delete": entries})
    return plan


def execute_duplicate_cleanup(plan, confirm=False, dry_run=True):
    """Delete planned duplicates, re-verifying size+full hash of every
    file immediately before unlinking (a file changed since the scan
    is skipped and reported, never deleted on stale evidence)."""
    if plan.get("kind") != "duplicate_cleanup":
        raise pr.PlanError("not a duplicate_cleanup plan")
    result = {"dry_run": dry_run, "executed": False,
              "deleted": [], "skipped": [],
              "reclaimed_bytes": 0}
    if dry_run:
        result["would_delete"] = [e["path"] for e in plan["delete"]]
        return result
    _check_confirm(confirm, dry_run, "duplicate cleanup")
    for entry in plan["delete"]:
        path = entry["path"]
        try:
            if os.path.islink(path) or not os.path.isfile(path):
                raise OSError("missing or symlink at execute time")
            if os.path.getsize(path) != entry["size_bytes"] or \
                    _hash_file(path) != entry["sha256"]:
                raise OSError("content changed since scan")
            os.remove(path)
        except OSError as e:
            result["skipped"].append({"path": path, "error": str(e)})
            continue
        result["deleted"].append(path)
        result["reclaimed_bytes"] += entry["size_bytes"]
    result["executed"] = True
    return result


# --- SSD secure erase (strong gate; plan/script + virtual only) -----------

SECURE_ERASE_PHRASE = "SECURE ERASE"


def plan_secure_erase(disk):
    """Plan an SSD secure erase with AOMEI-style strong gating.

    `disk` is an inventory dict (model, media_type SSD/HDD, bus
    NVMe/SATA/USB, size_bytes, is_system, is_boot, frozen,
    sanitize_supported, secure_erase_supported). The plan picks the
    strongest method the inventory supports — NVMe Sanitize/Format,
    ATA Secure Erase (enhanced preferred), else full overwrite as an
    explicitly weaker fallback — and lists blockers. Real execution
    is NEVER done from here: generated commands are for a reviewed
    manual/WinPE step because a frozen/USB-bridged/system disk must
    be refused by a human who can see the machine. Virtual execute
    below proves the wipe+verify logic on image files.
    """
    if not isinstance(disk, dict):
        raise pr.PlanError("disk inventory dict required")
    media = str(disk.get("media_type") or "").upper()
    bus = str(disk.get("bus") or "").upper()
    blocked, warnings = [], []
    if disk.get("is_system") or disk.get("is_boot"):
        blocked.append("system/boot disk: secure erase would destroy "
                       "the running OS; boot from other media first")
    if bus == "USB":
        blocked.append("USB bridge: ATA/NVMe erase commands usually do "
                       "not pass through; connect directly or accept "
                       "overwrite-only")
    if disk.get("frozen"):
        blocked.append("drive is frozen (BIOS security freeze): "
                       "power-cycle/sleep-resume cycle required before "
                       "ATA Secure Erase")
    if media == "SSD" and bus == "NVME":
        method = "nvme_sanitize" if disk.get("sanitize_supported") \
            else "nvme_format_crypto_erase"
        commands = [
            "rem Identify first, twice: nvme list / Get-Disk, match "
            "model+serial+size to this plan",
            "nvme sanitize /dev/nvmeXn1 --sanact=2   "
            "(block erase; --sanact=4 crypto erase if supported)",
            "nvme sanitize-log /dev/nvmeXn1   (poll until complete)",
            "rem fallback: nvme format /dev/nvmeXn1 --ses=1 "
            "(user data erase) or --ses=2 (crypto erase)"]
    elif media == "SSD" and bus in ("SATA", "ATA"):
        method = "ata_secure_erase_enhanced" if \
            disk.get("secure_erase_supported") else "ata_secure_erase"
        commands = [
            "rem Identify first, twice: hdparm -I /dev/sdX, match "
            "model+serial+size; check 'frozen' state",
            "hdparm --user-master u --security-set-pass SharkDisk "
            "/dev/sdX",
            "hdparm --user-master u --security-erase-enhanced "
            "SharkDisk /dev/sdX   (or --security-erase)",
            "rem Do NOT interrupt power during erase; on completion "
            "the password clears itself"]
    else:
        method = "overwrite_fallback"
        warnings.append(
            "no hardware erase path in inventory: full overwrite is "
            "weaker on SSDs (wear-leveling/over-provisioning can retain "
            "old blocks); prefer hardware sanitize")
        commands = [
            "rem Overwrite fallback (weakest): one full zero pass + "
            "read-back verification of sampled ranges"]
    if media != "SSD":
        warnings.append("media_type is not SSD: hardware secure erase "
                        "semantics differ; overwrite is normally "
                        "sufficient for HDDs")
    plan = {"kind": "secure_erase", "dry_run": True,
            "confirm_required": True, "destructive": True,
            "irreversible": True, "method": method,
            "disk": {k: disk.get(k) for k in
                     ("model", "serial", "media_type", "bus",
                      "size_bytes", "is_system", "is_boot")},
            "blocked": blocked, "warnings": warnings,
            "commands": commands,
            "gates": ["type the phrase " + SECURE_ERASE_PHRASE,
                      "acknowledge backup (data is unrecoverable)",
                      "acknowledge stable power for the whole erase",
                      "verify model+serial+size against the physical "
                      "disk immediately before running"],
            "boundary": "plan + generated commands only for real "
                        "hardware; execution is a reviewed manual/"
                        "WinPE step, never automatic from SharkDisk"}
    plan["plan_id"] = _plan_id({"kind": plan["kind"], "method": method,
                                "disk": plan["disk"]})
    return plan


def execute_secure_erase_virtual(path, confirm=False, dry_run=True,
                                 confirm_phrase=None,
                                 backup_ack=False, power_ack=False):
    """Virtual secure erase on an image file: zero every byte, fsync,
    then read back and verify all-zero. Same gates as the real plan
    (confirm + typed phrase + backup/power acks); device paths are
    refused by open_target."""
    result = {"dry_run": dry_run, "executed": False, "path": os.fspath(path)}
    if dry_run:
        f, size = _open_image_ro(path)
        f.close()
        result.update({"size_bytes": size,
                       "would_zero_bytes": size})
        return result
    _check_confirm(confirm, dry_run, "secure erase (virtual)")
    if confirm_phrase != SECURE_ERASE_PHRASE:
        raise pr.PlanError(
            f"secure erase: type {SECURE_ERASE_PHRASE!r} to proceed")
    if backup_ack is not True or power_ack is not True:
        raise pr.PlanError(
            "secure erase: backup_ack and power_ack must both be True")
    f, size, _ = open_target(path)
    try:
        zero = b"\x00" * (1024 * 1024)
        f.seek(0)
        remaining = size
        while remaining > 0:
            n = min(remaining, len(zero))
            if f.write(zero[:n]) != n:
                raise ExecutorError("secure erase: short write")
            remaining -= n
        f.flush()
        os.fsync(f.fileno())
        f.seek(0)
        remaining = size
        while remaining > 0:
            chunk = f.read(min(remaining, 1024 * 1024))
            if not chunk or chunk.strip(b"\x00"):
                raise ExecutorError(
                    "secure erase verification failed: non-zero data "
                    "remains")
            remaining -= len(chunk)
    finally:
        f.close()
    result.update({"executed": True, "size_bytes": size,
                   "verified_all_zero": True})
    return result


# --- WinToGo (plan + virtual table) ----------------------------------------

def plan_wintogo(target_size_bytes, firmware="uefi",
                 windows_image_bytes=None, mode="fixed",
                 label="Windows"):
    """Plan a Windows To Go USB/disk: GPT ESP+MSR+Windows (UEFI) or
    MBR active+Windows (BIOS), diskpart + DISM apply-image + bcdboot
    scripts. Plan/script for real media (no Windows image shipped,
    licensing is the user's); virtual execute writes+verifies the
    table on an image file."""
    firmware = str(firmware or "uefi").lower()
    if firmware not in ("uefi", "bios"):
        raise pr.PlanError("firmware must be uefi or bios")
    if mode not in ("fixed", "vhd"):
        raise pr.PlanError("mode must be fixed or vhd")
    if isinstance(target_size_bytes, bool) or \
            not isinstance(target_size_bytes, int) or \
            target_size_bytes < 16 * 1024 ** 3:
        raise pr.PlanError(
            "WinToGo target must be at least 16GiB (32GiB+ strongly "
            "recommended; Windows will refuse/cripple smaller)")
    warnings = []
    if target_size_bytes < 32 * 1024 ** 3:
        warnings.append("target under 32GiB: Windows To Go will be "
                        "cramped and feature updates may fail")
    if windows_image_bytes and \
            windows_image_bytes > target_size_bytes - 1024 ** 3:
        raise pr.PlanError("Windows image does not fit the target")
    style = "GPT" if firmware == "uefi" else "MBR"
    layout, offset = [], MIB
    if style == "GPT":
        layout.append({"label": "ESP", "offset": offset,
                       "size": 260 * MIB, "fs": "FAT32", "letter": None,
                       "role": "ESP", "type_guid": pr.GPT_ESP,
                       "mbr_type": None, "active": False,
                       "attributes": 0})
        offset += 260 * MIB
        layout.append({"label": "MSR", "offset": offset,
                       "size": 16 * MIB, "fs": "RAW", "letter": None,
                       "role": "MSR", "type_guid": pr.GPT_MSR,
                       "mbr_type": None, "active": False,
                       "attributes": 0})
        offset += 16 * MIB
    win_size = _align_down(target_size_bytes - offset - MIB) \
        if style == "GPT" else _align_down(target_size_bytes - offset)
    layout.append({"label": str(label)[:32], "offset": offset,
                   "size": win_size, "fs": "NTFS", "letter": None,
                   "role": "WINDOWS",
                   "type_guid": pr.GPT_BASIC if style == "GPT" else None,
                   "mbr_type": None if style == "GPT" else 0x07,
                   "active": style == "MBR", "attributes": 0})
    dn = "<DISK_NUMBER>"
    diskpart = [f"select disk {dn}", "clean",
                f"convert {style.lower()}"]
    if style == "GPT":
        diskpart += ["create partition efi size=260",
                     'format quick fs=fat32 label="ESP"',
                     "assign letter=S",
                     "create partition msr size=16",
                     "create partition primary",
                     f'format quick fs=ntfs label="{label}"',
                     "assign letter=W"]
    else:
        diskpart += ["create partition primary",
                     f'format quick fs=ntfs label="{label}"',
                     "assign letter=W", "active"]
    diskpart.append("list partition")
    apply_script = [
        "rem Review diskpart output; confirm W: is the USB target.",
        "dism /Get-WimInfo /WimFile:<INSTALL_WIM_OR_ESD>",
        "dism /Apply-Image /ImageFile:<INSTALL_WIM_OR_ESD> "
        "/Index:<INDEX> /ApplyDir:W:\\",
        ("bcdboot W:\\Windows /s S: /f UEFI" if style == "GPT"
         else "bcdboot W:\\Windows /s W: /f BIOS"),
        "rem Optional: disable internal-disk automount policy and "
        "hibernation for To Go use (sanpolicy / powercfg).",
    ]
    if mode == "vhd":
        apply_script.insert(
            1, "rem VHD mode: create/attach the VHDX on W: first and "
               "apply the image into the mounted VHD instead.")
        warnings.append("VHD mode: boot support depends on firmware/"
                        "edition; fixed mode is the safer default")
    plan = {"kind": "wintogo", "version": pr.PLAN_VERSION,
            "dry_run": True, "confirm_required": True,
            "destructive": True, "firmware": firmware, "mode": mode,
            "style": style, "target_size_bytes": target_size_bytes,
            "layout": layout, "warnings": warnings,
            "diskpart_script": "\r\n".join(diskpart) + "\r\n",
            "apply_script": "\r\n".join(apply_script) + "\r\n",
            "verify_steps": [
                "re-read table: ESP+MSR+NTFS Windows (GPT) or active "
                "NTFS (MBR)",
                "confirm W:\\Windows\\System32\\winload.efi (UEFI) "
                "exists and BCD points at the To Go volume",
                "first boot on the target machine class; keep the "
                "install media until it boots cleanly twice"],
            "boundary": "plan + script + virtual table verification "
                        "only; no Windows image shipped (licensing/"
                        "media are the user's), not boot-tested"}
    plan["plan_id"] = _plan_id({k: plan[k] for k in
                                ("kind", "firmware", "mode", "style",
                                 "target_size_bytes", "layout")})
    return plan


def execute_wintogo_virtual(path, plan, confirm=False, dry_run=True,
                            overwrite_existing=False, sector=512):
    """Apply a WinToGo plan's table to an image file (+ boot-sector
    stubs) and verify by re-parsing. Same gates as quick-partition."""
    if plan.get("kind") != "wintogo":
        raise pr.PlanError("not a wintogo plan")
    info = _prepare_image_write(path, plan["target_size_bytes"],
                                dry_run, confirm, overwrite_existing,
                                "WinToGo (virtual)", sector)
    result = {"dry_run": dry_run, "executed": False,
              "style": plan["style"], "layout": plan["layout"], **info}
    if dry_run:
        return result
    f, size, _ = open_target(path)
    try:
        result.update(_write_layout_table(f, size, plan["style"],
                                          plan["layout"], sector))
        for part in plan["layout"]:
            if part["fs"] in ("NTFS", "FAT32"):
                f.seek(part["offset"])
                f.write(_boot_sector(part["fs"], part["size"], sector))
        f.flush()
        os.fsync(f.fileno())
    finally:
        f.close()
    result["executed"] = True
    result["properties"] = image_properties(path, sector)
    return result


# --- NTFS -> FAT32 rebuild-style conversion --------------------------------

_FAT32_MAX_FILE = 4 * 1024 ** 3 - 1
_FAT_ILLEGAL = set('<>:"/\\|?*')


def plan_convert_ntfs_to_fat32(source, files=None):
    """Plan NTFS->FAT32 as a REBUILD, never in-place (no lossless
    in-place conversion exists): new FAT32 volume, copy with hash
    verification, letter swap, old volume retained until verified.

    `source`: {fs, size_bytes, used_bytes, label, letter,
    is_system/is_boot}. `files`: optional manifest [{path,
    size_bytes}] checked against FAT32 hard limits — any file over
    4GiB-1 blocks the plan; illegal FAT characters / reserved names
    are listed per file. NTFS-only metadata loss (ACLs, ADS,
    encryption, compression, hard links, sparse) is spelled out.
    """
    if not isinstance(source, dict):
        raise pr.PlanError("source inventory dict required")
    if str(source.get("fs") or "").upper() != "NTFS":
        raise pr.PlanError("source fs must be NTFS for this conversion")
    size = source.get("size_bytes")
    used = source.get("used_bytes")
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        raise pr.PlanError("source size_bytes must be a positive int")
    blocked, warnings, file_problems = [], [], []
    if source.get("is_system") or source.get("is_boot"):
        blocked.append("system/boot volume: Windows cannot run from "
                       "FAT32; conversion refused")
    if isinstance(used, int) and used > size:
        blocked.append("used_bytes exceeds size_bytes (bad inventory)")
    total_files_bytes = 0
    for entry in files or []:
        path = str(entry.get("path") or "")
        fsize = entry.get("size_bytes") or 0
        total_files_bytes += fsize
        if fsize > _FAT32_MAX_FILE:
            file_problems.append(
                {"path": path, "problem":
                 f"file is {fsize} bytes > FAT32 max "
                 f"{_FAT32_MAX_FILE} (4GiB-1); split or exclude it"})
        name = path.replace("\\", "/").rstrip("/").split("/")[-1]
        bad = sorted(set(name) & _FAT_ILLEGAL)
        if bad:
            file_problems.append(
                {"path": path, "problem":
                 f"name contains FAT-illegal characters {bad}"})
        stem = name.split(".")[0].upper()
        if stem in ("CON", "PRN", "AUX", "NUL") or \
                (len(stem) == 4 and stem[:3] in ("COM", "LPT")
                 and stem[3].isdigit()):
            file_problems.append(
                {"path": path, "problem": "reserved DOS device name"})
    if file_problems:
        blocked.append(f"{len(file_problems)} file(s) cannot exist on "
                       f"FAT32 (see file_problems)")
    warnings += [
        "rebuild-style: data is copied to a NEW FAT32 volume and "
        "hash-verified; the NTFS volume is kept until verification "
        "passes, then retired explicitly",
        "lost in conversion: NTFS ACLs, alternate data streams, "
        "EFS encryption, compression, hard links, sparse files, "
        "reparse points, >4GiB files, volume shadow copies",
        "FAT32 volume limit: Windows format UI caps at 32GiB "
        "(filesystem itself supports up to 2TiB with 512B sectors); "
        "cluster size grows with volume size"]
    steps = [
        "1. inventory + manifest check (this plan): no >4GiB files, "
        "no illegal names, used fits target",
        "2. create new FAT32 volume (same size or larger) with a "
        "temporary letter",
        "3. copy preserving timestamps; verify per-file SHA-256 "
        "manifest match; report every mismatch, copy nothing twice",
        "4. swap drive letters (old volume gets a spare letter, "
        "FAT32 takes the original)",
        "5. soak period: keep the NTFS volume untouched until the "
        "user confirms; only then delete/repurpose it explicitly"]
    plan = {"kind": "convert_ntfs_to_fat32", "dry_run": True,
            "confirm_required": True, "destructive": False,
            "style": "rebuild", "source": source,
            "target_fs": "FAT32", "target_size_bytes": size,
            "files_checked": len(files or []),
            "files_total_bytes": total_files_bytes,
            "file_problems": file_problems, "blocked": blocked,
            "warnings": warnings, "steps": steps,
            "boundary": "plan + virtual conversion only; real copy "
                        "runs on Windows with the manifest/hash "
                        "verification above, old volume retained"}
    plan["plan_id"] = _plan_id({"kind": plan["kind"],
                                "source": {k: source.get(k) for k in
                                           ("fs", "size_bytes",
                                            "used_bytes", "label")},
                                "files_checked": plan["files_checked"]})
    return plan


def execute_convert_virtual(vd, name, confirm=False, dry_run=True):
    """Virtual NTFS->FAT32 rebuild on an engine.VirtualDisk: payload
    bytes are preserved exactly (hash before == hash after), only the
    filesystem identity changes, journaled via the engine metadata.
    Refuses non-NTFS partitions and payloads over the FAT32 file cap
    is N/A here (payload is one blob; manifest check is in the plan).
    """
    part = vd._get(name)
    if str(part.fs).upper() != "NTFS":
        raise pr.PlanError(
            f"partition {name} fs is {part.fs}, not NTFS")
    before = vd.payload_hash(part)
    result = {"dry_run": dry_run, "executed": False, "partition": name,
              "from_fs": "NTFS", "to_fs": "FAT32",
              "payload_sha256_before": before}
    if dry_run:
        return result
    _check_confirm(confirm, dry_run, "NTFS->FAT32 rebuild (virtual)")
    candidate = copy.deepcopy(vd.parts)
    next(p for p in candidate if p.name == name).fs = "FAT32"
    vd._apply(candidate, {"op": "convert_ntfs_to_fat32",
                          "partition": name, "style": "rebuild",
                          "payload_sha256": before})
    after = vd.payload_hash(vd._get(name))
    if after != before:
        raise ExecutorError(
            "conversion payload hash changed; metadata already "
            "journaled — investigate before trusting this disk")
    result.update({"executed": True, "payload_sha256_after": after,
                   "payload_preserved": True})
    return result
