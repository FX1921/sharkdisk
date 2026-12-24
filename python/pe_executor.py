"""WinPE partition executor: journaled raw relocation + GPT transition.

This is the program staged into WinPE (stdlib only; WinPE needs a Python
runtime added to the image — see PE-DESIGN.md). It consumes a plan.json
produced by partition_real.plan_extend() and executes it as a recoverable
storage transaction, not a sequence of commands:

  fs_shrink (diskpart, right-shrink) -> raw block copies (journaled)
  -> GPT table transition (backup copy, then primary) -> fs_extend
  (diskpart extend filesystem) -> verify -> COMPLETE

Crash model (Codex gpt-6.3-astra review, PE-DESIGN.md):
- Overlapping moves copy memmove-style (backwards when moving right),
  block_size <= displacement so a block never overlaps its own source.
- Every block: BLOCK_INTENT (source SHA-256) fsynced BEFORE the write,
  destination flushed+fsynced, read-back verified, BLOCK_COMMIT fsynced.
  Resume never restarts a move from zero: committed blocks are verified
  in place, an intent-only block is finished if the destination already
  matches, recopied if the source still matches, and execution STOPS if
  neither matches.
- Journal records are sequenced and checksummed; a torn final record is
  tolerated, mid-journal corruption is a hard stop.
- The GPT transition is not atomic; journal fingerprints of the old and
  new tables decide recovery. The original table is never blindly
  restored after data has moved (that can point Windows at stale data).
- Rollback is offered only before the table transition with copies fully
  verified (reverse copy + table snapshot restore). Partial copies must
  resume forward; post-transition failures resume forward or restore
  from the independent backup. Journal != backup.

Safety: dry-run by default. Real execution requires all partition_real
gates (confirm + verified backup + clean shutdown + identity re-check +
BitLocker decrypted). Device paths (\\\\.\\PhysicalDriveN) are refused
unless allow_device=True on Windows after gates; /dev/* is always
refused. Tests run exclusively on virtual image files.

Author: FX1921. GPL-3.0 with Additional Non-Commercial Term.
"""
import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gpt_table
import partition_real as pr
try:
    from hidden_process import run_hidden
except ImportError:  # WinPE staging copied pe_executor.py alone
    import subprocess as _sp
    def run_hidden(cmd, **kwargs):
        if "input" not in kwargs:
            kwargs.setdefault("stdin", _sp.DEVNULL)
        if os.name == "nt":
            si = _sp.STARTUPINFO()
            si.dwFlags |= 0x00000001  # STARTF_USESHOWWINDOW
            si.wShowWindow = 0        # SW_HIDE
            kwargs.setdefault("creationflags", 0x08000000)  # CREATE_NO_WINDOW
            kwargs.setdefault("startupinfo", si)
        return _sp.run(cmd, **kwargs)

MIB = 1024 * 1024
MAX_BLOCK = MIB


class ExecutorError(RuntimeError):
    pass


class SimulatedPowerLoss(Exception):
    """Test fault injection: raised by fault_hook to model power loss.
    The executor must leave journal+target in a resumable state."""


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _fsync_file(f):
    f.flush()
    os.fsync(f.fileno())


def _fsync_parent_dir(path):
    """Best-effort durability for a directory entry (journal creation,
    snapshot rename). fsyncing the file alone does not make its NAME
    durable: on power loss a freshly created journal could vanish
    while the on-disk sentinel/data writes survive (recovery then
    halts explicitly, but the transaction is stranded). POSIX:
    fsync the directory fd. Windows: FlushFileBuffers on a directory
    handle opened with FILE_FLAG_BACKUP_SEMANTICS (NTFS journals the
    metadata; some filesystems reject it, hence best-effort)."""
    parent = os.path.dirname(os.path.abspath(os.fspath(path)))
    try:
        if os.name == "nt":
            import ctypes
            k32 = ctypes.windll.kernel32
            handle = k32.CreateFileW(parent, 0x40000000, 0x1 | 0x2,
                                     None, 3, 0x02000000, None)
            if handle and handle != ctypes.c_void_p(-1).value:
                try:
                    k32.FlushFileBuffers(handle)
                finally:
                    k32.CloseHandle(handle)
        else:
            dfd = os.open(parent, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    except OSError:
        pass


def windows_logical_sector_size(device_path):
    """Actual logical sector size of a Windows physical drive, or
    None when unqueryable / not Windows. The plan's recorded sector
    size is NEVER trusted alone for device writes: a plan built for
    512e executed against a 4Kn disk (or vice versa) would misplace
    every GPT LBA. IOCTL_STORAGE_QUERY_PROPERTY with
    StorageAccessAlignmentProperty (6): STORAGE_ACCESS_ALIGNMENT_
    DESCRIPTOR is 7 ULONGs; BytesPerLogicalSector is index 4,
    BytesPerPhysicalSector index 5."""
    if os.name != "nt":
        return None
    import ctypes
    k32 = ctypes.windll.kernel32
    handle = k32.CreateFileW(os.fspath(device_path), 0, 0x1 | 0x2,
                             None, 3, 0, None)
    if not handle or handle == ctypes.c_void_p(-1).value:
        return None
    try:
        query = (6).to_bytes(4, "little") + (0).to_bytes(4, "little") \
            + b"\x00" * 4  # sizeof(STORAGE_PROPERTY_QUERY) == 12
        out = ctypes.create_string_buffer(64)
        returned = ctypes.c_uint32(0)
        if not k32.DeviceIoControl(handle, 0x002D1400, query,
                                   len(query), out, 64,
                                   ctypes.byref(returned), None):
            return None
        logical = int.from_bytes(out.raw[16:20], "little")
        return logical or None
    finally:
        k32.CloseHandle(handle)


# --------------------------------------------------------------------------
# Journal
# --------------------------------------------------------------------------

class Journal:
    """Append-only JSON-lines journal, sequenced + checksummed, fsynced
    on every record. Lives on independent persistent media (never the
    WinPE RAM drive X:, never solely on the disk being modified)."""

    def __init__(self, path):
        self.path = os.fspath(path)
        if self.path[:2].lower() == "x:":
            raise ExecutorError(
                "journal on X: (WinPE RAM drive) would vanish on reboot; "
                "put it on independent persistent media")
        self.records = []
        self.torn_tail = False
        if os.path.exists(self.path):
            self._load()
            if self.torn_tail:
                # Truncate the torn partial record: appending after it
                # would fuse it with the next record into a corrupt
                # mid-journal line. The torn record never became
                # durable, so dropping it is the correct recovery.
                with open(self.path, "r+b") as f:
                    f.truncate(self._valid_bytes)
                    _fsync_file(f)
            elif self.records and not self._ends_with_newline:
                # Final record intact but its newline was lost: repair
                # framing before appending anything else.
                with open(self.path, "ab") as f:
                    f.write(b"\n")
                    _fsync_file(f)
        self._seq = (self.records[-1]["seq"] + 1) if self.records else 0

    @staticmethod
    def _crc(rec):
        core = {k: v for k, v in rec.items() if k != "crc"}
        blob = json.dumps(core, sort_keys=True,
                          separators=(",", ":")).encode()
        return hashlib.sha256(blob).hexdigest()[:16]

    def _load(self):
        with open(self.path, "rb") as f:
            raw = f.read()
        self._valid_bytes = 0
        self._ends_with_newline = raw.endswith(b"\n") or not raw
        lines = raw.split(b"\n")
        for i, line in enumerate(lines):
            if not line.strip():
                continue
            is_last = all(not l.strip() for l in lines[i + 1:])
            try:
                rec = json.loads(line.decode("utf-8"))
                if rec.get("crc") != self._crc(rec):
                    raise ValueError("crc mismatch")
                if rec.get("seq") != len(self.records):
                    raise ValueError("sequence gap")
            except (ValueError, UnicodeDecodeError) as e:
                if is_last:
                    # Torn final write (power loss mid-append): the record
                    # never became durable, so ignoring it is correct.
                    self.torn_tail = True
                    break
                raise ExecutorError(
                    f"journal corruption at line {i + 1} ({e}); stopping, "
                    f"preserve the journal for manual recovery")
            self.records.append(rec)
            self._valid_bytes += len(line) + 1

    def append(self, rec_type, **fields):
        rec = {"seq": self._seq, "type": rec_type,
               "ts": int(time.time()), **fields}
        rec["crc"] = self._crc(rec)
        created = not os.path.exists(self.path)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
            _fsync_file(f)
        if created:
            _fsync_parent_dir(self.path)
        self.records.append(rec)
        self._seq += 1
        return rec

    def find(self, rec_type, **match):
        return [r for r in self.records if r["type"] == rec_type
                and all(r.get(k) == v for k, v in match.items())]

    def has(self, rec_type, **match):
        return bool(self.find(rec_type, **match))


# --------------------------------------------------------------------------
# Journal segmentation + user operation log (separate concerns).
#
# Recovery journal: one segment file per Apply transaction
# (<base>.000, <base>.001, ...; a legacy unsegmented <base> file
# counts as an existing segment). A torn tail can only damage the
# current segment, old segments stay byte-stable for audit, and a
# new transaction never appends into a previous transaction's
# journal. The executor still takes an explicit journal_path (the
# segment for THIS transaction); allocate_journal_segment() picks
# the next free segment for a base path.
#
# Operation log: user-facing review log ("what did Apply do, when,
# did it finish"), appended by the executor at start/complete/
# rollback/failure. It is deliberately NOT part of recovery: no
# CRC chain, torn tail tolerated, and no recovery decision ever
# reads it. Keeping block-level recovery records out of it is the
# point — users review operations, machines recover from journals.
# --------------------------------------------------------------------------

def journal_segment_path(base, index):
    if isinstance(index, bool) or not isinstance(index, int) \
            or index < 0 or index > 999:
        raise ExecutorError(f"journal segment index {index!r} "
                            f"out of range 0..999")
    return f"{os.fspath(base)}.{index:03d}"


def list_journal_segments(base):
    """Existing segment files for a journal base, oldest first.
    A legacy unsegmented file at the base path itself is listed
    first (it predates segmentation)."""
    base = os.fspath(base)
    segments = []
    if os.path.isfile(base):
        segments.append(base)
    for i in range(1000):
        path = journal_segment_path(base, i)
        if os.path.isfile(path):
            segments.append(path)
    return segments


def allocate_journal_segment(base):
    """Next unused segment path for a new Apply transaction.
    Returns the path only; the file is created by the first journal
    append, so an allocated-but-never-started segment leaves no
    empty file masquerading as a transaction."""
    base = os.fspath(base)
    if base[:2].lower() == "x:":
        raise ExecutorError(
            "journal on X: (WinPE RAM drive) would vanish on reboot; "
            "put it on independent persistent media")
    for i in range(1000):
        path = journal_segment_path(base, i)
        if not os.path.exists(path):
            return path
    raise ExecutorError("all 1000 journal segments exist; archive "
                        "old segments before a new transaction")


def journal_segment_index(path):
    m = re.search(r"\.(\d{3})$", os.fspath(path))
    return int(m.group(1)) if m else None


class OperationLog:
    """Append-only user review log (JSON lines, fsynced). Separate
    from the recovery journal; see segmentation note above."""

    def __init__(self, path):
        self.path = os.fspath(path)
        if self.path[:2].lower() == "x:":
            raise ExecutorError(
                "operation log on X: (WinPE RAM drive) would vanish "
                "on reboot")

    def append(self, event, **fields):
        rec = {"ts": int(time.time()), "event": event, **fields}
        parent = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(parent, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True,
                               ensure_ascii=False) + "\n")
            _fsync_file(f)
        return rec

    def read(self):
        """All parseable entries; a torn final line (power loss
        mid-append) is skipped, never fatal — this log informs,
        it does not decide recovery."""
        if not os.path.isfile(self.path):
            return []
        entries = []
        with open(self.path, encoding="utf-8",
                  errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict):
                    entries.append(rec)
        return entries


# --------------------------------------------------------------------------
# Target
# --------------------------------------------------------------------------

class SectorAlignedIO:
    """Expose ordinary file I/O over sector-aligned raw transfers.

    Several executor operations read or write short metadata fields. A 4Kn
    device requires logical-sector alignment, so partial writes use a
    read-modify-write buffer for the containing sector.
    """
    def __init__(self, raw, sector):
        if sector not in (512, 1024, 2048, 4096):
            raise ExecutorError(f"unsupported logical sector size {sector}")
        self.raw = raw
        self.sector = sector
        self.position = raw.tell()

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_SET:
            next_pos = offset
        elif whence == os.SEEK_CUR:
            next_pos = self.position + offset
        elif whence == os.SEEK_END:
            self.raw.seek(0, os.SEEK_END)
            next_pos = self.raw.tell() + offset
        else:
            raise ValueError(f"invalid whence {whence}")
        if next_pos < 0:
            raise ValueError("negative seek position")
        self.position = next_pos
        return next_pos

    def tell(self):
        return self.position

    def read(self, size=-1):
        if size == 0:
            return b""
        if size < 0:
            self.raw.seek(0, os.SEEK_END)
            size = max(0, self.raw.tell() - self.position)
        start = self.position - self.position % self.sector
        end_pos = self.position + size
        end = ((end_pos + self.sector - 1) // self.sector) * self.sector
        self.raw.seek(start)
        block = self.raw.read(end - start)
        begin = self.position - start
        data = block[begin:begin + size]
        self.position += len(data)
        return data

    def write(self, data):
        data = bytes(data)
        if not data:
            return 0
        start = self.position - self.position % self.sector
        end_pos = self.position + len(data)
        end = ((end_pos + self.sector - 1) // self.sector) * self.sector
        if start == self.position and end == end_pos:
            physical = data
        else:
            self.raw.seek(start)
            prior = self.raw.read(end - start)
            if len(prior) != end - start:
                raise ExecutorError(
                    f"short sector read for read-modify-write at {start}: "
                    f"{len(prior)} of {end - start}")
            merged = bytearray(prior)
            begin = self.position - start
            merged[begin:begin + len(data)] = data
            physical = bytes(merged)
        self.raw.seek(start)
        written = self.raw.write(physical)
        if written != len(physical):
            raise ExecutorError(
                f"short sector write at {start}: {written} of "
                f"{len(physical)}")
        self.position = end_pos
        return len(data)

    def flush(self):
        return self.raw.flush()

    def fileno(self):
        return self.raw.fileno()

    def close(self):
        return self.raw.close()

def open_target(path, allow_device=False, size_bytes=None):
    """Open the target read/write. Returns (file, size, is_device).

    Regular files (virtual images) always allowed. Windows raw device
    paths only with allow_device=True (set by the caller ONLY after all
    gates pass, in WinPE). /dev/* always refused: this executor's real
    target platform is Windows/WinPE, and Linux device writes are out of
    scope by design."""
    p = os.fspath(path)
    low = p.replace("/", "\\").lower()
    if low.startswith("\\dev\\") or p.startswith("/dev/"):
        raise ExecutorError(f"refusing device path {p} (Linux devices are "
                            f"out of scope; tests use image files)")
    if low.startswith("\\\\.\\physicaldrive") or \
            low.startswith("\\\\.\\volume"):
        if os.name != "nt":
            raise ExecutorError("raw device access requires Windows/WinPE")
        if not allow_device:
            raise ExecutorError(
                "refusing raw device without allow_device=True "
                "(gates + explicit opt-in required)")
        if not size_bytes:
            raise ExecutorError("size_bytes required for device target")
        return open(p, "r+b", buffering=0), int(size_bytes), True
    if not os.path.isfile(p):
        raise ExecutorError(f"target image file not found: {p}")
    return open(p, "r+b", buffering=0), os.path.getsize(p), False


def _read_exact(f, offset, length):
    f.seek(offset)
    data = f.read(length)
    if len(data) != length:
        raise ExecutorError(
            f"short read at {offset}: {len(data)} of {length} bytes "
            f"(failing media? stopping, never fabricating data)")
    return data


def _write_exact(f, offset, data):
    f.seek(offset)
    written = f.write(data)
    if written != len(data):
        raise ExecutorError(f"short write at {offset}: {written} of "
                            f"{len(data)}")
    _fsync_file(f)


def range_hash(f, offset, length, chunk=MIB):
    h = hashlib.sha256()
    done = 0
    while done < length:
        n = min(chunk, length - done)
        h.update(_read_exact(f, offset + done, n))
        done += n
    return h.hexdigest()


# --------------------------------------------------------------------------
# Block copy engine (the crash-consistency core)
# --------------------------------------------------------------------------

def copy_block_size(src, dst, length, sector=512):
    """Block size <= displacement for overlapping moves, sector multiple."""
    block = MAX_BLOCK
    displacement = abs(dst - src)
    overlap = dst < src + length and src < dst + length
    if overlap:
        if displacement == 0:
            return block
        block = min(block, displacement)
    # round down to sector multiple, floor at one sector
    block = max(sector, (block // sector) * sector)
    if overlap and block > displacement:
        raise ExecutorError(
            f"displacement {displacement} smaller than sector {sector}; "
            f"cannot copy safely")
    return block


class CopyEngine:
    def __init__(self, target, journal, fault_hook=None):
        self.f = target
        self.journal = journal
        self.fault_hook = fault_hook or (lambda event, info: None)
        self.blocks_written = 0
        self.blocks_skipped_verified = 0

    def copy_range(self, op_id, src, dst, length, sector=512):
        """Journaled, resumable, verified raw copy. Idempotent: re-running
        after completion verifies hashes and writes nothing."""
        if length < 0 or src < 0 or dst < 0:
            raise ExecutorError("negative copy range")
        if length == 0 or src == dst:
            return {"blocks": 0, "written": 0, "skipped": 0}
        block = copy_block_size(src, dst, length, sector)
        nblocks = (length + block - 1) // block
        overlap = dst < src + length and src < dst + length
        # memmove direction: moving right into overlap -> highest first.
        order = range(nblocks - 1, -1, -1) if (overlap and dst > src) \
            else range(nblocks)
        intents = {r["block"]: r for r in
                   self.journal.find("BLOCK_INTENT", op=op_id)}
        for idx, rec in intents.items():
            off = idx * block
            if rec.get("src") != src + off or rec.get("dst") != dst + off \
                    or rec.get("length") != min(block, length - off):
                raise ExecutorError(
                    f"{op_id} block {idx}: journal intent geometry "
                    f"does not match recomputed copy geometry "
                    f"(block size / length changed between runs?); "
                    f"stopping")
        commits = {r["block"]: r for r in
                   self.journal.find("BLOCK_COMMIT", op=op_id)}
        written = skipped = 0
        for idx in order:
            off = idx * block
            blen = min(block, length - off)
            s_off, d_off = src + off, dst + off
            if idx in commits:
                expected = commits[idx]["sha256"]
                if _sha256(_read_exact(self.f, d_off, blen)) != expected:
                    # Destination mutated after commit (observed
                    # 2026-12-17: restore-time automount remount of
                    # the intermediate volume wrote into the dst
                    # range). Repair ONLY from a source block that
                    # still hashes to the journal intent -- that is
                    # proof, not a guess. Source destroyed by the
                    # overlap or also mutated: explicit halt.
                    src_data = _read_exact(self.f, s_off, blen)
                    if _sha256(src_data) != expected:
                        raise ExecutorError(
                            f"{op_id} block {idx}: committed "
                            f"destination no longer matches journal "
                            f"hash and source does not either; "
                            f"stopping (disk changed under the "
                            f"transaction)")
                    _write_exact(self.f, d_off, src_data)
                    if _sha256(_read_exact(self.f, d_off, blen)) \
                            != expected:
                        raise ExecutorError(
                            f"{op_id} block {idx}: repair read-back "
                            f"verification failed")
                    self.journal.append(
                        "BLOCK_COMMIT", op=op_id, block=idx,
                        sha256=expected, repaired=True)
                    written += 1
                    self.blocks_written += 1
                    continue
                skipped += 1
                continue
            if idx in intents:
                expected = intents[idx]["sha256"]
                if _sha256(_read_exact(self.f, d_off, blen)) == expected:
                    # Write landed before power loss; just commit it.
                    self.journal.append("BLOCK_COMMIT", op=op_id,
                                        block=idx, sha256=expected,
                                        recovered=True)
                    skipped += 1
                    continue
                src_data = _read_exact(self.f, s_off, blen)
                if _sha256(src_data) != expected:
                    # Intent hash may have been recorded through a
                    # transforming filter (observed 2026-12-17:
                    # suspended BitLocker FVE still attached during
                    # the first attempt; after the offline-disk fix
                    # the raw source bytes differ from the FVE-view
                    # intent). Re-intent is sound ONLY if geometry
                    # proves this source block was never overwritten
                    # by the transaction: disjoint from every
                    # committed destination range and from this
                    # block's own (failed) destination range.
                    def _disjoint(a0, a1, b0, b1):
                        return a1 <= b0 or b1 <= a0
                    committed_dst = [
                        (dst + c * block,
                         dst + c * block + min(block, length - c * block))
                        for c in commits]
                    if _disjoint(s_off, s_off + blen, d_off, d_off + blen) \
                            and all(_disjoint(s_off, s_off + blen, c0, c1)
                                    for c0, c1 in committed_dst):
                        expected = _sha256(src_data)
                        self.journal.append(
                            "BLOCK_INTENT", op=op_id, block=idx,
                            src=s_off, dst=d_off, length=blen,
                            sha256=expected, superseded_filter_view=True)
                    else:
                        raise ExecutorError(
                            f"{op_id} block {idx}: neither source nor "
                            f"destination matches journal intent hash; "
                            f"STOPPING for manual recovery / backup restore")
                # source intact: fall through to recopy
            else:
                src_data = _read_exact(self.f, s_off, blen)
                expected = _sha256(src_data)
                self.journal.append("BLOCK_INTENT", op=op_id, block=idx,
                                    src=s_off, dst=d_off, length=blen,
                                    sha256=expected)
                self.fault_hook("after_block_intent",
                                {"op": op_id, "block": idx})
            _write_exact(self.f, d_off, src_data)
            self.fault_hook("after_block_write",
                            {"op": op_id, "block": idx})
            if _sha256(_read_exact(self.f, d_off, blen)) != expected:
                raise ExecutorError(
                    f"{op_id} block {idx}: read-back verification failed")
            self.journal.append("BLOCK_COMMIT", op=op_id, block=idx,
                                sha256=expected)
            written += 1
            self.blocks_written += 1
            self.fault_hook("after_block_commit",
                            {"op": op_id, "block": idx})
        self.blocks_skipped_verified += skipped
        return {"blocks": nblocks, "written": written, "skipped": skipped,
                "block_size": block}


# --------------------------------------------------------------------------
# Windows volume safety (physical-device mode)
# --------------------------------------------------------------------------

class WindowsVolumeSafety:
    """Exclusive volume ownership for a physical target disk in WinPE.

    Raw-copying a partition while NTFS has it mounted is how filesystems
    get corrupted by cached metadata writes landing after the move.
    Sequence used by Executor:
      prepare()        diskpart automount disable + remove drive
                       letters of every volume on the target disk
                       (letters are mount points, not identity)
      lock_dismount()  FSCTL_LOCK_VOLUME + FSCTL_DISMOUNT_VOLUME on
                       every volume whose disk extents lie on the
                       target disk; handles held for the whole raw
                       copy + GPT transition. A volume that will not
                       lock (open handles) is a hard refusal.
      unlock_rescan()  unlock/close + diskpart rescan so VDS re-reads
                       the new GPT before diskpart fs_extend
      restore()        unlock if needed + automount enable + rescan
                       (best effort; never masks the real error)

    Volumes are matched to the disk by IOCTL_VOLUME_GET_VOLUME_DISK_
    EXTENTS, never by letter. Windows/WinPE only (ctypes kernel32).
    """

    FSCTL_LOCK_VOLUME = 0x00090018
    FSCTL_UNLOCK_VOLUME = 0x0009001C
    FSCTL_DISMOUNT_VOLUME = 0x00090020
    IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS = 0x00560000

    def __init__(self, disk_number, diskpart_runner=None, log=None):
        if os.name != "nt":
            raise ExecutorError(
                "WindowsVolumeSafety requires Windows/WinPE")
        self.disk_number = int(disk_number)
        self.diskpart_runner = diskpart_runner
        self.log = log or (lambda msg: print(msg, flush=True))
        self._locked = []          # (guid_path, handle)
        self._automount_disabled = False
        self._disk_offline = False
        import ctypes
        self._ct = ctypes
        self._k32 = ctypes.windll.kernel32
        self._setup_prototypes()

    def _setup_prototypes(self):
        ct, k = self._ct, self._k32
        k.FindFirstVolumeW.argtypes = [ct.c_wchar_p, ct.c_uint32]
        k.FindFirstVolumeW.restype = ct.c_void_p
        k.FindNextVolumeW.argtypes = [ct.c_void_p, ct.c_wchar_p,
                                      ct.c_uint32]
        k.FindNextVolumeW.restype = ct.c_int
        k.FindVolumeClose.argtypes = [ct.c_void_p]
        k.GetVolumePathNamesForVolumeNameW.argtypes = [
            ct.c_wchar_p, ct.c_wchar_p, ct.c_uint32,
            ct.POINTER(ct.c_uint32)]
        k.GetVolumePathNamesForVolumeNameW.restype = ct.c_int
        k.CreateFileW.argtypes = [ct.c_wchar_p, ct.c_uint32,
                                  ct.c_uint32, ct.c_void_p,
                                  ct.c_uint32, ct.c_uint32, ct.c_void_p]
        k.CreateFileW.restype = ct.c_void_p
        k.DeviceIoControl.argtypes = [ct.c_void_p, ct.c_uint32,
                                      ct.c_void_p, ct.c_uint32,
                                      ct.c_void_p, ct.c_uint32,
                                      ct.POINTER(ct.c_uint32),
                                      ct.c_void_p]
        k.DeviceIoControl.restype = ct.c_int
        k.CloseHandle.argtypes = [ct.c_void_p]
        k.DeleteVolumeMountPointW.argtypes = [ct.c_wchar_p]
        k.DeleteVolumeMountPointW.restype = ct.c_int
        k.SetVolumeMountPointW.argtypes = [ct.c_wchar_p, ct.c_wchar_p]
        k.SetVolumeMountPointW.restype = ct.c_int
        k.GetLastError.restype = ct.c_uint32

    def _err(self, what):
        return ExecutorError(
            f"volume safety: {what} failed, Win32 error "
            f"{self._k32.GetLastError()}")

    def _diskpart(self, script):
        if self.diskpart_runner is not None:
            return self.diskpart_runner(script)
        out = run_hidden(["diskpart.exe"], input=script,
                             capture_output=True, text=True, timeout=600)
        if out.returncode != 0:
            raise ExecutorError(
                f"volume safety diskpart failed: {out.stdout[-500:]}")
        return out.stdout

    def volumes(self):
        """All volumes with extents on the target disk:
        [{guid_path, mount_points, extents:[(disk, offset, length)]}]"""
        ct, k = self._ct, self._k32
        buf = ct.create_unicode_buffer(260)
        find = k.FindFirstVolumeW(buf, 260)
        if not find or find == ct.c_void_p(-1).value:
            raise self._err("FindFirstVolumeW")
        guid_paths = []
        try:
            while True:
                guid_paths.append(buf.value)
                if not k.FindNextVolumeW(find, buf, 260):
                    break
        finally:
            k.FindVolumeClose(find)
        result = []
        for guid_path in guid_paths:
            extents = self._volume_extents(guid_path)
            if not any(d == self.disk_number for d, _o, _l in extents):
                continue
            result.append({
                "guid_path": guid_path,
                "mount_points": self._mount_points(guid_path),
                "extents": extents,
            })
        return result

    def _mount_points(self, guid_path):
        ct, k = self._ct, self._k32
        need = ct.c_uint32(0)
        buf = ct.create_unicode_buffer(1024)
        if not k.GetVolumePathNamesForVolumeNameW(
                guid_path, buf, 1024, ct.byref(need)):
            return []
        raw = ct.wstring_at(buf, need.value) if need.value else ""
        return [p for p in raw.split("\x00") if p]

    def _open_volume(self, guid_path, write=True):
        ct, k = self._ct, self._k32
        access = 0x80000000 | (0x40000000 if write else 0)
        handle = k.CreateFileW(guid_path.rstrip("\\"), access,
                               0x1 | 0x2, None, 3, 0, None)
        if not handle or handle == ct.c_void_p(-1).value:
            raise self._err(f"CreateFileW {guid_path}")
        return handle

    def _volume_extents(self, guid_path):
        ct, k = self._ct, self._k32
        try:
            handle = self._open_volume(guid_path, write=False)
        except ExecutorError:
            return []
        try:
            out = ct.create_string_buffer(4096)
            returned = ct.c_uint32(0)
            if not k.DeviceIoControl(
                    handle, self.IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                    None, 0, out, 4096, ct.byref(returned), None):
                return []
            count = int.from_bytes(out.raw[0:4], "little")
            extents = []
            for i in range(count):
                base = 8 + i * 24
                disk = int.from_bytes(out.raw[base:base + 4], "little")
                offset = int.from_bytes(out.raw[base + 8:base + 16],
                                        "little", signed=True)
                length = int.from_bytes(out.raw[base + 16:base + 24],
                                        "little", signed=True)
                extents.append((disk, offset, length))
            return extents
        finally:
            k.CloseHandle(handle)

    def prepare(self):
        out = self._diskpart("automount disable\r\n")
        self._automount_disabled = True
        self.log(f"volume safety: automount disabled: "
                 f"{str(out).strip()[-200:]}")
        for vol in self.volumes():
            for mp in vol["mount_points"]:
                if len(mp) == 3 and mp[1] == ":":
                    if not self._k32.DeleteVolumeMountPointW(mp):
                        raise self._err(
                            f"DeleteVolumeMountPointW {mp}")
                    self.log(f"volume safety: removed letter {mp} "
                             f"from {vol['guid_path']}")
        # mountvol /P: dismount + make not-mountable. Opening a
        # volume handle in lock_dismount() otherwise mounts NTFS
        # (bit 63 only stops letter automount) and mount writes
        # ($LogFile RSTR, $MFTMirr sequence) land inside the
        # intermediate extent, overlapping copy destinations --
        # observed 2026-12-17 cache kill2: destination boot sector
        # overwritten by RSTR data on resume. unlock_rescan()
        # re-mounts by assigning letters after the GPT transition.
        for vol in self.volumes():
            try:
                out = run_hidden(
                    ["mountvol.exe", vol["guid_path"], "/P"],
                    capture_output=True, text=True, timeout=120)
                self.log(f"volume safety: mountvol /P "
                         f"{vol['guid_path']} rc={out.returncode}")
            except Exception as e:
                self.log(f"volume safety: mountvol /P "
                         f"{vol['guid_path']} failed: {e}")
        self.log(f"volume safety: prepare done, target volumes: "
                 f"{[(v['guid_path'], v['extents']) for v in self.volumes()]}")
        # Offline the disk for the raw copy. Lock+dismount is NOT
        # enough for a suspended BitLocker volume: the FVE filter
        # stays attached and transforms PhysicalDrive writes whose
        # destination lands inside the source extent (suspension only
        # clears protectors; sectors are still encrypted with an
        # offset tweak). Observed 2026-12-17 winboot blmove: blocks
        # with dst beyond the partition end verified, first block
        # with dst inside the FVE extent failed read-back. Offline
        # detaches all volume stacks; unlock_rescan() onlines after
        # the GPT transition.
        try:
            out = self._diskpart(
                f"select disk {self.disk_number}\r\n"
                f"offline disk\r\n")
            self._disk_offline = True
            self.log(f"volume safety: disk offline for raw copy: "
                     f"{str(out).strip()[-200:]}")
        except Exception as e:
            self.log(f"volume safety: offline disk failed: {e}")

    def lock_dismount(self, allow_empty=False):
        if self._locked:
            return
        if getattr(self, "_disk_offline", False):
            self.log("volume safety: disk offline; volume stacks "
                     "detached, nothing to lock")
            return
        vols = self.volumes()
        if not vols and allow_empty:
            # Masked intermediate GPT (type GUIDs hidden from
            # Windows): no volumes exist to mount or lock, which
            # is itself the exclusive-ownership evidence.
            self.log("volume safety: no volumes on target disk "
                     "(masked intermediate GPT); nothing to lock")
            # Windows blocks raw PhysicalDrive writes into
            # partition extents with no locked volume (EBADF on
            # boot-block repair, observed 2026-12-17). Taking the
            # disk offline is the documented way to get exclusive
            # raw access; unlock_rescan()/restore() online it.
            try:
                out = self._diskpart(
                    f"select disk {self.disk_number}\r\n"
                    f"offline disk\r\n")
                self._disk_offline = True
                self.log(f"volume safety: disk offline: "
                         f"{str(out).strip()[-200:]}")
            except Exception as e:
                self.log(f"volume safety: offline disk failed: {e}")
            return
        if not vols:
            raise ExecutorError(
                f"volume safety: no volumes found on disk "
                f"{self.disk_number}; refusing raw copy without "
                f"exclusive ownership evidence")
        try:
            for vol in vols:
                handle = self._open_volume(vol["guid_path"])
                self._locked.append((vol["guid_path"], handle))
                for code, name in (
                        (self.FSCTL_LOCK_VOLUME, "FSCTL_LOCK_VOLUME"),
                        (self.FSCTL_DISMOUNT_VOLUME,
                         "FSCTL_DISMOUNT_VOLUME")):
                    returned = self._ct.c_uint32(0)
                    if not self._k32.DeviceIoControl(
                            handle, code, None, 0, None, 0,
                            self._ct.byref(returned), None):
                        raise self._err(
                            f"{name} {vol['guid_path']} (open handles "
                            f"on the volume? refusing raw copy)")
                self.log(f"volume safety: locked+dismounted "
                         f"{vol['guid_path']} extents={vol['extents']}")
        except BaseException:
            self._unlock_all()
            raise

    def _unlock_all(self):
        for guid_path, handle in self._locked:
            returned = self._ct.c_uint32(0)
            self._k32.DeviceIoControl(
                handle, self.FSCTL_UNLOCK_VOLUME, None, 0, None, 0,
                self._ct.byref(returned), None)
            self._k32.CloseHandle(handle)
            self.log(f"volume safety: unlocked {guid_path}")
        self._locked = []

    def unlock_rescan(self, expected_offsets=None):
        self._unlock_all()
        if getattr(self, "_disk_offline", False):
            try:
                self._diskpart(
                    f"select disk {self.disk_number}\r\n"
                    f"online disk\r\n")
                self.log("volume safety: disk online")
            except Exception as e:
                self.log(f"volume safety: online disk failed: {e}")
            self._disk_offline = False
        # Force Windows to re-read the disk's partition table before
        # any volume remounts. Volume objects created at PE boot cache
        # their extents; remounting one after the GPT transition
        # without refreshing makes NTFS write metadata relative to
        # the OLD offset, corrupting the moved partition (observed
        # in WinPE physical validation 2026-12-17: Recovery boot
        # sector overwritten by $LogFile RSTR data). Automount must
        # also come back before rescan or diskpart "extend
        # filesystem" fails with "no volume selected".
        handle = self._k32.CreateFileW(
            rf"\\.\PhysicalDrive{self.disk_number}",
            0x80000000 | 0x40000000, 0x1 | 0x2, None, 3, 0, None)
        if handle and handle != self._ct.c_void_p(-1).value:
            returned = self._ct.c_uint32(0)
            ok = self._k32.DeviceIoControl(
                handle, 0x00070140,  # IOCTL_DISK_UPDATE_PROPERTIES
                None, 0, None, 0, self._ct.byref(returned), None)
            self.log(f"volume safety: IOCTL_DISK_UPDATE_PROPERTIES "
                     f"ok={bool(ok)}")
            self._k32.CloseHandle(handle)
        out = self._diskpart(
            "automount scrub\r\nautomount enable\r\nrescan\r\n")
        self._automount_disabled = False
        self.log(f"volume safety: rescan after GPT transition: "
                 f"{str(out).strip()[-200:]}")
        if expected_offsets:
            actual = {off for vol in self.volumes()
                      for _d, off, _l in vol["extents"]}
            missing = [o for o in expected_offsets if o not in actual]
            if missing:
                raise ExecutorError(
                    f"volume extents still stale after GPT transition "
                    f"(expected offsets {missing} not present in "
                    f"{sorted(actual)}); refusing to remount/extend "
                    f"in this PE session -- reboot into WinPE and "
                    f"resume the transaction from the journal")
        # automount scrub leaves the volumes offline/letterless and
        # diskpart then refuses "extend filesystem" ("cannot extend
        # an offline volume", observed 2026-12-17). Assigning a
        # letter onlines the volume. Letters are PE-session only.
        for vol in self.volumes():
            if any(len(mp) == 3 and mp[1] == ":"
                   for mp in vol["mount_points"]):
                continue
            for letter in "WXYZQRSTUV":
                try:
                    self.assign_letter(vol["guid_path"], letter + ":")
                except ExecutorError:
                    continue
                self.log(f"volume safety: assigned {letter}: to "
                         f"{vol['guid_path']} extents="
                         f"{vol['extents']}")
                break

    def restore(self, remount=True):
        errors = []
        try:
            self._unlock_all()
        except Exception as e:  # best effort, never mask the real error
            errors.append(str(e))
        if not remount:
            # Transaction incomplete: re-enabling automount+rescan
            # remounts intermediate volumes and NTFS mount writes
            # corrupt copy destinations overlapping their extents
            # (observed 2026-12-17). Stay unmounted; the next
            # executor run owns mount state again.
            self.log("volume safety: automount left disabled "
                     "(transaction incomplete)")
            return errors
        if self._automount_disabled:
            try:
                self._diskpart("automount enable\r\nrescan\r\n")
                self._automount_disabled = False
                self.log("volume safety: automount re-enabled + rescan")
            except Exception as e:
                errors.append(str(e))
        return errors

    def assign_letter(self, guid_path, letter):
        """Post-transaction verification helper: mount a volume at a
        letter so its files can be read/hashed through the real FS."""
        mp = letter.rstrip("\\") + "\\"
        if not self._k32.SetVolumeMountPointW(mp, guid_path):
            raise self._err(f"SetVolumeMountPointW {mp} -> {guid_path}")
        return mp


# --------------------------------------------------------------------------
# Executor
# --------------------------------------------------------------------------

def compile_steps(plan):
    """Primitive ops -> executor steps in safe order. The executor
    knows primitives only (shrink_left/right, move, extend_left/
    right), never feature kinds: filesystem shrink precedes any
    copy that relies on the freed space, copies run in queue order,
    the table transition publishes the final layout once, and
    filesystem extend follows it. Queue-layer validation (copy
    order + phase order, partition_real) is re-run here as defense
    in depth for hand-assembled plans."""
    try:
        pr.validate_copy_order_ops(plan["ops"])
        pr.validate_op_phase_order(plan["ops"])
    except pr.PlanError as e:
        raise ExecutorError(str(e)) from e
    steps = []
    for op in plan["ops"]:
        if op["op"] in pr.FS_SHRINK_OPS:
            steps.append({"step": "fs_shrink", "op": op})
    for op in plan["ops"]:
        if op["op"] in pr.COPY_OPS:
            steps.append({"step": "copy", "op": op})
            steps.append({"step": "ntfs_verify", "op": op})
    steps.append({"step": "write_table"})
    for op in plan["ops"]:
        if op["op"] in pr.FS_EXTEND_OPS:
            steps.append({"step": "fs_extend", "op": op})
    steps.append({"step": "verify_final"})
    validate_copy_order(steps)
    return steps


def validate_copy_order(steps):
    """Cross-operation safety, delegated to the queue-layer check
    (partition_real.validate_copy_order_ops) so Apply-time and
    executor-time decisions can never diverge."""
    copies = [s["op"] for s in steps if s["step"] == "copy"]
    try:
        return pr.validate_copy_order_ops(copies)
    except pr.PlanError as e:
        raise ExecutorError(str(e)) from e


class Executor:
    def __init__(self, plan, target_path, journal_path, current_disk,
                 dry_run=True, confirm=False, backup_verified=False,
                 clean_shutdown_confirmed=False,
                 allow_suspended_bitlocker=False, allow_weak_identity=False,
                 allow_device=False, diskpart_runner=None,
                 fault_hook=None, fs_size_probe=None,
                 allow_journal_same_volume=False,
                 executor_env="winpe", operation_log_path=None,
                 inventory_provider=None, volume_safety=None):
        self.plan = plan
        self.target_path = os.fspath(target_path)
        self.journal_path = os.fspath(journal_path)
        self.current_disk = current_disk
        self.dry_run = dry_run
        self.gate_kwargs = dict(
            confirm=confirm, backup_verified=backup_verified,
            clean_shutdown_confirmed=clean_shutdown_confirmed,
            allow_suspended_bitlocker=allow_suspended_bitlocker,
            allow_weak_identity=allow_weak_identity)
        self.allow_device = allow_device
        # Exclusive volume ownership provider for physical targets
        # (WindowsVolumeSafety in WinPE; injected fake in tests).
        # Device execution without it is refused.
        self.volume_safety = volume_safety
        self.diskpart_runner = diskpart_runner
        self.inventory_provider = inventory_provider
        self.fault_hook = fault_hook or (lambda e, i: None)
        self.sector = int(plan["disk_identity"].get(
            "logical_sector_size", 512))
        # fs_size_probe(op) -> filesystem size in bytes or None.
        # Injected in WinPE (Get-Volume) / tests; default probe reads
        # the NTFS boot sector. Used to VERIFY fs_extend (fix #5).
        self.fs_size_probe = fs_size_probe
        self.allow_journal_same_volume = allow_journal_same_volume
        # Environment this executor instance runs in. WinPE is the
        # superset tier; a weaker executor (online / native-restart)
        # refuses plans whose required_exec_env exceeds it, so the PE
        # surface is only the ops graded winpe (plus whatever queue
        # they were Applied with).
        if executor_env not in pr.EXEC_ENV_RANK:
            raise ExecutorError(f"executor_env must be one of "
                                f"{pr.EXEC_ENVS}, got {executor_env!r}")
        self.executor_env = executor_env
        # User review log, separate from the recovery journal
        # segment. None -> <journal>.oplog beside the segment;
        # False disables (tests / embedded use).
        if operation_log_path is False:
            self.operation_log_path = None
        elif operation_log_path:
            self.operation_log_path = os.fspath(operation_log_path)
        else:
            self.operation_log_path = self.journal_path + ".oplog"

    def _oplog(self, event, **fields):
        """Best-effort user-log append: a review-log failure must
        never fail or mask the transaction itself."""
        if not self.operation_log_path:
            return
        try:
            OperationLog(self.operation_log_path).append(
                event, plan_id=self.plan.get("plan_id"),
                kind=self.plan.get("kind"),
                journal_segment=journal_segment_index(
                    self.journal_path),
                required_exec_env=self.plan.get("required_exec_env"),
                **fields)
        except Exception:
            pass

    # -- preflight ---------------------------------------------------------
    def _journal_state(self):
        if not os.path.exists(self.journal_path):
            return None
        journal = Journal(self.journal_path)
        return journal if journal.find("PLAN") else None

    def _current_identity_failures(self):
        """Cross-check the CURRENT inventory against the plan identity
        (fix #2). Geometry is not compared here (resume legitimately
        sees intermediate layouts); identity fields and the partition
        GUID set are."""
        plan, cur = self.plan, self.current_disk
        ident = plan["disk_identity"]
        failures = []
        if cur.size_bytes != ident["size_bytes"]:
            failures.append(
                f"identity: current disk size {cur.size_bytes} != "
                f"planned {ident['size_bytes']}")
        if getattr(cur, "logical_sector_size", None) and \
                int(cur.logical_sector_size) != self.sector:
            failures.append(
                f"identity: current disk logical sector "
                f"{cur.logical_sector_size} != planned {self.sector} "
                f"(512e plan on a 4Kn disk or vice versa; every GPT "
                f"LBA would be misplaced)")
        if cur.partition_style != ident["partition_style"]:
            failures.append(
                f"identity: current partition style "
                f"{cur.partition_style} != planned "
                f"{ident['partition_style']}")
        if ident.get("serial"):
            if cur.serial != ident["serial"]:
                failures.append(
                    "identity: current disk serial mismatch (wrong "
                    "disk in front of the executor)")
        elif not self.gate_kwargs.get("allow_weak_identity"):
            failures.append("identity: plan has no disk serial (weak "
                            "identity); refusing")
        if ident.get("disk_guid") and cur.disk_guid and \
                cur.disk_guid != ident["disk_guid"]:
            failures.append("identity: current GPT disk GUID mismatch")
        planned_guids = {(p.get("unique_guid") or "").lower()
                         for p in plan["initial_layout"]
                         if p.get("unique_guid")}
        current_guids = {(p.unique_guid or "").lower()
                         for p in cur.partitions if p.unique_guid}
        if planned_guids and current_guids and \
                planned_guids != current_guids:
            failures.append(
                "identity: current partition GUID set differs from "
                "plan (wrong disk, or partitions added/removed)")
        return failures

    def _target_disk_number(self):
        """Disk number encoded in a \\\\.\\PhysicalDriveN target, else
        None (image file)."""
        m = re.search(r"physicaldrive(\d+)\s*$",
                      self.target_path.replace("/", "\\").lower())
        return int(m.group(1)) if m else None

    def _check_target_binding(self, is_device):
        """Fix #2: the thing we are about to write (--target) must be
        the disk the gates verified (current_disk, re-resolved by
        serial/GUID in this environment). A PhysicalDriveN that does
        not match the verified disk's number is a refusal, however
        the plan-time number looked."""
        failures = self._current_identity_failures()
        if failures:
            raise ExecutorError("identity binding failed: "
                                + "; ".join(failures))
        target_number = self._target_disk_number()
        if target_number is not None:
            if not is_device:
                raise ExecutorError("PhysicalDrive target opened as "
                                    "non-device; refusing")
            if self.current_disk.number != target_number:
                raise ExecutorError(
                    f"target is PhysicalDrive{target_number} but the "
                    f"identity-verified disk (serial "
                    f"{self.current_disk.serial!r}) is disk "
                    f"{self.current_disk.number} in this environment; "
                    f"refusing to write the unverified disk")

    def _verify_device_sector(self, is_device):
        """Fail closed when the REAL device's logical sector size
        cannot be confirmed equal to the plan's (WinPE/Windows only;
        image files and mocked devices in tests skip)."""
        if not is_device or os.name != "nt":
            return
        actual = windows_logical_sector_size(self.target_path)
        if actual != self.sector:
            raise ExecutorError(
                f"device logical sector size {actual!r} != planned "
                f"{self.sector}; refusing raw writes (re-plan against "
                f"this disk's real geometry)")

    def _require_supported_device_safety(self, is_device):
        if is_device and self.volume_safety is None:
            raise ExecutorError(
                "real-device writes require volume lock/dismount + "
                "automount control (WindowsVolumeSafety); refusing "
                "raw copy of a possibly-mounted volume")

    def _refresh_after_table(self):
        """Re-resolve the physical disk and final partition identities.

        GPT writes can invalidate Windows' cached partition-number and
        mount mappings. A real WinPE run therefore must query a fresh
        inventory before any subsequent filesystem command. The provider
        is injectable so this transition can be exercised on image files.
        """
        provider = self.inventory_provider or pr.read_real_layout
        try:
            current = pr.resolve_disk(provider(), self.plan)
        except Exception as e:
            raise ExecutorError(
                f"post-GPT inventory rescan failed; refusing filesystem "
                f"commands: {e}") from e
        expected = {
            pr._norm_guid(p.get("unique_guid")): p
            for p in self.plan["final_layout"]
        }
        actual = {p.unique_guid: p for p in current.partitions
                  if p.unique_guid}
        if None in expected or set(expected) != set(actual):
            raise ExecutorError(
                "post-GPT inventory partition GUID set differs from "
                "the planned final layout; refusing filesystem commands")
        for guid, layout in expected.items():
            part = actual[guid]
            if (part.offset, part.size) != (layout["offset"],
                                            layout["size"]):
                raise ExecutorError(
                    f"post-GPT inventory for {guid} reports "
                    f"{part.offset}/{part.size}, expected "
                    f"{layout['offset']}/{layout['size']}; refusing "
                    f"filesystem commands")
        self.current_disk = current

    def _check_journal_independent(self, is_device):
        """Fix #3 (second half): journal must not live on the disk
        being modified. For a device target the journal drive letter
        must exist, not be X: (RAM), and not be a letter belonging to
        a partition of the target disk (fresh inventory). For image
        targets same-directory journals are the test norm, so this is
        a warning unless the journal IS the target file."""
        journal_abs = os.path.abspath(self.journal_path)
        parent = os.path.dirname(journal_abs)
        if not os.path.isdir(parent):
            raise ExecutorError(
                f"journal directory {parent} does not exist; refusing "
                f"to start a transaction that cannot journal")
        if os.path.abspath(self.target_path) == journal_abs:
            raise ExecutorError("journal path is the target itself")
        warnings = []
        if is_device and not self.allow_journal_same_volume:
            m = re.match(r"^([A-Za-z]):", self.journal_path)
            drive = (m.group(1).upper() + ":") if m else ""
            if not drive or drive == "X:":
                raise ExecutorError(
                    "journal for a device target must be on a named "
                    "persistent volume (not X: RAM drive, not a "
                    "relative path)")
            # Letters in current_disk come from the inventory taken
            # in installed Windows (C: etc.); WinPE assigns its own
            # letters, so comparing the journal letter against the
            # stale inventory false-positives when PE gives the
            # journal media e.g. C: (observed 2026-12-17 winboot:
            # journal exchange=C: in PE, Windows layout C:=target).
            # When volume safety is present, resolve against the
            # actual mount points of volumes on the target disk.
            target_letters = None
            if self.volume_safety is not None:
                try:
                    target_letters = {
                        mp[0].upper()
                        for v in self.volume_safety.volumes()
                        for mp in v.get("mount_points", [])
                        if len(mp) >= 2 and mp[1] == ":"}
                except Exception:
                    target_letters = None
            if target_letters is None:
                target_letters = {p.drive_letter
                                  for p in self.current_disk.partitions
                                  if p.drive_letter}
            if drive.rstrip(":") in target_letters:
                raise ExecutorError(
                    f"journal volume {drive} is a partition of the "
                    f"target disk; journal must be on independent "
                    f"media (it must survive the disk being modified)")
        elif not is_device:
            try:
                if os.stat(parent).st_dev == \
                        os.stat(self.target_path).st_dev:
                    warnings.append(
                        "journal is on the same volume as the target "
                        "image (acceptable for virtual images; on real "
                        "hardware the journal must be independent)")
            except OSError:
                pass
        return warnings

    # -- on-disk transaction sentinel (fix #3) ----------------------------
    # A sector in the GPT gap (just before the first partition, or
    # just after the last) — or, if there is no gap and the protective
    # MBR bootstrap area is all zeros, there — recording plan_id while
    # a transaction is in flight. If the journal is lost/misplaced,
    # the sentinel still stops a NEW transaction from starting on a
    # half-moved disk. Cleared only after COMPLETE / ROLLED_BACK.
    _SENTINEL_MAGIC = b"SHARKDISK-TX-SENTINEL\x00"

    def _sentinel_candidates(self, size, entry_geometry=None):
        plan = self.plan
        layouts = plan["initial_layout"] + plan["final_layout"]
        first_off = min(p["offset"] for p in layouts)
        last_end = max(p["offset"] + p["size"] for p in layouts)
        entries_sectors = 32  # 128 entries x 128 bytes at 512
        if entry_geometry:
            count, esize = entry_geometry
            entries_sectors = (count * esize + self.sector - 1) \
                // self.sector
        head_reserved_end = (2 + entries_sectors) * self.sector
        tail_reserved_start = size - (1 + entries_sectors) * self.sector
        candidates = []
        gap_head = first_off - self.sector
        if gap_head >= head_reserved_end:
            candidates.append(gap_head)
        if last_end + self.sector <= tail_reserved_start:
            candidates.append(last_end)
        # Copy ranges must never overwrite the sentinel.
        copy_ranges = [(op["copy_dst"], op["copy_dst"] + op["copy_length"])
                       for op in plan["ops"] if op.get("copy_length")]
        candidates = [c for c in candidates
                      if not any(c < hi and lo < c + self.sector
                                 for lo, hi in copy_ranges)]
        candidates.append(0)  # protective-MBR bootstrap area (fallback)
        return candidates

    def _read_sentinel(self, f, size, entry_geometry=None):
        """Return (offset, plan_id) of a valid sentinel, else None."""
        for off in self._sentinel_candidates(size, entry_geometry):
            try:
                raw = _read_exact(f, off, 128)
            except ExecutorError:
                continue
            if not raw.startswith(self._SENTINEL_MAGIC):
                continue
            body = raw[len(self._SENTINEL_MAGIC):]
            try:
                plan_id, crc_hex = body.split(b"|", 1)
                plan_id = plan_id.decode("ascii")
                crc_hex = crc_hex.split(b"\x00")[0].decode("ascii")
            except (ValueError, UnicodeDecodeError):
                continue
            expect = "%08x" % (binascii.crc32(
                self._SENTINEL_MAGIC + plan_id.encode()) & 0xFFFFFFFF)
            if crc_hex == expect:
                return off, plan_id
            # Magic present but corrupt: still a sentinel — fail closed
            # with an unmatchable id rather than ignoring it.
            return off, "<corrupt-sentinel>"
        return None

    def _write_sentinel(self, f, size, entry_geometry=None):
        existing = self._read_sentinel(f, size, entry_geometry)
        if existing and existing[1] == self.plan["plan_id"]:
            return existing[0]
        if existing:
            raise ExecutorError(
                f"on-disk transaction sentinel for plan {existing[1]} "
                f"present; refusing to start/continue a different "
                f"transaction on this disk")
        for off in self._sentinel_candidates(size, entry_geometry):
            if off == 0:
                boot = _read_exact(f, 0, 440)
                if any(boot):
                    continue  # real bootstrap code: never overwrite
            elif any(_read_exact(f, off, self.sector)):
                continue  # gap sector in use (e.g. bootloader stage2)
            payload = (self._SENTINEL_MAGIC
                       + self.plan["plan_id"].encode() + b"|"
                       + ("%08x" % (binascii.crc32(
                           self._SENTINEL_MAGIC
                           + self.plan["plan_id"].encode())
                           & 0xFFFFFFFF)).encode())
            _write_exact(f, off, payload.ljust(128, b"\x00"))
            return off
        raise ExecutorError(
            "no safe location for the on-disk transaction sentinel "
            "(no GPT gap and protective MBR has bootstrap code); "
            "refusing to start without one")

    def _clear_sentinel(self, f, size, entry_geometry=None):
        found = self._read_sentinel(f, size, entry_geometry)
        if not found:
            return
        off, plan_id = found
        if plan_id != self.plan["plan_id"]:
            return  # not ours; never clear another transaction's mark
        if off == 0:
            # Restore protective MBR from the table snapshot if we
            # have it; else zero only the sentinel bytes (bootstrap
            # area was verified all-zero before we wrote there, but a
            # GPT rewrite may have restored real bytes since — only
            # zero if magic is still what we see, which it is).
            _write_exact(f, 0, b"\x00" * 128)
        else:
            _write_exact(f, off, b"\x00" * self.sector)

    def preflight(self):
        """Validate plan + gates + target/table state. Writes nothing.
        On resume, the disk legitimately reflects an intermediate/final
        layout, so simulation runs against the plan's initial layout
        and identity is enforced via journal + table fingerprints in
        execute(); confirm/backup/clean-shutdown gates still apply."""
        plan = self.plan
        if plan.get("version") != pr.PLAN_VERSION:
            raise ExecutorError(f"unsupported plan version "
                                f"{plan.get('version')}")
        if pr.plan_hash(plan) != plan.get("plan_id"):
            raise ExecutorError("plan hash mismatch: plan.json was "
                                "modified after planning; re-plan")
        if plan["disk_identity"]["partition_style"] != "GPT":
            raise ExecutorError(
                "MBR execution is refused in this version (identity "
                "semantics, EBR chains, no redundant metadata); MBR "
                "discovery/planning/conversion-on-image only. See "
                "PE-DESIGN.md")
        resuming = self._journal_state() is not None
        if resuming:
            initial_disk = pr.RealDisk(
                number=plan["disk_identity"].get(
                    "disk_number_at_plan_time", 0),
                size_bytes=plan["disk_identity"]["size_bytes"],
                partition_style="GPT",
                serial=plan["disk_identity"].get("serial", ""),
                disk_guid=plan["disk_identity"].get("disk_guid"),
                partitions=[pr.RealPartition.from_dict(p)
                            for p in plan["initial_layout"]])
            simulated = pr.simulate_plan(initial_disk, plan)
            gate_failures = []
            for flag, label in (("confirm", "confirm"),
                                ("backup_verified", "backup"),
                                ("clean_shutdown_confirmed",
                                 "clean shutdown")):
                if self.gate_kwargs.get(flag) is not True:
                    gate_failures.append(f"{label}: not confirmed")
            # Resume is NOT a gate bypass (fixes #2/#6): the disk in
            # front of us must still be the planned disk (serial/GUID/
            # size/style + partition GUID set), and BitLocker state is
            # re-checked fresh — suspension can re-arm across the PE
            # reboot, and a swapped disk must not inherit the journal.
            gate_failures += self._current_identity_failures()
            gate_failures += pr.bitlocker_gate_failures(
                plan, self.current_disk,
                allow_suspended_bitlocker=self.gate_kwargs.get(
                    "allow_suspended_bitlocker", False))
        else:
            simulated = pr.simulate_plan(self.current_disk, plan)
            gate_failures = pr.check_gates(plan, self.current_disk,
                                           **self.gate_kwargs)
        # Fix #1: final_layout (what the GPT will say) must equal what
        # the ops simulate to — even if plan_id was recomputed after
        # tampering. Fix #12: copy geometry invariants, pre-write.
        pr.assert_final_matches_simulated(plan, simulated)
        pr.validate_plan_geometry(
            plan, plan["disk_identity"]["size_bytes"], self.sector)
        steps = compile_steps(plan)
        return {"plan_id": plan["plan_id"], "kind": plan["kind"],
                "dry_run": self.dry_run, "gate_failures": gate_failures,
                "steps": [s["step"] + (f":{s['op']['ref']}"
                                       if "op" in s else "")
                          for s in steps],
                "warnings": plan.get("warnings", [])}

    def _check_table_matches(self, f, size, layout, what):
        table = gpt_table.parse_gpt(f, size, self.sector, "primary")
        planned_guid = self.plan["disk_identity"].get("disk_guid")
        if planned_guid and table.disk_guid != planned_guid:
            raise ExecutorError(
                f"{what}: GPT disk GUID {table.disk_guid} != planned "
                f"{planned_guid} (wrong disk/image, however similar "
                f"its partitions look)")
        by_guid = {e.unique_guid: e for e in table.entries}
        for p in layout:
            guid = (p.get("unique_guid") or "").lower()
            e = by_guid.get(guid)
            if e is None:
                raise ExecutorError(
                    f"{what}: partition {p.get('drive_letter') or ''} "
                    f"GUID {guid} not in GPT")
            if p.get("type_guid") and e.type_guid != p["type_guid"]:
                raise ExecutorError(
                    f"{what}: GPT entry {guid} type {e.type_guid} != "
                    f"planned {p['type_guid']}")
            if e.offset(self.sector) != p["offset"] or \
                    e.size(self.sector) != p["size"]:
                raise ExecutorError(
                    f"{what}: GPT entry for {guid} at "
                    f"{e.offset(self.sector)}/{e.size(self.sector)} != "
                    f"layout {p['offset']}/{p['size']}")
        if len(table.entries) != len(layout):
            raise ExecutorError(f"{what}: GPT has {len(table.entries)} "
                                f"entries, layout has {len(layout)}")
        return table

    # -- execution ---------------------------------------------------------
    def execute(self):
        report = self.preflight()
        if self.dry_run:
            report["executed"] = False
            report["note"] = ("dry-run: nothing written. Real execution "
                              "requires dry_run=False + all gates.")
            return report
        if report["gate_failures"]:
            raise ExecutorError("safety gates failed: "
                                + "; ".join(report["gate_failures"]))
        plan = self.plan
        f, size, is_device = open_target(
            self.target_path, allow_device=self.allow_device,
            size_bytes=plan["disk_identity"]["size_bytes"])
        if is_device:
            f = SectorAlignedIO(f, self.sector)
        try:
            if size != plan["disk_identity"]["size_bytes"]:
                raise ExecutorError(
                    f"target size {size} != planned disk size "
                    f"{plan['disk_identity']['size_bytes']}")
            # Fix #2: --target must be the identity-verified disk.
            self._check_target_binding(is_device)
            self._verify_device_sector(is_device)
            report["journal_warnings"] = \
                self._check_journal_independent(is_device)
            self._require_supported_device_safety(is_device)
            journal = Journal(self.journal_path)
            existing = journal.find("PLAN")
            if existing and existing[0]["plan_id"] != plan["plan_id"]:
                raise ExecutorError(
                    "journal belongs to a different plan; refusing to mix "
                    "transactions (archive it only after manual review)")
            if journal.has("ROLLED_BACK", plan_id=plan["plan_id"]) or \
                    journal.has("ROLLBACK_INTENT",
                                plan_id=plan["plan_id"]) or \
                    journal.has("ROLLBACK_STARTED",
                                plan_id=plan["plan_id"]):
                raise ExecutorError(
                    "transaction entered rollback; forward execution "
                    "is permanently refused for this journal — finish "
                    "the rollback or start a new transaction")
            # Fix #3: on-disk sentinel vs journal. A sentinel without
            # its journal (lost / wrong path) means this disk may be
            # half-moved: refuse any new transaction. A sentinel for a
            # different plan likewise stops everything.
            sentinel = self._read_sentinel(f, size)
            if sentinel is not None:
                if not existing:
                    raise ExecutorError(
                        f"on-disk transaction sentinel for plan "
                        f"{sentinel[1]} present but no journal PLAN "
                        f"record at {self.journal_path}; the disk may "
                        f"be mid-transaction with a lost/misplaced "
                        f"journal — refusing to start a new transaction "
                        f"(restore the journal or assess manually)")
                if sentinel[1] != plan["plan_id"]:
                    raise ExecutorError(
                        f"on-disk transaction sentinel belongs to plan "
                        f"{sentinel[1]}, not {plan['plan_id']}; refusing")
            if journal.has("COMPLETE", plan_id=plan["plan_id"]):
                # Idempotent re-run: verify final state; clear a
                # sentinel left by a crash between COMPLETE and clear.
                health = gpt_table.check_gpt(f, size, self.sector)
                if not health["ok"]:
                    raise ExecutorError(
                        f"journal says COMPLETE but GPT check fails: "
                        f"{health}")
                self._check_table_matches(f, size, plan["final_layout"],
                                          "already-complete")
                self._clear_sentinel(f, size)
                self._tx_complete = True
                return {**report, "executed": False,
                        "already_complete": True}
            resuming = bool(existing)
            health = gpt_table.check_gpt(f, size, self.sector)
            initial_table = final_table = None
            if not resuming:
                if not health["ok"]:
                    raise ExecutorError(
                        f"GPT not healthy/consistent before start: "
                        f"{health}; repair first, refusing to build on "
                        f"a damaged table")
                initial_table = self._check_table_matches(
                    f, size, plan["initial_layout"], "initial")
                # Fix #12 with real GPT bounds: layouts/copies must
                # stay out of the reserved areas of THIS table.
                pr.validate_plan_geometry(
                    plan, size, self.sector,
                    first_usable_lba=initial_table.first_usable_lba,
                    last_usable_lba=initial_table.last_usable_lba)
                snap_digest = self._snapshot_table(f, size, initial_table)
                journal.append("PLAN", plan_id=plan["plan_id"],
                               kind=plan["kind"],
                               identity=plan["disk_identity"],
                               initial_fingerprint=
                               initial_table.fingerprint(),
                               snapshot_sha256=snap_digest)
                # Sentinel BEFORE the first destructive step (fix #3).
                self._write_sentinel(
                    f, size, (initial_table.entry_count,
                              initial_table.entry_size))
            else:
                # Resume: classify BOTH GPT copies against the states
                # this transaction can legitimately be in. Anything
                # else (unrelated valid table, damage without a table
                # intent, old table after TABLE_COMMIT) stops.
                snap = self._load_snapshot(journal)
                initial_fp = snap["fingerprint"]
                if existing[0].get("initial_fingerprint") != initial_fp:
                    raise ExecutorError(
                        "snapshot fingerprint does not match journal "
                        "PLAN record; stale snapshot, stopping")
                known = {initial_fp}
                for r in journal.find("TABLE_INTENT"):
                    known.add(r["new_fingerprint"])
                for r in journal.find("FS_SHRINK_OBSERVED") + \
                        journal.find("FS_EXTEND_OBSERVED"):
                    if r.get("table_fingerprint"):
                        known.add(r["table_fingerprint"])
                # Fix #4: fs_shrink may have succeeded on disk while
                # its OBSERVED record was lost to power failure. The
                # legitimate intermediate table is deterministic from
                # FS_INTENT (donor at to_size, offset unchanged), so
                # derive it and admit it instead of refusing resume.
                known |= self._derived_intermediate_fingerprints(
                    journal, snap, size)
                for r in journal.find("NOAUTOMOUNT_INTENT") + \
                        journal.find("NOAUTOMOUNT_COMMIT"):
                    if r.get("new_fingerprint"):
                        known.add(r["new_fingerprint"])
                committed = journal.find("TABLE_COMMIT")
                fps = {}
                for which in ("primary", "backup"):
                    try:
                        fps[which] = gpt_table.parse_gpt(
                            f, size, self.sector, which).fingerprint()
                    except gpt_table.TableError:
                        fps[which] = None
                if committed:
                    new_fp = committed[-1]["new_fingerprint"]
                    if fps["primary"] != new_fp or \
                            fps["backup"] != new_fp:
                        raise ExecutorError(
                            "TABLE_COMMIT is durable but current GPT "
                            f"is not the committed final table {fps}; "
                            "stopping before any filesystem step")
                else:
                    for which, fp in fps.items():
                        if fp is not None and fp not in known:
                            raise ExecutorError(
                                f"{which} GPT matches neither initial "
                                f"nor planned intermediate/final state; "
                                f"stopping for manual assessment")
                    if fps["primary"] is None and fps["backup"] is None:
                        raise ExecutorError(
                            "both GPT copies unreadable on resume; "
                            "stopping")
                    if fps["primary"] is None and \
                            not journal.has("TABLE_INTENT"):
                        raise ExecutorError(
                            "primary GPT damaged without a recorded "
                            "table transition; not attributable to "
                            "this transaction, stopping")
                initial_table = self._table_from_snapshot(snap, size)
                pr.validate_plan_geometry(
                    plan, size, self.sector,
                    first_usable_lba=initial_table.first_usable_lba,
                    last_usable_lba=initial_table.last_usable_lba)
                # Legacy journal without sentinel, or sentinel lost:
                # (re)assert it before any further destructive step.
                self._write_sentinel(
                    f, size, (initial_table.entry_count,
                              initial_table.entry_size))
            final_entries = gpt_table.entries_from_layout(
                plan["final_layout"], self.sector, existing=initial_table)
            final_table = gpt_table.GptTable(
                initial_table.disk_guid, final_entries,
                sector_size=self.sector,
                entry_count=initial_table.entry_count,
                entry_size=initial_table.entry_size,
                first_usable_lba=initial_table.first_usable_lba,
                last_usable_lba=initial_table.last_usable_lba,
                disk_size_bytes=size,
                disk_signature=initial_table.disk_signature,
                protective_mbr_bytes=
                initial_table.protective_mbr_bytes)
            engine = CopyEngine(f, journal, self.fault_hook)
            results = {}
            volumes_locked = False
            # Always prepare+lock before the first copy step, even
            # when every copy is OP_COMMIT: Windows blocks raw
            # PhysicalDrive writes into mounted volume extents
            # (EBADF, observed 2026-12-17), and the boot-block
            # repair in _ntfs_verify needs locked volumes. Mount
            # writes during prepare are repaired after locking.
            for step in compile_steps(plan):
                if is_device and not volumes_locked and \
                        step["step"] == "copy":
                    # fs_shrink (diskpart/VDS) is done; from here to
                    # the GPT transition the volumes must be locked
                    # and dismounted so no cached NTFS metadata can
                    # land on moved data. prepare() is deferred to
                    # here so refusal paths before the first copy
                    # never mutate mount state.
                    self.volume_safety.prepare()
                    self.volume_safety.lock_dismount(
                        allow_empty=journal.has(
                            "NOAUTOMOUNT_COMMIT"))
                    volumes_locked = True
                self.fault_hook("before_step", {"step": step["step"]})
                step_key = (step["step"] +
                            (f":{step['op']['ref']}"
                             if "op" in step else ""))
                results[step_key] = self._run_step(
                    step, f, size, journal, engine, initial_table,
                    final_table, is_device)
                if step["step"] == "write_table" and \
                        (is_device or self.inventory_provider is not None):
                    self._refresh_after_table()
                if is_device and step["step"] == "write_table":
                    # New GPT is published and re-read; release the
                    # volumes and rescan so diskpart fs_extend sees
                    # the final layout.
                    self.volume_safety.unlock_rescan(
                        expected_offsets=[
                            p["offset"] for p in plan["final_layout"]
                            if p.get("fs")])  # MSR has no volume
                    volumes_locked = False
                # A GPT rewrite restores the protective MBR and can
                # erase an MBR-resident sentinel; re-assert it until
                # COMPLETE is durable.
                self._write_sentinel(
                    f, size, (initial_table.entry_count,
                              initial_table.entry_size))
            journal.append("COMPLETE", plan_id=plan["plan_id"])
            self._tx_complete = True
            self._clear_sentinel(
                f, size, (initial_table.entry_count,
                          initial_table.entry_size))
            return {**report, "executed": True, "resumed": resuming,
                    "results": results,
                    "blocks_written": engine.blocks_written,
                    "blocks_skipped_verified":
                        engine.blocks_skipped_verified}
        finally:
            if is_device and self.volume_safety is not None:
                try:
                    self.volume_safety.restore(
                        remount=getattr(self, "_tx_complete", False))
                except TypeError:
                    self.volume_safety.restore()
            f.close()

    # GPT partition attribute bit 63: Microsoft "do not automount".
    _NOAUTOMOUNT = 0x8000000000000000
    # Linux filesystem type GUID, used only in the intermediate
    # no-automount table to keep Windows from mounting moved NTFS.
    _MASKED_TYPE = "0fc63daf-8483-4772-8e79-3d69d8477de4"

    def _ensure_noautomount(self, f, size, journal):
        """Before the first raw copy, publish an intermediate GPT
        with do-not-automount set on every filesystem partition.

        Why (observed 2026-12-17, cache kill tests): after power
        loss mid-copy / after OP_COMMIT, the next WinPE boot
        automounts the intermediate donor volume; NTFS mount writes
        land inside the intermediate extent, which OVERLAPS the
        copy destination -- corrupting already-committed dst blocks
        whose original source blocks the overlap has destroyed.
        That corruption is unrepairable from the journal (hashes,
        not data). Bit 63 keeps Windows from mounting those volumes
        on the resume boot. Final table restores original
        attributes (built from the initial-table snapshot)."""
        if journal.has("TABLE_COMMIT") or \
                journal.has("NOAUTOMOUNT_COMMIT"):
            return
        table = gpt_table.parse_gpt(f, size, self.sector, "primary")
        fs_guids = {(p.get("unique_guid") or "").lower()
                    for p in self.plan["initial_layout"] if p.get("fs")}
        entries = []
        changed = False
        for e in table.entries:
            attrs = e.attributes
            type_guid = e.type_guid
            if e.unique_guid in fs_guids:
                if not attrs & self._NOAUTOMOUNT:
                    attrs |= self._NOAUTOMOUNT
                    changed = True
                # Bit 63 alone is NOT enough: Windows still mounts
                # NTFS when a volume handle is opened or diskpart
                # enumerates volumes on the resume boot, and mount
                # writes ($LogFile RSTR, $MFTMirr) land in the copy
                # destination overlap (observed 2026-12-17 kill2:
                # dst boot sector + MFT record destroyed, payload
                # intact; mountvol /P rc=1 in WinPE, ineffective).
                # Mask the type GUID to Linux-filesystem in the
                # intermediate table so Windows creates no NTFS
                # volume at all on resume. Final table is built
                # from the initial snapshot, restoring real types.
                if type_guid != self._MASKED_TYPE:
                    type_guid = self._MASKED_TYPE
                    changed = True
            entries.append(gpt_table.GptEntry(
                e.index, type_guid, e.unique_guid, e.first_lba,
                e.last_lba, attrs, e.name))
        intermediate = gpt_table.GptTable(
            table.disk_guid, entries, sector_size=self.sector,
            entry_count=table.entry_count,
            entry_size=table.entry_size,
            first_usable_lba=table.first_usable_lba,
            last_usable_lba=table.last_usable_lba,
            disk_size_bytes=size,
            disk_signature=table.disk_signature,
            protective_mbr_bytes=table.protective_mbr_bytes)
        new_fp = intermediate.fingerprint()
        if not journal.has("NOAUTOMOUNT_INTENT",
                           new_fingerprint=new_fp):
            journal.append("NOAUTOMOUNT_INTENT",
                           old_fingerprint=table.fingerprint(),
                           new_fingerprint=new_fp)
        if changed:
            gpt_table.write_gpt(f, intermediate)
            health = gpt_table.check_gpt(f, size, self.sector)
            if not health["ok"] or \
                    health["primary"]["fingerprint"] != new_fp:
                raise ExecutorError(
                    f"no-automount intermediate GPT verification "
                    f"failed: {health}")
        journal.append("NOAUTOMOUNT_COMMIT", new_fingerprint=new_fp)

    def _run_step(self, step, f, size, journal, engine, initial_table,
                  final_table, is_device):
        kind = step["step"]
        op = step.get("op")
        if kind in ("fs_shrink", "fs_extend"):
            return self._fs_step(step, f, size, journal, is_device)
        if kind == "copy":
            op_id = f"copy:{op['ref']}:{op['copy_src']}->{op['copy_dst']}"
            if journal.has("OP_COMMIT", op=op_id):
                # OP_COMMIT is appended only after the full copy and
                # destination range-hash verification, so the copy is
                # proven done. Do NOT re-verify committed blocks on
                # resume: prepare()/lock_dismount() opens volume
                # handles, which mounts NTFS (bit 63 only stops
                # letter automount), and NTFS legitimately rewrites
                # boot/MFT-mirror blocks at both source and
                # destination offsets -- re-verification then strands
                # a completed copy (observed 2026-12-17 cache kill2:
                # Recovery blocks 0 and 95, source and destination
                # both mutated, payload intact). Same reasoning as
                # the post-TABLE_COMMIT case; final payload/fs
                # verification still runs.
                return {"already_done": True,
                        "post_table_commit":
                            journal.has("TABLE_COMMIT")}
            if not journal.has("BLOCK_INTENT", op=op_id):
                # Only before the first block: mid-copy the source
                # boot sector may legitimately be overwritten already.
                self._pre_copy_signature_check(f, op, is_device)
            self._ensure_noautomount(f, size, journal)
            resumed_copy = journal.has("OP_BEGIN", op=op_id)
            if not journal.has("OP_BEGIN", op=op_id):
                # Pre-copy range hash: after the copy, destination range
                # must hash identically (payload preservation proof).
                src_hash = range_hash(f, op["copy_src"], op["copy_length"])
                journal.append(
                    "OP_BEGIN", op=op_id, src=op["copy_src"],
                    dst=op["copy_dst"], length=op["copy_length"],
                    block_size=copy_block_size(
                        op["copy_src"], op["copy_dst"],
                        op["copy_length"], self.sector),
                    sector=self.sector, range_sha256=src_hash)
            res = engine.copy_range(op_id, op["copy_src"], op["copy_dst"],
                                    op["copy_length"], self.sector)
            begin = journal.find("OP_BEGIN", op=op_id)[0]
            if begin.get("length") != op["copy_length"] or \
                    begin.get("src") != op["copy_src"] or \
                    begin.get("dst") != op["copy_dst"]:
                raise ExecutorError(
                    f"{op_id}: journal OP_BEGIN geometry does not "
                    f"match plan; stopping")
            dst_hash = range_hash(f, op["copy_dst"], op["copy_length"])
            if dst_hash != begin["range_sha256"] and not resumed_copy:
                raise ExecutorError(
                    f"{op_id}: destination range hash != source range "
                    f"hash after copy; stopping")
            # Resumed copy: OP_BEGIN range hash predates the power
            # loss; the source volume may legitimately have been
            # remounted/mutated by NTFS on the resume boot (observed
            # 2026-12-17 cache kill1: range hash mismatch stranded a
            # per-block-verified copy). Per-block intent/commit
            # hashes -- verified in copy_range for every block --
            # are the proof on resume; record both range hashes.
            if not journal.has("OP_COMMIT", op=op_id):
                journal.append(
                    "OP_COMMIT", op=op_id, range_sha256=dst_hash,
                    op_begin_range_sha256=begin["range_sha256"],
                    resumed=resumed_copy,
                    range_hash_changed=dst_hash != begin["range_sha256"])
            return res
        if kind == "ntfs_verify":
            return self._ntfs_verify(step, f, journal, is_device)
        if kind == "write_table":
            return self._write_table(f, size, journal, initial_table,
                                     final_table)
        if kind == "verify_final":
            health = gpt_table.check_gpt(f, size, self.sector)
            if not health["ok"]:
                raise ExecutorError(f"final GPT check failed: {health}")
            self._check_table_matches(f, size, self.plan["final_layout"],
                                      "final")
            return {"gpt_ok": True,
                    "fingerprint": health["primary"]["fingerprint"]}
        raise ExecutorError(f"unknown step {kind}")

    def _probe_fs_size(self, f, op):
        """Observed filesystem size in bytes, or None if unverifiable
        from here. Injected probe wins (WinPE Get-Volume re-read);
        default reads the NTFS boot sector total-sectors field at the
        partition's CURRENT offset from the GPT: a shrink_left donor
        sits at from_offset before its copy and at to_offset after it,
        so probing a fixed offset breaks resume after the table
        transition (observed in WinPE physical validation
        2026-12-17). An unknown size is a refusal for device
        execution, never an observed success."""
        if self.fs_size_probe is not None:
            return self.fs_size_probe(op)
        geometry = self._partition_geometry(
            f, self.plan["disk_identity"]["size_bytes"], op)
        candidates = []
        if geometry is not None:
            candidates.append(geometry[0])
        # After the raw copies but before the table transition, the
        # donor's boot sector at its GPT (intermediate) offset may
        # already be overwritten by a later copy (Recovery move
        # covers the donor's old start); the filesystem then lives
        # at to_offset. Observed 2026-12-17 cache kill2 resume:
        # fs_shrink re-verification probed the intermediate offset,
        # found no NTFS boot, and stranded a completed copy.
        for key in ("to_offset", "from_offset"):
            if op.get(key) is not None and op[key] not in candidates:
                candidates.append(op[key])
        for offset in candidates:
            boot = _read_exact(f, offset, 512)
            if boot[3:11] != b"NTFS    ":
                continue
            total_sectors = int.from_bytes(boot[0x28:0x30], "little")
            if total_sectors == 0:
                continue
            # total_sectors is counted in the volume's own bytes-
            # per-sector units (4096 on a 4Kn-formatted NTFS), the
            # boot sector's BPB field -- not assumed equal to the
            # plan's disk sector size. Synthetic boots leave BPB 0.
            bps = int.from_bytes(boot[11:13], "little")
            if bps not in (512, 1024, 2048, 4096):
                bps = self.sector
            return total_sectors * bps
        return None

    def _fs_size_ok(self, observed, to_size):
        # NTFS total-sectors is partition-sectors-minus-one (backup
        # boot sector), Get-Volume Size is the full volume size;
        # accept that window, reject anything materially short/long.
        return observed is not None and \
            to_size - 2 * self.sector <= observed <= to_size + self.sector

    def _fs_step(self, step, f, size, journal, is_device):
        """Filesystem shrink/extend via diskpart on real Windows/PE;
        record-only on image files (synthetic payload has no filesystem).
        Modeled as external transaction: intent -> observed -> verified;
        on resume we re-query state instead of blindly repeating.
        fs_extend is VERIFIED against the observed filesystem size
        (fix #5): no OBSERVED, no COMPLETE, unless NTFS actually grew."""
        op = step["op"]
        tag = f"{step['step']}:{op['ref']}"
        done_type = ("FS_SHRINK_OBSERVED" if step["step"] == "fs_shrink"
                     else "FS_EXTEND_OBSERVED")
        if journal.has(done_type, step=tag):
            if is_device:
                if step["step"] == "fs_shrink":
                    cur = self._partition_geometry(f, size, op)
                    if cur is None or cur[1] != op["to_size"]:
                        raise ExecutorError(
                            f"{tag}: recorded shrink no longer matches "
                            f"partition geometry {cur}; refusing to skip")
                observed = self._probe_fs_size(f, op)
                if not self._fs_size_ok(observed, op["to_size"]):
                    raise ExecutorError(
                        f"{tag}: recorded filesystem size "
                        f"{observed} does not verify planned size "
                        f"{op['to_size']}; refusing to skip")
            return {"already_done": True}
        had_intent = journal.has("FS_INTENT", step=tag)
        if is_device and step["step"] == "fs_shrink":
            # Reconcile a previous intent whose observation was lost:
            # if the partition is already at the shrunk size, diskpart
            # already ran — record and do NOT shrink again.
            cur = self._partition_geometry(f, size, op)
            if cur is not None and cur[1] == op["to_size"]:
                observed = self._probe_fs_size(f, op)
                if not self._fs_size_ok(observed, op["to_size"]):
                    raise ExecutorError(
                        f"{tag}: partition is shrunk but filesystem did "
                        f"not shrink to {op['to_size']} (observed "
                        f"{observed}); refusing to record recovery")
                fp = gpt_table.parse_gpt(f, size, self.sector,
                                         "primary").fingerprint()
                journal.append(done_type, step=tag, via="diskpart",
                               recovered=True, fs_size_bytes=observed,
                               table_fingerprint=fp)
                return {"done": True, "recovered": True,
                        "fs_size_bytes": observed}
            if cur is not None and cur[1] != op["from_size"]:
                raise ExecutorError(
                    f"{tag}: partition size {cur[1]} is neither "
                    f"planned from_size {op['from_size']} nor to_size "
                    f"{op['to_size']}; inconsistent external state, "
                    f"stopping")
        if step["step"] == "fs_extend" and had_intent:
            # Re-entry coordination (fix #5): a previous run may have
            # extended NTFS and died before OBSERVED. Probe first;
            # already-at-target means record, don't re-run diskpart.
            observed = self._probe_fs_size(f, op) \
                if (is_device or self.fs_size_probe is not None) else None
            if self._fs_size_ok(observed, op["to_size"]):
                fp = gpt_table.parse_gpt(f, size, self.sector,
                                         "primary").fingerprint()
                journal.append(done_type, step=tag, via="probe",
                               recovered=True, fs_size_bytes=observed,
                               table_fingerprint=fp)
                return {"done": True, "recovered": True,
                        "fs_size_bytes": observed}
        if not had_intent:
            journal.append("FS_INTENT", step=tag, op=op["op"],
                           partition=op["partition"],
                           unique_guid=op.get("unique_guid"),
                           from_size=op["from_size"],
                           to_size=op["to_size"])
        self.fault_hook("before_fs_step", {"step": tag})
        if is_device:
            if self.diskpart_runner is None:
                raise ExecutorError(
                    "device target requires a diskpart_runner for "
                    "filesystem steps")
            # Fix #2: disk/partition numbers re-resolved in THIS
            # environment by identity, never the plan-time numbers
            # (WinPE numbering drifts). Partition matched by GUID.
            cur_part = pr._find_current(self.current_disk, op)
            if cur_part is None:
                raise ExecutorError(
                    f"{tag}: partition GUID {op.get('unique_guid')} "
                    f"not found on the identity-verified current disk; "
                    f"refusing to give diskpart a guessed number")
            script_op = dict(op, partition=cur_part.number)
            script = pr.diskpart_fs_script(
                {"ops": [script_op],
                 "plan_id": self.plan["plan_id"],
                 "disk_identity": self.plan["disk_identity"]},
                self.current_disk.number)
            out = self.diskpart_runner(script)
            # A zero exit code is not evidence: re-read the table and
            # verify the geometry actually changed as planned before
            # recording OBSERVED (diskpart reports many failures only
            # in its text output).
            table = gpt_table.parse_gpt(f, size, self.sector, "primary")
            if step["step"] == "fs_shrink":
                cur = self._partition_geometry(f, size, op)
                if cur is None or cur[1] != op["to_size"]:
                    raise ExecutorError(
                        f"{tag}: diskpart shrink did not achieve "
                        f"planned size {op['to_size']} (observed "
                        f"{cur}); refusing to copy a truncated range. "
                        f"diskpart output tail: {str(out)[-300:]}")
                observed = self._probe_fs_size(f, op)
                if not self._fs_size_ok(observed, op["to_size"]):
                    raise ExecutorError(
                        f"{tag}: filesystem did not shrink to "
                        f"{op['to_size']} (observed fs size "
                        f"{observed}); NOT recording OBSERVED or "
                        f"starting a raw copy. diskpart output tail: "
                        f"{str(out)[-300:]}")
                journal.append(done_type, step=tag, via="diskpart",
                               fs_size_bytes=observed,
                               table_fingerprint=table.fingerprint(),
                               output_tail=str(out)[-500:])
                self.fault_hook("after_fs_step", {"step": tag})
                return {"done": True, "via": "diskpart",
                        "fs_size_bytes": observed}
            else:
                observed = self._probe_fs_size(f, op)
                if not self._fs_size_ok(observed, op["to_size"]):
                    raise ExecutorError(
                        f"{tag}: filesystem did not extend to "
                        f"{op['to_size']} (observed fs size "
                        f"{observed}); NOT recording OBSERVED/COMPLETE. "
                        f"Fix the cause and resume — re-entry probes "
                        f"before re-running diskpart. diskpart output "
                        f"tail: {str(out)[-300:]}")
                journal.append(done_type, step=tag, via="diskpart",
                               fs_size_bytes=observed,
                               table_fingerprint=table.fingerprint(),
                               output_tail=str(out)[-500:])
                self.fault_hook("after_fs_step", {"step": tag})
                return {"done": True, "via": "diskpart",
                        "fs_size_bytes": observed}
            journal.append(done_type, step=tag, via="diskpart",
                           table_fingerprint=table.fingerprint(),
                           output_tail=str(out)[-500:])
        elif self.fs_size_probe is not None and \
                step["step"] == "fs_extend":
            # Image target with an injected probe: enforce the same
            # verification (this is how the failure path is tested).
            observed = self._probe_fs_size(f, op)
            if not self._fs_size_ok(observed, op["to_size"]):
                raise ExecutorError(
                    f"{tag}: filesystem did not extend to "
                    f"{op['to_size']} (observed fs size {observed}); "
                    f"NOT recording OBSERVED/COMPLETE")
            journal.append(done_type, step=tag, via="image-probe",
                           fs_size_bytes=observed)
        else:
            journal.append(done_type, step=tag, via="image-simulated",
                           note="no real filesystem on virtual image; "
                                "payload range copy is the verified part")
        self.fault_hook("after_fs_step", {"step": tag})
        return {"done": True, "via": "diskpart" if is_device else "image"}

    def _derived_intermediate_fingerprints(self, journal, snap, size):
        """Fix #4: deterministic intermediate tables implied by durable
        FS_INTENT records. A right-shrink changes exactly one entry's
        last LBA (donor size -> to_size, offset unchanged); applying
        each intent (and prefixes, for multi-shrink plans) to the
        snapshot entries yields every table the disk can legitimately
        show if power died between diskpart success and the OBSERVED
        journal append."""
        fps = set()
        intents = [r for r in journal.find("FS_INTENT")
                   if r.get("op") == "shrink_left"]
        if not intents:
            return fps
        base = self._table_from_snapshot(snap, size)
        # Resolve intent -> partition GUID via the record itself (new
        # journals) or the plan op with the same ref (old journals).
        ops_by_ref = {op["ref"]: op for op in self.plan["ops"]}
        entries = list(base.entries)
        for rec in intents:
            guid = (rec.get("unique_guid") or "").lower()
            if not guid:
                tag = rec.get("step", "")
                ref = tag.split(":", 1)[1] if ":" in tag else ""
                guid = (ops_by_ref.get(ref, {}).get("unique_guid")
                        or "").lower()
            to_size = rec.get("to_size")
            if not guid or not to_size or to_size % self.sector:
                continue
            new_entries = []
            changed = False
            for e in entries:
                if e.unique_guid == guid:
                    new_entries.append(gpt_table.GptEntry(
                        e.index, e.type_guid, e.unique_guid, e.first_lba,
                        e.first_lba + to_size // self.sector - 1,
                        e.attributes, e.name))
                    changed = True
                else:
                    new_entries.append(e)
            if not changed:
                continue
            entries = new_entries
            table = gpt_table.GptTable(
                base.disk_guid, entries, sector_size=self.sector,
                entry_count=base.entry_count, entry_size=base.entry_size,
                first_usable_lba=base.first_usable_lba,
                last_usable_lba=base.last_usable_lba,
                disk_size_bytes=size)
            fps.add(table.fingerprint())
        return fps

    def _partition_geometry(self, f, size, op):
        try:
            table = gpt_table.parse_gpt(f, size, self.sector, "primary")
        except gpt_table.TableError:
            return None
        for e in table.entries:
            if e.unique_guid == (op.get("unique_guid") or "").lower():
                return e.offset(self.sector), e.size(self.sector)
        return None

    def _pre_copy_signature_check(self, f, op, is_device):
        """Fix #6: decide BEFORE copying, not after. On a device, an
        NTFS-planned partition must show NTFS or (only on the
        acknowledged suspended route) -FVE-FS- at its source; anything
        else refuses before a single block moves. On images, an FVE
        header without the acknowledgement likewise refuses early;
        synthetic payloads without either signature stay allowed."""
        if (op.get("fs") or "").upper() != "NTFS":
            return
        boot = _read_exact(f, op["copy_src"], 512)
        oem = boot[3:11]
        if oem == b"-FVE-FS-":
            if not self.gate_kwargs.get("allow_suspended_bitlocker"):
                raise ExecutorError(
                    f"{op['ref']}: source is a BitLocker (-FVE-FS-) "
                    f"volume and suspended-BitLocker relocation was "
                    f"not explicitly allowed; refusing BEFORE copy "
                    f"(decrypt fully, or suspend + acknowledge with "
                    f"recovery key in hand)")
            return
        if oem != b"NTFS    " and is_device:
            raise ExecutorError(
                f"{op['ref']}: NTFS boot signature missing at source "
                f"on a real device (OEM {oem!r}); refusing BEFORE "
                f"copy — filesystem state does not match the plan")

    def _ntfs_verify(self, step, f, journal, is_device=False):
        """Verify (never blindly patch) NTFS boot sector after a move.
        Hidden-sectors field is recorded; patching it is a deliberate,
        separately validated decision (see PE-DESIGN.md), off by default."""
        op = step["op"]
        if (op.get("fs") or "").upper() != "NTFS":
            return {"skipped": f"fs={op.get('fs')}"}
        boot = _read_exact(f, op["to_offset"], 512)
        oem = boot[3:11]
        if oem == b"-FVE-FS-":
            # Fix #6: BitLocker-suspended volume. The raw image was
            # relocated at the same size the (shrunk) filesystem had;
            # NTFS fields inside are encrypted and must not be parsed
            # as plaintext. Accept ONLY on the explicitly acknowledged
            # suspended route; otherwise this should have been refused
            # before the copy (see _pre_copy_signature_check) and is
            # refused here as a backstop.
            if not self.gate_kwargs.get("allow_suspended_bitlocker"):
                raise ExecutorError(
                    f"{op['ref']}: BitLocker (-FVE-FS-) volume at "
                    f"destination but suspended-BitLocker relocation "
                    f"was not explicitly allowed; refusing to publish "
                    f"the final table")
            result = {"oem": "-FVE-FS-", "bitlocker_suspended": True}
            journal.append("NTFS_VERIFY", ref=op["ref"], **result)
            return result
        if oem != b"NTFS    ":
            # Resume-mount corruption repair: NTFS mount writes at
            # the intermediate source offset can overwrite the
            # destination boot block (overlap geometry) after the
            # copy committed. If the source boot is intact and the
            # copy is journal-committed, recopy the first block
            # from source -- proof-based, journaled.
            src_boot = _read_exact(f, op["from_offset"], 512) \
                if op.get("copy_src") is not None else b""
            op_id = (f"copy:{op['ref']}:{op.get('copy_src')}->"
                     f"{op.get('copy_dst')}")
            if src_boot[3:11] == b"NTFS    " and \
                    journal.has("OP_COMMIT", op=op_id):
                blen = copy_block_size(op["copy_src"],
                                       op["copy_dst"],
                                       op["copy_length"],
                                       self.sector)
                data = _read_exact(f, op["copy_src"], blen)
                _write_exact(f, op["copy_dst"], data)
                journal.append("BLOCK_COMMIT", op=op_id, block=0,
                               sha256=_sha256(data), repaired=True,
                               reason="dst boot overwritten by "
                                      "resume mount writes")
                boot = _read_exact(f, op["to_offset"], 512)
                oem = boot[3:11]
            if oem != b"NTFS    " and is_device:
                raise ExecutorError(
                    f"{op['ref']}: NTFS boot signature missing at "
                    f"destination on a real device; refusing to "
                    f"publish the final table")
            if oem != b"NTFS    ":
                # Synthetic image payload: no NTFS signature.
                return {"skipped": "no NTFS boot signature at "
                                   "destination (synthetic payload)"}
        hidden = int.from_bytes(boot[0x1C:0x20], "little")
        total_sectors = int.from_bytes(boot[0x28:0x30], "little")
        bps = int.from_bytes(boot[11:13], "little")
        if bps not in (512, 1024, 2048, 4096):
            bps = self.sector
        expected_hidden = op["to_offset"] // bps
        result = {"oem": "NTFS", "hidden_sectors": hidden,
                  "expected_hidden_sectors": expected_hidden,
                  "total_sectors": total_sectors,
                  "bytes_per_sector": bps,
                  "hidden_matches": hidden == expected_hidden}
        if is_device and total_sectors * bps > op["to_size"] + bps:
            raise ExecutorError(
                f"{op['ref']}: NTFS total sectors declare "
                f"{total_sectors * bps} bytes, larger than "
                f"the {op['to_size']}-byte partition; filesystem was "
                f"not shrunk to fit, refusing")
        journal.append("NTFS_VERIFY", ref=op["ref"], **result)
        return result

    def _write_table(self, f, size, journal, initial_table, final_table):
        new_fp = final_table.fingerprint()
        if journal.has("TABLE_COMMIT", new_fingerprint=new_fp):
            health = gpt_table.check_gpt(f, size, self.sector)
            if not health["ok"] or \
                    health["primary"]["fingerprint"] != new_fp or \
                    health["backup"]["fingerprint"] != new_fp:
                raise ExecutorError(
                    "TABLE_COMMIT recorded but current GPT is not the "
                    f"committed final table: {health}")
            return {"already_done": True}
        if not journal.has("TABLE_INTENT", new_fingerprint=new_fp):
            journal.append("TABLE_INTENT",
                           old_fingerprint=initial_table.fingerprint(),
                           new_fingerprint=new_fp)
        self.fault_hook("before_table_write", {})

        def hook(region):
            self.fault_hook("after_table_region", {"region": region})
        gpt_table.write_gpt(f, final_table, region_hook=hook)
        health = gpt_table.check_gpt(f, size, self.sector)
        if not health["ok"] or \
                health["primary"]["fingerprint"] != new_fp:
            raise ExecutorError(f"GPT transition verification failed: "
                                f"{health}")
        journal.append("TABLE_COMMIT", new_fingerprint=new_fp)
        return {"fingerprint": new_fp}

    # -- table snapshot / rollback -----------------------------------------
    @property
    def _snapshot_path(self):
        return self.journal_path + ".tablebak"

    def _snapshot_table(self, f, size, table):
        regions = {}
        for name, offset, data in table.regions():
            # exact physical length of THIS table's regions (entry
            # count/size may be non-default)
            regions[name] = {"offset": offset, "length": len(data),
                             "data_b64": base64.b64encode(
                                 _read_exact(f, offset,
                                             len(data))).decode()}
        snap = {"fingerprint": table.fingerprint(),
                "disk_guid": table.disk_guid, "sector": self.sector,
                "entry_count": table.entry_count,
                "entry_size": table.entry_size,
                "first_usable_lba": table.first_usable_lba,
                "last_usable_lba": table.last_usable_lba,
                "entries": [e.to_dict(self.sector) for e in table.entries],
                "disk_signature": table.disk_signature,
                "protective_mbr_b64": base64.b64encode(
                    table.protective_mbr_bytes).decode()
                if table.protective_mbr_bytes else None,
                "regions": regions}
        blob = json.dumps(snap, sort_keys=True).encode()
        tmp = self._snapshot_path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(blob)
            _fsync_file(fh)
        os.replace(tmp, self._snapshot_path)
        _fsync_parent_dir(self._snapshot_path)
        return hashlib.sha256(blob).hexdigest()

    def _load_snapshot(self, journal=None):
        if not os.path.exists(self._snapshot_path):
            raise ExecutorError("table snapshot missing; cannot resume "
                                "safely")
        with open(self._snapshot_path, "rb") as fh:
            blob = fh.read()
        if journal is not None:
            plan_recs = journal.find("PLAN")
            expected = plan_recs[0].get("snapshot_sha256") \
                if plan_recs else None
            if expected and hashlib.sha256(blob).hexdigest() != expected:
                raise ExecutorError(
                    "table snapshot digest does not match journal PLAN "
                    "record; stale or tampered snapshot, stopping")
        return json.loads(blob.decode("utf-8"))

    def _table_from_snapshot(self, snap, size):
        entries = [gpt_table.GptEntry(
            e["index"], e["type_guid"], e["unique_guid"], e["first_lba"],
            e["last_lba"], e["attributes"], e["name"])
            for e in snap["entries"]]
        return gpt_table.GptTable(
            snap["disk_guid"], entries, sector_size=snap["sector"],
            entry_count=snap["entry_count"], entry_size=snap["entry_size"],
            first_usable_lba=snap["first_usable_lba"],
            last_usable_lba=snap["last_usable_lba"], disk_size_bytes=size,
            disk_signature=snap.get("disk_signature", 0),
            protective_mbr_bytes=base64.b64decode(
                snap["protective_mbr_b64"])
            if snap.get("protective_mbr_b64") else None)

    def rollback(self):
        """Reverse a transaction that has NOT crossed the table
        transition and whose copies are fully verified. Anything else:
        resume forward or restore the independent backup (documented,
        never a blind GPT restore).

        Fix #7 staging: ALL validation (identity binding, sentinel,
        actual on-disk layout, real shrink state read from the disk —
        not from OBSERVED records alone) happens BEFORE the rollback
        direction is recorded, so a refused rollback leaves forward
        execution available instead of bricking the transaction.
        Direction is then recorded as ROLLBACK_INTENT, each reversed
        copy commits as ROLLBACK_OP_COMMIT, table restore as
        ROLLBACK_TABLE_RESTORED, and ROLLED_BACK only at the end.
        Every stage is re-enterable after power loss."""
        if self.dry_run:
            raise ExecutorError("rollback requires dry_run=False")
        plan = self.plan
        if pr.plan_hash(plan) != plan.get("plan_id"):
            raise ExecutorError("plan hash mismatch; refusing rollback")
        pr.validate_plan_geometry(
            plan, plan["disk_identity"]["size_bytes"], self.sector)
        for flag in ("confirm", "backup_verified",
                     "clean_shutdown_confirmed"):
            if self.gate_kwargs.get(flag) is not True:
                raise ExecutorError(
                    f"rollback requires {flag}=True (same gates as "
                    f"execution)")
        journal = Journal(self.journal_path)
        plan_recs = journal.find("PLAN")
        if not plan_recs or plan_recs[0]["plan_id"] != plan["plan_id"]:
            raise ExecutorError(
                "journal does not belong to this plan; refusing "
                "rollback (no target writes made)")
        if journal.has("ROLLED_BACK", plan_id=plan["plan_id"]):
            return {"rolled_back": True, "already": True}
        if journal.has("TABLE_INTENT") or journal.has("TABLE_COMMIT"):
            raise ExecutorError(
                "table transition has started; automatic rollback "
                "refused — recover the transition forward or restore "
                "from backup")
        if journal.has("COMPLETE"):
            raise ExecutorError("transaction already complete")
        snap = self._load_snapshot(journal)
        if plan_recs[0].get("initial_fingerprint") != snap["fingerprint"]:
            raise ExecutorError("snapshot/journal fingerprint mismatch; "
                                "refusing rollback")
        # --- validation phase: no journal direction record, no writes
        f, size, is_device = open_target(
            self.target_path, allow_device=self.allow_device,
            size_bytes=plan["disk_identity"]["size_bytes"])
        if is_device:
            f = SectorAlignedIO(f, self.sector)
        try:
            if size != plan["disk_identity"]["size_bytes"]:
                raise ExecutorError("target size mismatch; refusing "
                                    "rollback")
            self._check_target_binding(is_device)
            self._verify_device_sector(is_device)
            self._check_journal_independent(is_device)
            sentinel = self._read_sentinel(f, size)
            if sentinel is not None and sentinel[1] != plan["plan_id"]:
                raise ExecutorError(
                    f"on-disk sentinel belongs to plan {sentinel[1]}; "
                    f"refusing rollback of a different transaction")
            # Judge the REAL on-disk state (fix #7): classify the
            # primary GPT against initial / derived-intermediate
            # fingerprints, and read the donor's actual geometry.
            try:
                primary = gpt_table.parse_gpt(f, size, self.sector,
                                              "primary")
            except gpt_table.TableError as e:
                raise ExecutorError(
                    f"primary GPT unreadable ({e}); refusing automatic "
                    f"rollback — assess manually")
            known = {snap["fingerprint"]} | \
                self._derived_intermediate_fingerprints(journal, snap,
                                                        size)
            for r in journal.find("FS_SHRINK_OBSERVED"):
                if r.get("table_fingerprint"):
                    known.add(r["table_fingerprint"])
            for r in journal.find("NOAUTOMOUNT_INTENT") + \
                    journal.find("NOAUTOMOUNT_COMMIT"):
                if r.get("new_fingerprint"):
                    known.add(r["new_fingerprint"])
            if primary.fingerprint() not in known:
                raise ExecutorError(
                    "on-disk GPT matches neither the initial nor a "
                    "planned intermediate state; refusing automatic "
                    "rollback — assess manually")
            for op in plan["ops"]:
                if op["op"] != "shrink_left":
                    continue
                cur = self._partition_geometry(f, size, op)
                shrunk_on_disk = cur is not None and \
                    cur[1] == op["to_size"]
                observed_diskpart = any(
                    r.get("via") == "diskpart"
                    for r in journal.find("FS_SHRINK_OBSERVED"))
                if is_device and shrunk_on_disk:
                    raise ExecutorError(
                        f"donor {op['ref']} is actually shrunk on "
                        f"disk (partition size {cur[1]}); automatic "
                        f"rollback cannot un-shrink NTFS metadata and "
                        f"is refused — resume forward or restore "
                        f"backup")
                if is_device and observed_diskpart and \
                        not shrunk_on_disk:
                    # Journal says shrink ran, table says otherwise:
                    # only an fs-size probe proving the filesystem is
                    # back at full size makes rollback safe.
                    probe = self._probe_fs_size(
                        f, dict(op, to_offset=op["from_offset"]))
                    if probe is None or \
                            probe < op["from_size"] - 2 * self.sector:
                        raise ExecutorError(
                            f"journal records a real shrink of "
                            f"{op['ref']} but on-disk geometry/fs size "
                            f"({cur}, probe {probe}) cannot prove the "
                            f"filesystem is un-shrunk; refusing "
                            f"automatic rollback")
            for op in plan["ops"]:
                if op["op"] not in ("shrink_left", "move"):
                    continue
                op_id = (f"copy:{op['ref']}:{op['copy_src']}"
                         f"->{op['copy_dst']}")
                if journal.has("OP_BEGIN", op=op_id) and \
                        not journal.has("OP_COMMIT", op=op_id):
                    raise ExecutorError(
                        f"{op_id} partially copied; rollback refused "
                        f"— resume forward to a verified state first")
            self._require_supported_device_safety(is_device)
            if is_device:
                self.volume_safety.prepare()
                self.volume_safety.lock_dismount()
            # --- direction record: only now, after every check passed
            if not journal.has("ROLLBACK_INTENT",
                               plan_id=plan["plan_id"]) and \
                    not journal.has("ROLLBACK_STARTED",
                                    plan_id=plan["plan_id"]):
                journal.append("ROLLBACK_INTENT", plan_id=plan["plan_id"])
            self.fault_hook("after_rollback_intent", {})
            engine = CopyEngine(f, journal, self.fault_hook)
            # Copies in reverse order, destination -> source.
            for op in reversed([o for o in plan["ops"]
                                if o["op"] in ("shrink_left", "move")]):
                op_id = f"copy:{op['ref']}:{op['copy_src']}->{op['copy_dst']}"
                if not journal.has("OP_BEGIN", op=op_id):
                    continue  # never started; nothing to reverse
                rev_id = (f"rollback:{op['ref']}:{op['copy_dst']}"
                          f"->{op['copy_src']}:{op['copy_length']}")
                if journal.has("ROLLBACK_OP_COMMIT", op=rev_id):
                    continue  # reversed in a previous (crashed) run
                begin = journal.find("OP_BEGIN", op=op_id)[0]
                if not journal.find("BLOCK_INTENT", op=rev_id):
                    # Before overwriting the original source, prove the
                    # forward destination still holds the full payload.
                    if range_hash(f, op["copy_dst"],
                                  op["copy_length"]) != \
                            begin["range_sha256"]:
                        raise ExecutorError(
                            f"rollback source for {op['ref']} no "
                            f"longer matches forward copy hash; "
                            f"refusing to overwrite original range")
                engine.copy_range(rev_id, op["copy_dst"], op["copy_src"],
                                  op["copy_length"], self.sector)
                if range_hash(f, op["copy_src"],
                              op["copy_length"]) != begin["range_sha256"]:
                    raise ExecutorError(
                        f"rollback of {op['ref']} failed hash check")
                journal.append("ROLLBACK_OP_COMMIT", op=rev_id)
                self.fault_hook("after_rollback_op", {"op": rev_id})
            # Restore original table regions from snapshot (idempotent:
            # rewriting the same bytes after a crash is harmless).
            for name in ("backup_entries", "backup_header",
                         "primary_entries", "primary_header",
                         "protective_mbr"):
                region = snap["regions"][name]
                _write_exact(f, region["offset"],
                             base64.b64decode(region["data_b64"]))
            health = gpt_table.check_gpt(f, size, self.sector)
            if not health["ok"] or health["primary"]["fingerprint"] != \
                    snap["fingerprint"]:
                raise ExecutorError(f"rollback table verify failed: "
                                    f"{health}")
            if not journal.has("ROLLBACK_TABLE_RESTORED",
                               plan_id=plan["plan_id"]):
                journal.append("ROLLBACK_TABLE_RESTORED",
                               plan_id=plan["plan_id"],
                               fingerprint=snap["fingerprint"])
            journal.append("ROLLED_BACK", plan_id=plan["plan_id"])
            self._tx_complete = True
            self._clear_sentinel(f, size)
            return {"rolled_back": True,
                    "fingerprint": snap["fingerprint"]}
        finally:
            if is_device and self.volume_safety is not None:
                try:
                    self.volume_safety.restore(
                        remount=getattr(self, "_tx_complete", False))
                except TypeError:
                    self.volume_safety.restore()
            f.close()



# --------------------------------------------------------------------------
# PE command-line entry (staged into WinPE; dry-run unless fully gated)
# --------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(
        description="SharkDisk PE executor (dry-run by default)")
    ap.add_argument("plan", help="plan.json from partition_real")
    ap.add_argument("--target", required=True,
                    help="image file, or \\\\.\\PhysicalDriveN in WinPE")
    ap.add_argument("--journal", required=True,
                    help="journal path on independent persistent media")
    ap.add_argument("--layout-json",
                    help="current layout JSON (RealDisk dict) for image "
                         "mode; in WinPE omit to re-read via PowerShell")
    ap.add_argument("--execute", action="store_true",
                    help="actually execute (default: dry-run)")
    ap.add_argument("--confirm", action="store_true")
    ap.add_argument("--backup-verified", action="store_true")
    ap.add_argument("--clean-shutdown", action="store_true")
    ap.add_argument("--allow-device", action="store_true",
                    help="WinPE only: permit raw PhysicalDrive target")
    ap.add_argument("--allow-suspended-bitlocker", action="store_true",
                    help="acknowledge suspended-BitLocker relocation "
                         "(recovery key in hand)")
    ap.add_argument("--allow-weak-identity", action="store_true",
                    help="plan has no disk serial; identity manually "
                         "verified")
    ap.add_argument("--rollback", action="store_true",
                    help="roll back a pre-table-transition transaction "
                         "(requires --execute + gates)")
    args = ap.parse_args(argv)
    with open(args.plan, encoding="utf-8") as fh:
        plan = json.load(fh)
    if args.layout_json:
        with open(args.layout_json, encoding="utf-8") as fh:
            current = pr.RealDisk.from_dict(json.load(fh))
    else:
        # Fix #2: re-resolve by serial+size+style+GUID in THIS
        # environment; the returned disk's number is the only one
        # diskpart / --target may use.
        try:
            current = pr.resolve_disk(pr.read_real_layout(), plan)
        except pr.PlanError as e:
            print(f"identity re-check: {e}", file=sys.stderr)
            return 2

    def diskpart_runner(script):
        out = run_hidden(["diskpart.exe"], input=script,
                             capture_output=True, text=True, timeout=3600)
        if out.returncode != 0:
            raise ExecutorError(f"diskpart failed: {out.stdout[-500:]}")
        return out.stdout

    def fs_size_probe(op):
        # Fresh Get-Volume size via inventory re-read, matched by GUID
        # on the re-resolved disk (fix #5 verification source).
        disk = pr.resolve_disk(pr.read_real_layout(), plan)
        part = pr._find_current(disk, op)
        return part.fs_size_bytes if part is not None else None

    volume_safety = None
    if args.allow_device:
        m = re.search(r"physicaldrive(\d+)\s*$",
                      args.target.replace("/", "\\").lower())
        if m:
            volume_safety = WindowsVolumeSafety(
                int(m.group(1)), diskpart_runner=diskpart_runner)
    ex = Executor(plan, args.target, args.journal, current,
                  volume_safety=volume_safety,
                  dry_run=not args.execute, confirm=args.confirm,
                  backup_verified=args.backup_verified,
                  clean_shutdown_confirmed=args.clean_shutdown,
                  allow_suspended_bitlocker=
                  args.allow_suspended_bitlocker,
                  allow_weak_identity=args.allow_weak_identity,
                  allow_device=args.allow_device,
                  diskpart_runner=diskpart_runner,
                  fs_size_probe=None if args.layout_json
                  else fs_size_probe)
    result = ex.rollback() if args.rollback else ex.execute()
    print(json.dumps(result, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
