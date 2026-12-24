"""GPT / MBR partition-table parsing and writing on a seekable file object.

Used by pe_executor (table transition), aomei_features (check/repair,
MBR<->GPT conversion, partition recovery). Works on virtual image files in
tests; the same code is what would run in WinPE against a raw disk handle
opened by the executor's gated device path.

GPT rules implemented (UEFI spec):
- Protective MBR at LBA0 (one 0xEE entry), primary header LBA1, entry
  array after it, backup entry array + backup header at the end.
- Header CRC32 covers HeaderSize bytes with the CRC field zeroed;
  entry-array CRC32 covers entry_count * entry_size bytes.
- Partition first/last LBA are INCLUSIVE; planner byte ranges are
  half-open, so last_lba = end_bytes // sector - 1 (exact division only).
- A relocation changes ONLY first/last LBA of the affected entries:
  unique GUID, type GUID, attributes, name, entry index are preserved
  byte-for-byte (delete+recreate via diskpart would lose them).

Stdlib only. Author: FX1921, GPL-3.0 + non-commercial term.
"""
import binascii
import hashlib
import struct
import uuid

GPT_SIGNATURE = b"EFI PART"
HEADER_SIZE = 92
ENTRY_SIZE = 128
ENTRY_COUNT = 128
# Sanity caps for header-declared geometry (fix #11): a hostile/corrupt
# header must never drive a giant allocation or a struct.error escape.
# UEFI: entry size is a multiple of 8 and at least 128; real-world entry
# counts are 128 (Windows) and entry sizes 128. Caps are generous.
MAX_ENTRY_COUNT = 8192
MAX_ENTRY_SIZE = 4096
MAX_ENTRY_ARRAY_BYTES = 16 * 1024 * 1024
ZERO_GUID = "00000000-0000-0000-0000-000000000000"


class TableError(ValueError):
    pass


def _guid_to_bytes(g):
    return uuid.UUID(str(g).strip("{}")).bytes_le


def _guid_from_bytes(b):
    return str(uuid.UUID(bytes_le=b))


def crc32(data):
    return binascii.crc32(data) & 0xFFFFFFFF


class GptEntry:
    __slots__ = ("index", "type_guid", "unique_guid", "first_lba",
                 "last_lba", "attributes", "name")

    def __init__(self, index, type_guid, unique_guid, first_lba, last_lba,
                 attributes=0, name=""):
        self.index = index
        self.type_guid = str(type_guid).strip("{}").lower()
        self.unique_guid = str(unique_guid).strip("{}").lower()
        self.first_lba = int(first_lba)
        self.last_lba = int(last_lba)
        self.attributes = int(attributes)
        self.name = name

    def offset(self, sector):
        return self.first_lba * sector

    def size(self, sector):
        return (self.last_lba - self.first_lba + 1) * sector

    def to_bytes(self):
        name_utf16 = self.name.encode("utf-16-le")[:72]
        name_utf16 = name_utf16.ljust(72, b"\x00")
        return struct.pack(
            "<16s16sQQQ72s",
            _guid_to_bytes(self.type_guid), _guid_to_bytes(self.unique_guid),
            self.first_lba, self.last_lba, self.attributes, name_utf16)

    @classmethod
    def from_bytes(cls, index, raw):
        if len(raw) < 128:
            raise TableError(
                f"entry {index}: {len(raw)} bytes, need at least 128")
        try:
            type_b, uniq_b, first, last, attrs, name_b = struct.unpack(
                "<16s16sQQQ72s", raw[:128])
        except struct.error as e:
            raise TableError(f"entry {index}: unpack failed: {e}")
        if type_b == b"\x00" * 16:
            return None
        name = name_b.decode("utf-16-le", "replace").rstrip("\x00")
        return cls(index, _guid_from_bytes(type_b),
                   _guid_from_bytes(uniq_b), first, last, attrs, name)

    def to_dict(self, sector=512):
        return {"index": self.index, "type_guid": self.type_guid,
                "unique_guid": self.unique_guid,
                "first_lba": self.first_lba, "last_lba": self.last_lba,
                "attributes": self.attributes, "name": self.name,
                "offset": self.offset(sector), "size": self.size(sector)}


def validate_entry_geometry(entry_count, entry_size, disk_size_bytes=None,
                            sector=512):
    """Reject implausible header-declared entry geometry BEFORE any
    allocation/read sized by it (fix #11). Raises TableError."""
    if isinstance(entry_count, bool) or not isinstance(entry_count, int) \
            or not (1 <= entry_count <= MAX_ENTRY_COUNT):
        raise TableError(f"implausible GPT entry_count {entry_count!r} "
                         f"(allowed 1..{MAX_ENTRY_COUNT})")
    if isinstance(entry_size, bool) or not isinstance(entry_size, int) \
            or entry_size < ENTRY_SIZE or entry_size > MAX_ENTRY_SIZE \
            or entry_size % 8:
        raise TableError(f"implausible GPT entry_size {entry_size!r} "
                         f"(UEFI: multiple of 8, {ENTRY_SIZE}.."
                         f"{MAX_ENTRY_SIZE})")
    array_len = entry_count * entry_size
    if array_len > MAX_ENTRY_ARRAY_BYTES:
        raise TableError(f"GPT entry array {array_len} bytes exceeds cap "
                         f"{MAX_ENTRY_ARRAY_BYTES}")
    if disk_size_bytes is not None and array_len > disk_size_bytes:
        raise TableError(f"GPT entry array {array_len} bytes larger than "
                         f"disk {disk_size_bytes}")
    return array_len


def validate_entries(entries, entry_count=None, first_usable=None,
                     last_usable=None, what="GPT"):
    """Structural entry checks (fix #11): index range/uniqueness,
    non-zero unique GUIDs, no duplicate unique GUIDs, no overlapping
    LBA ranges, ranges inside usable bounds when known."""
    seen_guid, seen_index = {}, set()
    for e in entries:
        if e.index < 0 or (entry_count is not None
                           and e.index >= entry_count):
            raise TableError(f"{what}: entry index {e.index} outside "
                             f"0..{(entry_count or 0) - 1}")
        if e.index in seen_index:
            raise TableError(f"{what}: duplicate entry index {e.index}")
        seen_index.add(e.index)
        if e.unique_guid == ZERO_GUID:
            raise TableError(f"{what}: entry {e.index} has zero unique "
                             f"GUID (identity would be ambiguous)")
        if e.unique_guid in seen_guid:
            raise TableError(
                f"{what}: duplicate unique GUID {e.unique_guid} "
                f"(entries {seen_guid[e.unique_guid]} and {e.index})")
        seen_guid[e.unique_guid] = e.index
        if e.first_lba > e.last_lba:
            raise TableError(f"{what}: entry {e.index} first_lba "
                             f"{e.first_lba} > last_lba {e.last_lba}")
        if first_usable is not None and e.first_lba < first_usable:
            raise TableError(f"{what}: entry {e.index} starts at LBA "
                             f"{e.first_lba} before first usable "
                             f"{first_usable} (GPT reserved area)")
        if last_usable is not None and e.last_lba > last_usable:
            raise TableError(f"{what}: entry {e.index} ends at LBA "
                             f"{e.last_lba} after last usable "
                             f"{last_usable} (GPT reserved area)")
    prev = None
    for e in sorted(entries, key=lambda x: x.first_lba):
        if prev is not None and e.first_lba <= prev.last_lba:
            raise TableError(
                f"{what}: entries {prev.index} [{prev.first_lba},"
                f"{prev.last_lba}] and {e.index} [{e.first_lba},"
                f"{e.last_lba}] overlap")
        prev = e
    return True


class GptTable:
    def __init__(self, disk_guid, entries, sector_size=512,
                 entry_count=ENTRY_COUNT, entry_size=ENTRY_SIZE,
                 first_usable_lba=None, last_usable_lba=None,
                 disk_size_bytes=None, disk_signature=0,
                 protective_mbr_bytes=None):
        self.disk_guid = str(disk_guid).strip("{}").lower()
        self.entries = list(entries)
        self.sector_size = int(sector_size)
        if self.sector_size not in (512, 1024, 2048, 4096):
            raise TableError(f"implausible sector size {sector_size!r}")
        self.entry_count = int(entry_count)
        self.entry_size = int(entry_size)
        validate_entry_geometry(self.entry_count, self.entry_size,
                                disk_size_bytes, self.sector_size)
        validate_entries(self.entries, self.entry_count,
                         first_usable_lba, last_usable_lba)
        self.disk_size_bytes = disk_size_bytes
        # Protective-MBR disk signature: preserved across rewrites
        # (Windows boot configs can reference it); never zeroed blindly.
        self.disk_signature = int(disk_signature or 0)
        # Original LBA0 preserved byte-for-byte across rewrites when
        # known (bootstrap code / signature / reserved bytes).
        self.protective_mbr_bytes = protective_mbr_bytes
        total_lbas = (disk_size_bytes // self.sector_size
                      if disk_size_bytes else None)
        entries_sectors = (self.entry_count * self.entry_size
                           + self.sector_size - 1) // self.sector_size
        self.first_usable_lba = first_usable_lba or (2 + entries_sectors)
        self.last_usable_lba = last_usable_lba or (
            total_lbas - 2 - entries_sectors if total_lbas else None)

    # -- serialization -----------------------------------------------------
    def entry_array_bytes(self):
        slots = [b"\x00" * self.entry_size] * self.entry_count
        for e in self.entries:
            raw = e.to_bytes()
            if self.entry_size > len(raw):
                raw = raw.ljust(self.entry_size, b"\x00")
            slots[e.index] = raw[:self.entry_size]
        return b"".join(slots)

    def _header_bytes(self, my_lba, alt_lba, entries_lba, entries_crc):
        hdr = struct.pack(
            "<8sIIIIQQQQ16sQIII",
            GPT_SIGNATURE, 0x00010000, HEADER_SIZE, 0, 0,
            my_lba, alt_lba, self.first_usable_lba, self.last_usable_lba,
            _guid_to_bytes(self.disk_guid), entries_lba,
            self.entry_count, self.entry_size, entries_crc)
        hdr = hdr.ljust(HEADER_SIZE, b"\x00")
        crc = crc32(hdr)
        hdr = hdr[:16] + struct.pack("<I", crc) + hdr[20:]
        return hdr.ljust(self.sector_size, b"\x00")

    def regions(self):
        """All table regions as {name: (offset, bytes)} for a full write,
        in the crash-safer order: backup entries, backup header, primary
        entries, primary header, protective MBR. (Not atomic: journal
        fingerprints decide recovery; see PE-DESIGN.md.)"""
        if not self.disk_size_bytes:
            raise TableError("disk_size_bytes required to lay out GPT")
        # Re-validate at write time: entries may have been mutated
        # after construction; never serialize an ambiguous table.
        validate_entries(self.entries, self.entry_count,
                         self.first_usable_lba, self.last_usable_lba)
        sector = self.sector_size
        total_lbas = self.disk_size_bytes // sector
        entries = self.entry_array_bytes()
        entries_crc = crc32(entries)
        entries_sectors = (len(entries) + sector - 1) // sector
        backup_entries_lba = total_lbas - 1 - entries_sectors
        return [
            ("backup_entries", backup_entries_lba * sector, entries),
            ("backup_header", (total_lbas - 1) * sector,
             self._header_bytes(total_lbas - 1, 1, backup_entries_lba,
                                entries_crc)),
            ("primary_entries", 2 * sector, entries),
            ("primary_header", sector,
             self._header_bytes(1, total_lbas - 1, 2, entries_crc)),
            ("protective_mbr", 0, self.protective_mbr_bytes
             if self.protective_mbr_bytes is not None else
             protective_mbr(self.disk_size_bytes, sector,
                            disk_signature=self.disk_signature)),
        ]

    def fingerprint(self):
        """Hash of the logical table (identity + entries), for journal
        old/new state recognition independent of header placement."""
        core = [self.disk_guid] + [
            f"{e.index}:{e.type_guid}:{e.unique_guid}:{e.first_lba}:"
            f"{e.last_lba}:{e.attributes}:{e.name}"
            for e in sorted(self.entries, key=lambda x: x.index)]
        return hashlib.sha256("|".join(core).encode()).hexdigest()


def protective_mbr(disk_size_bytes, sector=512, disk_signature=0):
    mbr = bytearray(512)
    total_lbas = disk_size_bytes // sector
    size_lba = min(total_lbas - 1, 0xFFFFFFFF)
    entry = struct.pack("<B3sB3sII", 0x00, b"\x00\x02\x00", 0xEE,
                        b"\xff\xff\xff", 1, size_lba)
    mbr[446:462] = entry
    struct.pack_into("<I", mbr, 440, disk_signature)
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr)


def _read_exact(f, offset, length, what):
    f.seek(offset)
    data = f.read(length)
    if len(data) != length:
        raise TableError(f"short read for {what}: {len(data)} of {length}")
    return data


def _parse_header(raw, sector, what, disk_size_bytes=None):
    if len(raw) < HEADER_SIZE:
        raise TableError(f"{what}: header {len(raw)} bytes, need "
                         f"{HEADER_SIZE}")
    if raw[:8] != GPT_SIGNATURE:
        raise TableError(f"{what}: bad GPT signature {raw[:8]!r}")
    try:
        (_sig, _rev, hsize, hcrc, _res, my_lba, alt_lba, first_usable,
         last_usable, disk_guid_b, entries_lba, entry_count, entry_size,
         entries_crc) = struct.unpack("<8sIIIIQQQQ16sQIII", raw[:92])
    except struct.error as e:
        raise TableError(f"{what}: header unpack failed: {e}")
    if hsize < HEADER_SIZE or hsize > sector:
        raise TableError(f"{what}: implausible header size {hsize}")
    # Geometry caps BEFORE the caller sizes any read/allocation by them.
    validate_entry_geometry(entry_count, entry_size, disk_size_bytes,
                            sector)
    if disk_size_bytes is not None:
        total_lbas = disk_size_bytes // sector
        if not (0 < first_usable <= last_usable < total_lbas):
            raise TableError(
                f"{what}: usable LBA range [{first_usable},"
                f"{last_usable}] outside disk ({total_lbas} LBAs)")
        if alt_lba >= total_lbas:
            raise TableError(f"{what}: alternate LBA {alt_lba} outside "
                             f"disk ({total_lbas} LBAs)")
        array_sectors = (entry_count * entry_size + sector - 1) // sector
        if entries_lba < 1 or entries_lba + array_sectors > total_lbas:
            raise TableError(
                f"{what}: entry array at LBA {entries_lba} "
                f"({array_sectors} sectors) outside disk "
                f"({total_lbas} LBAs)")
        # The entry array must live in the reserved area, not on top of
        # usable partition space: primary array ends at/before
        # first_usable, backup array starts after last_usable.
        if entries_lba < first_usable and \
                entries_lba + array_sectors > first_usable:
            raise TableError(
                f"{what}: primary entry array [{entries_lba},"
                f"{entries_lba + array_sectors}) overlaps usable area "
                f"from LBA {first_usable}")
        if first_usable <= entries_lba <= last_usable:
            raise TableError(f"{what}: entry array starts inside usable "
                             f"area (LBA {entries_lba})")
    zeroed = raw[:16] + b"\x00\x00\x00\x00" + raw[20:hsize]
    if crc32(zeroed) != hcrc:
        raise TableError(f"{what}: header CRC mismatch")
    return {"my_lba": my_lba, "alt_lba": alt_lba,
            "first_usable": first_usable, "last_usable": last_usable,
            "disk_guid": _guid_from_bytes(disk_guid_b),
            "entries_lba": entries_lba, "entry_count": entry_count,
            "entry_size": entry_size, "entries_crc": entries_crc}


def parse_gpt(f, disk_size_bytes, sector=512, which="primary"):
    """Parse and CRC-verify one GPT copy. Raises TableError on any
    inconsistency — a damaged table is a refusal, not a guess."""
    if sector not in (512, 1024, 2048, 4096) or \
            not isinstance(disk_size_bytes, int) or \
            disk_size_bytes < 4 * sector:
        raise TableError(f"implausible disk geometry: size="
                         f"{disk_size_bytes!r} sector={sector!r}")
    total_lbas = disk_size_bytes // sector
    header_lba = 1 if which == "primary" else total_lbas - 1
    hdr = _parse_header(_read_exact(f, header_lba * sector, sector,
                                    f"{which} header"), sector, which,
                        disk_size_bytes=disk_size_bytes)
    if hdr["my_lba"] != header_lba:
        raise TableError(f"{which}: header MyLBA {hdr['my_lba']} != "
                         f"{header_lba}")
    expected_alt = total_lbas - 1 if which == "primary" else 1
    if hdr["alt_lba"] != expected_alt:
        raise TableError(f"{which}: alternate LBA {hdr['alt_lba']} != "
                         f"{expected_alt}")
    array_len = hdr["entry_count"] * hdr["entry_size"]
    array = _read_exact(f, hdr["entries_lba"] * sector, array_len,
                        f"{which} entries")
    if crc32(array) != hdr["entries_crc"]:
        raise TableError(f"{which}: entry array CRC mismatch")
    entries = []
    for i in range(hdr["entry_count"]):
        raw = array[i * hdr["entry_size"]:(i + 1) * hdr["entry_size"]]
        e = GptEntry.from_bytes(i, raw)
        if e is not None:
            entries.append(e)
    # Overlap / duplicate GUID / reserved-area ranges: structured error,
    # never a silently accepted ambiguous table.
    validate_entries(entries, hdr["entry_count"], hdr["first_usable"],
                     hdr["last_usable"], what=which)
    signature = 0
    mbr_bytes = None
    try:
        mbr_bytes = _read_exact(f, 0, 512, "protective MBR")
        signature = struct.unpack_from("<I", mbr_bytes, 440)[0]
    except TableError:
        pass
    return GptTable(hdr["disk_guid"], entries, sector_size=sector,
                    entry_count=hdr["entry_count"],
                    entry_size=hdr["entry_size"],
                    first_usable_lba=hdr["first_usable"],
                    last_usable_lba=hdr["last_usable"],
                    disk_size_bytes=disk_size_bytes,
                    disk_signature=signature,
                    protective_mbr_bytes=mbr_bytes)


def check_gpt(f, disk_size_bytes, sector=512):
    """Non-raising health report: both copies, CRCs, agreement,
    protective MBR."""
    report = {"primary": None, "backup": None, "agree": False,
              "protective_mbr": False, "ok": False}
    tables = {}
    for which in ("primary", "backup"):
        try:
            t = parse_gpt(f, disk_size_bytes, sector, which)
            tables[which] = t
            report[which] = {"ok": True, "entries": len(t.entries),
                             "fingerprint": t.fingerprint()}
        except (TableError, OSError) as e:
            report[which] = {"ok": False, "error": str(e)}
    if len(tables) == 2:
        report["agree"] = (tables["primary"].fingerprint()
                           == tables["backup"].fingerprint())
    try:
        mbr = _read_exact(f, 0, 512, "protective MBR")
        report["protective_mbr"] = (
            mbr[510:512] == b"\x55\xaa" and mbr[450] == 0xEE)
    except (TableError, OSError):
        pass
    report["ok"] = bool(report["agree"] and report["protective_mbr"]
                        and report["primary"]["ok"]
                        and report["backup"]["ok"])
    return report


def write_gpt(f, table, fsync=True, region_hook=None):
    """Write all GPT regions in crash-safer order with durability barriers.
    region_hook(name) is a test fault-injection point called AFTER each
    region is written+flushed."""
    import os
    for name, offset, data in table.regions():
        f.seek(offset)
        written = f.write(data)
        if written != len(data):
            raise TableError(f"short write for {name}")
        f.flush()
        if fsync:
            os.fsync(f.fileno())
        if region_hook:
            region_hook(name)


def entries_from_layout(final_layout, sector, existing=None):
    """Build GPT entries for a planner final_layout, preserving identity
    (index/type/unique/attributes/name) from `existing` GptTable when the
    unique GUID matches; new partitions get fresh GUIDs (caller supplies
    type_guid in layout dict or basic-data default)."""
    from partition_real import GPT_BASIC
    existing_by_guid = {}
    used_indexes = set()
    if existing is not None:
        for e in existing.entries:
            existing_by_guid[e.unique_guid] = e
            used_indexes.add(e.index)
    entries = []
    seen_guids = set()
    for p in final_layout:
        offset, size = int(p["offset"]), int(p["size"])
        if offset < 0 or size <= 0:
            raise TableError(f"partition at {offset} size {size}: "
                             f"offset/size out of range")
        guid = (p.get("unique_guid") or "").lower()
        if guid:
            if guid in seen_guids:
                raise TableError(f"layout has duplicate unique GUID "
                                 f"{guid}")
            seen_guids.add(guid)
        if offset % sector or size % sector:
            raise TableError(
                f"partition at {offset} size {size} not sector-aligned "
                f"({sector}); refusing inexact LBA conversion")
        first = offset // sector
        last = (offset + size) // sector - 1
        old = existing_by_guid.get((p.get("unique_guid") or "").lower())
        if old is not None:
            entries.append(GptEntry(old.index, old.type_guid,
                                    old.unique_guid, first, last,
                                    old.attributes, old.name))
        else:
            idx = 0
            while idx in used_indexes:
                idx += 1
            used_indexes.add(idx)
            entries.append(GptEntry(
                idx, p.get("type_guid") or GPT_BASIC,
                p.get("unique_guid") or str(uuid.uuid4()),
                first, last, int(p.get("attributes", 0)),
                p.get("name") or p.get("label") or ""))
    # Overlap / duplicate identity in the produced entry set is a
    # refusal here, not a corrupt table written later (fix #11/#12).
    validate_entries(entries,
                     existing.entry_count if existing is not None
                     else None,
                     existing.first_usable_lba if existing is not None
                     else None,
                     existing.last_usable_lba if existing is not None
                     else None,
                     what="layout")
    return entries


# --------------------------------------------------------------------------
# MBR (parse + build for conversion/recovery; executor refuses MBR moves)
# --------------------------------------------------------------------------

def parse_mbr(f, sector=512):
    raw = _read_exact(f, 0, 512, "MBR")
    if raw[510:512] != b"\x55\xaa":
        raise TableError("MBR: missing 0x55AA signature")
    signature = struct.unpack_from("<I", raw, 440)[0]
    parts = []
    for i in range(4):
        e = raw[446 + i * 16:446 + (i + 1) * 16]
        status, _chs1, ptype, _chs2, first_lba, sectors = struct.unpack(
            "<B3sB3sII", e)
        if ptype == 0 or sectors == 0:
            continue
        parts.append({"index": i, "status": status, "type": ptype,
                      "first_lba": first_lba, "sectors": sectors,
                      "offset": first_lba * sector,
                      "size": sectors * sector,
                      "bootable": status == 0x80})
    return {"disk_signature": signature, "partitions": parts,
            "protective": any(p["type"] == 0xEE for p in parts)}


def build_mbr(partitions, sector=512, disk_signature=0, boot_code=None):
    """partitions: list of dicts offset/size/type/bootable (<=4, <2TiB)."""
    if len(partitions) > 4:
        raise TableError("MBR supports at most 4 primary partitions")
    mbr = bytearray(512)
    if boot_code:
        mbr[:440] = boot_code[:440].ljust(440, b"\x00")
    struct.pack_into("<I", mbr, 440, disk_signature)
    for i, p in enumerate(partitions):
        offset, size = int(p["offset"]), int(p["size"])
        if offset % sector or size % sector:
            raise TableError("MBR partition not sector-aligned")
        first, sectors = offset // sector, size // sector
        if first > 0xFFFFFFFF or sectors > 0xFFFFFFFF:
            raise TableError("partition beyond MBR 2TiB limit")
        entry = struct.pack(
            "<B3sB3sII", 0x80 if p.get("bootable") else 0x00,
            b"\xfe\xff\xff", int(p.get("type", 0x07)), b"\xfe\xff\xff",
            first, sectors)
        mbr[446 + i * 16:446 + (i + 1) * 16] = entry
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr)
