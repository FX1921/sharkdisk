"""Core-fix regression tests (2026-12-16): Critical/High 1-7, 11, 12.

1 final_layout in plan_hash + simulate==final assertion
2 identity binding (target vs verified disk, PE disk-number re-resolve)
3 on-disk sentinel + journal independent-volume check
4 fs_shrink OBSERVED-lost intermediate table derivation
5 fs_extend verification + re-entry reconciliation
6 BitLocker suspended FVE route, letterless gate, resume re-check
7 rollback staged/re-entrant, real on-disk shrink judgment
11 GPT parse validation (entry geometry, overlap, duplicate GUID)
12 copy geometry invariants

Virtual image files ONLY; device branches are exercised by
monkeypatching open_target to report is_device=True for an image.
"""
import copy
import hashlib
import io
import json
import os
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import gpt_table
import partition_real as pr
import pe_executor as pe
from pe_executor import Executor, ExecutorError, Journal, SimulatedPowerLoss

MIB = 1024 * 1024
GUIDS = {i: f"aaaaaaaa-0000-4000-8000-{i:012d}" for i in range(1, 6)}
DISK_GUID = "bbbbbbbb-0000-4000-8000-000000000001"
# C 32M | Recovery 8M | D 64M | E 16M (untouched), disk 160M, amount 16M
LAYOUT = [
    (1, "C", pr.GPT_BASIC, 1 * MIB, 32 * MIB, 16 * MIB, "Windows"),
    (2, None, pr.GPT_RECOVERY, 33 * MIB, 8 * MIB, 8 * MIB, "Recovery"),
    (3, "D", pr.GPT_BASIC, 41 * MIB, 64 * MIB, 16 * MIB, "Data"),
    (4, "E", pr.GPT_BASIC, 105 * MIB, 16 * MIB, 4 * MIB, "Extra"),
]
IMG_SIZE = 160 * MIB
BL_OFF = {"volume_status": "FullyDecrypted", "protection_status": "Off",
          "encryption_pct": 0, "lock_status": "Unlocked"}
BL_SUSP = {"volume_status": "FullyEncrypted", "protection_status": "Off",
           "encryption_pct": 100, "lock_status": "Unlocked"}
BL_ON = {"volume_status": "FullyEncrypted", "protection_status": "On",
         "encryption_pct": 100, "lock_status": "Unlocked"}


def pattern(seed, length):
    out, counter = bytearray(), 0
    while len(out) < length:
        out += hashlib.sha256(f"{seed}:{counter}".encode()).digest() * 64
        counter += 1
    return bytes(out[:length])


def make_image(path, fve_donor=False):
    with open(path, "wb") as f:
        f.truncate(IMG_SIZE)
        for number, letter, tg, off, size, used, name in LAYOUT:
            f.seek(off)
            f.write(pattern(name, min(used, MIB)))
        if fve_donor:
            f.seek(41 * MIB)
            f.write(b"\xeb\x58\x90-FVE-FS-" + b"\x00" * 500)
    entries = [gpt_table.GptEntry(
        number - 1, tg, GUIDS[number], off // 512, (off + size) // 512 - 1,
        0, name)
        for number, letter, tg, off, size, used, name in LAYOUT]
    table = gpt_table.GptTable(DISK_GUID, entries, disk_size_bytes=IMG_SIZE)
    with open(path, "r+b") as f:
        gpt_table.write_gpt(f, table)
    return make_disk()


def make_disk(number=0, serial="VIRTUAL-1", bitlocker_d=None,
              part_number_base=0):
    parts = [pr.RealPartition(
        number=number_ + part_number_base, offset=off, size=size,
        name=name, drive_letter=letter, fs="NTFS", used_bytes=used,
        type_guid=tg, unique_guid=GUIDS[number_],
        is_boot=(letter == "C"),
        bitlocker=(dict(bitlocker_d) if letter == "D" and bitlocker_d
                   else dict(BL_OFF) if letter else None),
        supported_size_min=24 * MIB if letter == "D" else None)
        for number_, letter, tg, off, size, used, name in LAYOUT]
    return pr.RealDisk(number=number, size_bytes=IMG_SIZE,
                       partition_style="GPT", model="Virtual",
                       serial=serial, disk_guid=DISK_GUID,
                       partitions=parts)


def make_plan(vdisk):
    return pr.plan_extend(vdisk, "C", "D", 16 * MIB,
                          headroom_bytes=4 * MIB,
                          min_partition_bytes=8 * MIB)


def make_executor(plan, img, journal, vdisk, **kw):
    kw.setdefault("dry_run", False)
    kw.setdefault("confirm", True)
    kw.setdefault("backup_verified", True)
    kw.setdefault("clean_shutdown_confirmed", True)
    return Executor(plan, img, journal, vdisk, **kw)


def expect_error(fn, needle, label):
    try:
        fn()
    except (ExecutorError, pr.PlanError, gpt_table.TableError) as e:
        assert needle.lower() in str(e).lower(), \
            f"{label}: error {e!r} lacks {needle!r}"
        return e
    raise AssertionError(f"{label}: expected error containing {needle!r}")


def kill_at(event_name, step=None):
    def hook(event, info):
        if event == event_name and (step is None
                                    or info.get("step") == step):
            raise SimulatedPowerLoss(event_name)
    return hook


with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    seq = [0]

    def fresh(fve_donor=False, **disk_kw):
        seq[0] += 1
        img = td / f"disk{seq[0]}.img"
        journal = td / f"tx{seq[0]}.journal"
        vdisk = make_image(img, fve_donor=fve_donor)
        if disk_kw:
            vdisk = make_disk(**disk_kw)
        return img, journal, vdisk, make_plan(make_disk(
            bitlocker_d=disk_kw.get("bitlocker_d")))

    # ---- 1: final_layout tamper -------------------------------------
    img, journal, vdisk, plan = fresh()
    tampered = copy.deepcopy(plan)
    tampered["final_layout"][2]["offset"] += MIB  # D moved further
    expect_error(lambda: make_executor(tampered, img, journal,
                                       vdisk).execute(),
                 "hash mismatch", "1a final_layout-only tamper")
    tampered["plan_id"] = pr.plan_hash(tampered)  # attacker recomputes
    expect_error(lambda: make_executor(tampered, img, journal,
                                       vdisk).execute(),
                 "does not match the simulated", "1b recomputed hash")
    assert not journal.exists()
    print("1 final_layout hash+simulate ok")

    # ---- 12: copy geometry invariants --------------------------------
    img, journal, vdisk, plan = fresh()
    bad = copy.deepcopy(plan)
    bad["ops"][0]["copy_dst"] += MIB
    bad["plan_id"] = pr.plan_hash(bad)
    expect_error(lambda: make_executor(bad, img, journal, vdisk).execute(),
                 "copy geometry", "12a copy_dst inconsistent")
    bad = copy.deepcopy(plan)
    bad["ops"][1]["copy_dst"] = 512  # GPT reserved area
    bad["ops"][1]["to_offset"] = 512
    bad["plan_id"] = pr.plan_hash(bad)
    expect_error(lambda: make_executor(bad, img, journal, vdisk).execute(),
                 "", "12b dst in GPT reserved")
    bad = copy.deepcopy(plan)
    for p in bad["final_layout"]:
        if p["number"] == 4:
            p["offset"] += MIB  # untouched partition moved
    bad["plan_id"] = pr.plan_hash(bad)
    expect_error(lambda: pr.validate_plan_geometry(bad, IMG_SIZE, 512),
                 "untouched", "12c untouched partition changed")
    expect_error(lambda: gpt_table.entries_from_layout(
        [{"offset": MIB, "size": 8 * MIB, "unique_guid": GUIDS[1]},
         {"offset": 4 * MIB, "size": 8 * MIB, "unique_guid": GUIDS[2]}],
        512), "overlap", "12d entries_from_layout overlap")
    print("12 copy geometry ok")

    # ---- 2: identity binding -----------------------------------------
    img, journal, vdisk, plan = fresh()
    drifted = make_disk(number=7)
    assert pr.resolve_disk([make_disk(number=3, serial="OTHER"), drifted],
                           plan).number == 7
    expect_error(lambda: pr.resolve_disk([make_disk(serial="OTHER")], plan),
                 "0 disks match", "2a resolve none")
    expect_error(lambda: pr.resolve_disk([drifted, make_disk(number=8)],
                                         plan),
                 "2 disks match", "2a resolve ambiguous")
    ex = make_executor(plan, r"\\.\PhysicalDrive3", journal, drifted)
    expect_error(lambda: ex._check_target_binding(True),
                 "PhysicalDrive3", "2b target != verified disk")
    ex_ok = make_executor(plan, r"\\.\PhysicalDrive7", journal, drifted)
    ex_ok._check_target_binding(True)  # matching number passes
    # resume with wrong-serial disk is refused (gates not bypassed)
    img, journal, vdisk, plan = fresh()
    try:
        make_executor(plan, img, journal, vdisk,
                      fault_hook=kill_at("before_step",
                                         "write_table")).execute()
    except SimulatedPowerLoss:
        pass
    expect_error(lambda: make_executor(
        plan, img, journal, make_disk(serial="SWAPPED")).execute(),
        "serial", "2c resume wrong disk")
    # diskpart gets re-resolved numbers (disk 7, partition drifted +10)
    img, journal, vdisk, plan = fresh()
    scripts = []

    def fake_diskpart(script):
        scripts.append(script)
        # simulate diskpart shrink: rewrite GPT with donor at to_size
        with open(img, "r+b") as f:
            t = gpt_table.parse_gpt(f, IMG_SIZE, 512)
            entries = []
            for e in t.entries:
                if e.unique_guid == GUIDS[3]:
                    e = gpt_table.GptEntry(
                        e.index, e.type_guid, e.unique_guid, e.first_lba,
                        e.first_lba + 48 * MIB // 512 - 1,
                        e.attributes, e.name)
                entries.append(e)
            gpt_table.write_gpt(f, gpt_table.GptTable(
                t.disk_guid, entries, disk_size_bytes=IMG_SIZE,
                first_usable_lba=t.first_usable_lba,
                last_usable_lba=t.last_usable_lba,
                disk_signature=t.disk_signature,
                protective_mbr_bytes=t.protective_mbr_bytes))
        return "ok"
    ex = make_executor(plan, img, journal,
                       make_disk(number=7, part_number_base=10),
                       diskpart_runner=fake_diskpart,
                       fs_size_probe=lambda op: op["to_size"])
    j = Journal(str(journal))
    with open(img, "r+b") as f:
        ex._fs_step({"step": "fs_shrink", "op": plan["ops"][0]},
                    f, IMG_SIZE, j, is_device=True)
    assert "select disk 7" in scripts[0], scripts[0]
    assert "select partition 13" in scripts[0], scripts[0]  # 3+10 drift
    print("2 identity binding ok")

    # ---- 3: sentinel + journal volume --------------------------------
    img, journal, vdisk, plan = fresh()
    try:
        make_executor(plan, img, journal, vdisk,
                      fault_hook=kill_at("before_step",
                                         "write_table")).execute()
    except SimulatedPowerLoss:
        pass
    ex = make_executor(plan, img, journal, vdisk)
    with open(img, "r+b") as f:
        assert ex._read_sentinel(f, IMG_SIZE)[1] == plan["plan_id"]
    os.unlink(journal)
    os.unlink(str(journal) + ".tablebak")
    expect_error(lambda: make_executor(plan, img, journal,
                                       vdisk).execute(),
                 "sentinel", "3a journal lost, sentinel stops new txn")
    # Use an existing temporary fixture volume, not an assumed C:/F: drive.
    journal_fixture = td / "device-journal.journal"
    temp_drive, _ = os.path.splitdrive(str(journal_fixture))
    if temp_drive:
        drive_letter = temp_drive.rstrip(":\\/")[-1].upper()
        same_volume = copy.deepcopy(vdisk)
        same_volume.partitions[0].drive_letter = drive_letter
        ex = make_executor(plan, img, journal_fixture, same_volume)
        expect_error(lambda: ex._check_journal_independent(True),
                     "independent", "3b journal on target volume")

        if drive_letter != "X":
            independent = copy.deepcopy(vdisk)
            other_letters = iter(c for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                 if c != drive_letter and c != "X")
            for part in independent.partitions:
                part.drive_letter = next(other_letters)
            ex = make_executor(plan, img, journal_fixture, independent)
            assert ex._check_journal_independent(True) == []
    else:
        # POSIX paths have no Windows volume letter; they must not masquerade
        # as a persistent named volume for a device transaction.
        ex = make_executor(plan, img, journal_fixture, vdisk)
        expect_error(lambda: ex._check_journal_independent(True),
                     "named persistent volume", "3b journal path has no volume")
    # sentinel cleared after COMPLETE
    img, journal, vdisk, plan = fresh()
    make_executor(plan, img, journal, vdisk).execute()
    with open(img, "r+b") as f:
        assert make_executor(plan, img, journal,
                             vdisk)._read_sentinel(f, IMG_SIZE) is None
    print("3 sentinel/journal-volume ok")

    # ---- 4: fs_shrink OBSERVED lost -----------------------------------
    img, journal, vdisk, plan = fresh()
    try:
        make_executor(plan, img, journal, vdisk,
                      fault_hook=kill_at("before_fs_step")).execute()
    except SimulatedPowerLoss:
        pass
    j = Journal(str(journal))
    assert j.has("FS_INTENT") and not j.has("FS_SHRINK_OBSERVED")
    fake_diskpart.__globals__  # reuse shrink simulation on this image
    with open(img, "r+b") as f:  # diskpart actually shrank donor
        t = gpt_table.parse_gpt(f, IMG_SIZE, 512)
        entries = [gpt_table.GptEntry(
            e.index, e.type_guid, e.unique_guid, e.first_lba,
            e.first_lba + 48 * MIB // 512 - 1, e.attributes, e.name)
            if e.unique_guid == GUIDS[3] else e for e in t.entries]
        gpt_table.write_gpt(f, gpt_table.GptTable(
            t.disk_guid, entries, disk_size_bytes=IMG_SIZE,
            first_usable_lba=t.first_usable_lba,
            last_usable_lba=t.last_usable_lba,
            disk_signature=t.disk_signature,
            protective_mbr_bytes=t.protective_mbr_bytes))
    result = make_executor(plan, img, journal, vdisk).execute()
    assert result["executed"] and result["resumed"]
    with open(img, "rb") as f:
        assert gpt_table.check_gpt(f, IMG_SIZE, 512)["ok"]
    print("4 derived intermediate ok")

    # ---- 5: fs_extend verification ------------------------------------
    img, journal, vdisk, plan = fresh()
    expect_error(lambda: make_executor(
        plan, img, journal, vdisk,
        fs_size_probe=lambda op: op["from_size"]).execute(),
        "did not extend", "5a fs_extend not achieved")
    j = Journal(str(journal))
    assert not j.has("FS_EXTEND_OBSERVED") and not j.has("COMPLETE")
    # resume: probe now reports target size -> recovered, completes
    result = make_executor(plan, img, journal, vdisk,
                           fs_size_probe=lambda op: op["to_size"]).execute()
    assert result["executed"]
    j = Journal(str(journal))
    assert j.has("FS_EXTEND_OBSERVED") and j.has("COMPLETE")
    print("5 fs_extend verify/re-entry ok")

    # ---- 5b: fs_shrink must verify the filesystem, not only GPT geometry
    img, journal, vdisk, plan = fresh()

    def diskpart_shrink_without_fs(op):
        # Diskpart reports success and the partition table reaches the
        # requested geometry, but the filesystem probe still reports its
        # original size. Do not record the shrink as observed.
        with open(img, "r+b") as f:
            t = gpt_table.parse_gpt(f, IMG_SIZE, 512)
            entries = [gpt_table.GptEntry(
                e.index, e.type_guid, e.unique_guid, e.first_lba,
                e.first_lba + op["to_size"] // 512 - 1,
                e.attributes, e.name)
                if e.unique_guid == op["unique_guid"] else e
                for e in t.entries]
            gpt_table.write_gpt(f, gpt_table.GptTable(
                t.disk_guid, entries, disk_size_bytes=IMG_SIZE,
                first_usable_lba=t.first_usable_lba,
                last_usable_lba=t.last_usable_lba,
                disk_signature=t.disk_signature,
                protective_mbr_bytes=t.protective_mbr_bytes))
        return "success"

    ex = make_executor(
        plan, img, journal, vdisk,
        diskpart_runner=lambda _script: diskpart_shrink_without_fs(
            plan["ops"][0]),
        fs_size_probe=lambda op: op["from_size"])
    shrink = {"step": "fs_shrink", "op": plan["ops"][0]}
    with open(img, "r+b") as f:
        expect_error(lambda: ex._fs_step(
            shrink, f, IMG_SIZE, Journal(str(journal)), is_device=True),
            "filesystem did not shrink", "5b fs_shrink verify")
    j = Journal(str(journal))
    assert j.has("FS_INTENT") and not j.has("FS_SHRINK_OBSERVED")
    print("5b fs_shrink verification ok")

    # ---- 5c: refresh partition numbering/geometry after GPT publication
    img, journal, vdisk, plan = fresh()
    post_table = make_disk(number=7, part_number_base=20)
    post_by_guid = {p.unique_guid: p for p in post_table.partitions}
    for expected in plan["final_layout"]:
        part = post_by_guid[expected["unique_guid"]]
        part.offset, part.size = expected["offset"], expected["size"]
    scans = []

    def scan_post_table():
        scans.append("scan")
        return [post_table]

    ex = make_executor(plan, img, journal, vdisk,
                       inventory_provider=scan_post_table)
    result = ex.execute()
    assert result["executed"] and scans == ["scan"]
    for expected in plan["final_layout"]:
        actual = next(p for p in ex.current_disk.partitions
                      if p.unique_guid == expected["unique_guid"])
        assert (actual.offset, actual.size) == (
            expected["offset"], expected["size"])
    print("5c post-GPT inventory refresh ok")

    # ---- 5d: unsafe real-device path refuses before any target/journal write
    img, journal, vdisk, plan = fresh()
    image_hash = hashlib.sha256(img.read_bytes()).hexdigest()
    real_open = pe.open_target
    pe.open_target = lambda _p, allow_device=False, size_bytes=None: \
        (open(img, "r+b", buffering=0), IMG_SIZE, True)
    try:
        ex = make_executor(
            plan, r"\\.\PhysicalDrive0", journal, make_disk(number=0),
            allow_device=True, allow_journal_same_volume=True)
        expect_error(ex.execute, "volume lock/dismount",
                     "5d real-device volume safety boundary")
    finally:
        pe.open_target = real_open
    assert hashlib.sha256(img.read_bytes()).hexdigest() == image_hash
    assert not journal.exists()
    print("5d real-device write blocked without PE volume safety")

    # ---- 5e: device mode WITH volume safety: lock around raw copy ----
    img, journal, vdisk, plan = fresh()
    with open(img, "r+b") as f:  # NTFS boot sectors w/ total_sectors
        for off, size in ((1 * MIB, 32 * MIB), (33 * MIB, 8 * MIB),
                          (41 * MIB, 64 * MIB)):
            boot = bytearray(512)
            boot[3:11] = b"NTFS    "
            boot[0x28:0x30] = (size // 512 - 1).to_bytes(8, "little")
            f.seek(off); f.write(boot)
    calls = []
    class FakeSafety:
        def prepare(self): calls.append("prepare")
        def lock_dismount(self, allow_empty=False): calls.append("lock_dismount")
        def unlock_rescan(self, expected_offsets=None):
            calls.append("unlock_rescan")
            assert expected_offsets, "executor must pass final offsets"
        def restore(self): calls.append("restore"); return []
    def device_diskpart(script):
        calls.append("diskpart:" + ("shrink" if "shrink" in script
                                    else "extend"))
        with open(img, "r+b") as f:
            if "shrink" in script:
                t = gpt_table.parse_gpt(f, IMG_SIZE, 512)
                entries = [gpt_table.GptEntry(
                    e.index, e.type_guid, e.unique_guid, e.first_lba,
                    e.first_lba + 48 * MIB // 512 - 1, e.attributes,
                    e.name) if e.unique_guid == GUIDS[3] else e
                    for e in t.entries]
                gpt_table.write_gpt(f, gpt_table.GptTable(
                    t.disk_guid, entries, disk_size_bytes=IMG_SIZE,
                    first_usable_lba=t.first_usable_lba,
                    last_usable_lba=t.last_usable_lba,
                    disk_signature=t.disk_signature,
                    protective_mbr_bytes=t.protective_mbr_bytes))
                f.seek(41 * MIB + 0x28)
                f.write((48 * MIB // 512 - 1).to_bytes(8, "little"))
            else:  # extend filesystem: C NTFS grows to final size
                f.seek(1 * MIB + 0x28)
                f.write((48 * MIB // 512 - 1).to_bytes(8, "little"))
        return "ok"
    def post_table_inventory():
        disk = make_disk(number=0)
        final = {p["unique_guid"]: p for p in plan["final_layout"]}
        for part in disk.partitions:
            part.offset = final[part.unique_guid]["offset"]
            part.size = final[part.unique_guid]["size"]
        return [disk]
    real_open = pe.open_target
    pe.open_target = lambda _p, allow_device=False, size_bytes=None: \
        (open(img, "r+b", buffering=0), IMG_SIZE, True)
    try:
        ex = make_executor(
            plan, r"\\.\PhysicalDrive0", journal, make_disk(number=0),
            allow_device=True, allow_journal_same_volume=True,
            volume_safety=FakeSafety(), diskpart_runner=device_diskpart,
            inventory_provider=post_table_inventory)
        result = ex.execute()
    finally:
        pe.open_target = real_open
    assert result["executed"], result
    assert calls == ["diskpart:shrink", "prepare", "lock_dismount",
                     "unlock_rescan", "diskpart:extend", "restore"], calls
    j = Journal(str(journal))
    assert j.has("COMPLETE")
    shrink_rec = j.find("FS_SHRINK_OBSERVED")[0]
    extend_rec = j.find("FS_EXTEND_OBSERVED")[0]
    assert shrink_rec["via"] == extend_rec["via"] == "diskpart"
    # Resume-after-move probe: donor filesystem now lives at to_offset;
    # probing from_offset (stale) must not be what happens.
    with open(img, "r+b") as f:
        observed = ex._probe_fs_size(f, plan["ops"][0])
    assert observed == 48 * MIB - 512, observed
    print("5e device volume-safety sequence ok")

    # ---- 12b: 4Kn raw I/O bounces partial GPT/sentinel requests ----
    class Strict4KnFile:
        """Backing file that rejects any non-4K physical request."""
        def __init__(self, inner):
            self.inner = inner

        def seek(self, offset, whence=os.SEEK_SET):
            return self.inner.seek(offset, whence)

        def tell(self):
            return self.inner.tell()

        def read(self, size=-1):
            assert self.tell() % 4096 == 0 and size > 0 \
                and size % 4096 == 0, (self.tell(), size)
            return self.inner.read(size)

        def write(self, data):
            assert self.tell() % 4096 == 0 and len(data) % 4096 == 0, \
                (self.tell(), len(data))
            return self.inner.write(data)

        def flush(self):
            return self.inner.flush()

        def close(self):
            return self.inner.close()

    raw4k = Strict4KnFile(io.BytesIO(b"\xA5" * (16 * MIB)))
    aligned4k = pe.SectorAlignedIO(raw4k, 4096)
    original_tail = b"\xA5" * (4096 - 512)
    aligned4k.seek(128)
    aligned4k.write(b"\x5A" * 128)
    aligned4k.seek(0)
    assert aligned4k.read(512) == b"\xA5" * 128 + b"\x5A" * 128 \
        + b"\xA5" * 256
    aligned4k.seek(512)
    assert aligned4k.read(4096 - 512) == original_tail
    aligned4k.close()

    disk4k = 16 * MIB
    table4k = gpt_table.GptTable(
        DISK_GUID,
        [gpt_table.GptEntry(0, pr.GPT_BASIC, GUIDS[1], 4, 11),
         gpt_table.GptEntry(1, pr.GPT_BASIC, GUIDS[2], 12, 19)],
        sector_size=4096, entry_count=8, first_usable_lba=4,
        last_usable_lba=(disk4k // 4096) - 3,
        disk_size_bytes=disk4k)
    raw4k = Strict4KnFile(io.BytesIO(b"\x00" * disk4k))
    aligned4k = pe.SectorAlignedIO(raw4k, 4096)
    gpt_table.write_gpt(aligned4k, table4k, fsync=False)
    assert gpt_table.check_gpt(aligned4k, disk4k, sector=4096)["ok"]
    aligned4k.close()
    print("12b 4Kn aligned GPT and partial-I/O ok")

    # ---- 12c: sector-size identity + NTFS BPB units (4Kn audit) ----
    img, journal, vdisk, plan = fresh()
    vdisk.logical_sector_size = 4096  # plan says 512: must refuse
    expect_error(lambda: make_executor(plan, img, journal,
                                       vdisk).execute(),
                 "logical sector", "12c sector identity mismatch")
    assert not journal.exists()
    # NTFS total_sectors counted in BPB bytes-per-sector (4096 on
    # 4Kn-formatted NTFS), not the plan's disk sector size.
    img, journal, vdisk, plan = fresh()
    ex = make_executor(plan, img, journal, vdisk)
    with open(img, "r+b") as f:
        boot = bytearray(512)
        boot[3:11] = b"NTFS    "
        boot[11:13] = (4096).to_bytes(2, "little")
        boot[0x28:0x30] = (8 * MIB // 4096 - 1).to_bytes(8, "little")
        f.seek(plan["ops"][0]["from_offset"]); f.write(boot)
        observed = ex._probe_fs_size(f, plan["ops"][0])
    assert observed == 8 * MIB - 4096, observed
    print("12c sector identity + NTFS BPB units ok")

    # ---- 12d: mid-copy power loss + source remount mutation -------
    # Observed 2026-12-17 cache kill1: resume boot automounts the
    # intermediate donor volume, NTFS mutates source blocks not yet
    # copied; OP_BEGIN range hash then strands a per-block-verified
    # copy. Also: intermediate GPT must carry do-not-automount
    # (bit 63) so the resume boot does not mount/mutate at all, and
    # the final table must restore original attributes.
    img, journal, vdisk, plan = fresh()
    commits = {"n": 0}
    def kill_after_5(event, info):
        if event == "after_block_commit":
            commits["n"] += 1
            if commits["n"] == 5:
                raise SimulatedPowerLoss("mid-copy")
    try:
        make_executor(plan, img, journal, vdisk,
                      fault_hook=kill_after_5).execute()
    except SimulatedPowerLoss:
        pass
    with open(img, "r+b") as f:
        t = gpt_table.parse_gpt(f, IMG_SIZE, 512)
        attrs = {e.unique_guid: e.attributes for e in t.entries}
        assert attrs[GUIDS[3]] & (1 << 63), attrs  # donor no-automount
        # simulate NTFS remount mutation of a not-yet-copied source
        # block (block 0 of donor copy, copied last moving right)
        op = plan["ops"][0]
        f.seek(op["copy_src"])
        f.write(pattern("remount-mutation", MIB))
    result = make_executor(plan, img, journal, vdisk).execute()
    assert result["executed"] and result["resumed"], result
    j = Journal(str(journal))
    assert j.has("NOAUTOMOUNT_COMMIT") and j.has("COMPLETE")
    op_commit = [r for r in j.find("OP_COMMIT")
                 if r["op"].startswith("copy:D")][0]
    assert op_commit["resumed"] and op_commit["range_hash_changed"], \
        op_commit
    with open(img, "rb") as f:
        t = gpt_table.parse_gpt(f, IMG_SIZE, 512)
        attrs = {e.unique_guid: e.attributes for e in t.entries}
        assert not attrs[GUIDS[3]] & (1 << 63), attrs  # restored
        f.seek(plan["ops"][0]["copy_dst"])
        assert f.read(MIB) == pattern("remount-mutation", MIB)
    print("12d mid-copy resume + no-automount intermediate ok")

    # ---- 12e: fs probe after copies, before table transition -----
    # Donor boot at intermediate GPT offset overwritten by a later
    # copy; filesystem lives at to_offset (cache kill2 resume).
    img, journal, vdisk, plan = fresh()
    ex = make_executor(plan, img, journal, vdisk)
    op = plan["ops"][0]
    with open(img, "r+b") as f:
        boot = bytearray(512)
        boot[3:11] = b"NTFS    "
        boot[11:13] = (512).to_bytes(2, "little")
        boot[0x28:0x30] = (op["to_size"] // 512 - 1).to_bytes(8, "little")
        f.seek(op["to_offset"]); f.write(boot)
        f.seek(op["from_offset"]); f.write(b"\x00" * 512)
        observed = ex._probe_fs_size(f, op)
    assert observed == op["to_size"] - 512, observed
    print("12e fs probe at to_offset after copy ok")

    # ---- 12f: committed dst mutated, repair from verified source --
    img, journal, vdisk, plan = fresh()
    commits = [0]
    def kill_after_10(event, info):
        if event == "after_block_commit":
            commits[0] += 1
            if commits[0] >= 10:
                raise SimulatedPowerLoss("mid-copy")
    try:
        make_executor(plan, img, journal, vdisk,
                      fault_hook=kill_after_10).execute()
    except SimulatedPowerLoss:
        pass
    # mutate a committed dst block whose source is still intact
    # (first committed D block; descending copy, source not yet
    # overwritten and outside the mutated dst block)
    j0 = Journal(str(journal))
    first = j0.find("BLOCK_COMMIT")[0]
    d_op = [o for o in plan["ops"] if o["ref"] == "D"][0]
    with open(img, "r+b") as f:
        f.seek(d_op["copy_dst"] + first["block"] * MIB)
        f.write(pattern("remount-corruption", MIB))
    result = make_executor(plan, img, journal, vdisk).execute()
    assert result["executed"], result
    j = Journal(str(journal))
    assert any(r.get("repaired") for r in j.find("BLOCK_COMMIT")), \
        "expected a repaired BLOCK_COMMIT"
    assert j.has("COMPLETE")
    print("12f committed-block repair from verified source ok")

    # ---- 12g: OP_COMMIT copy not re-verified on resume -----------
    # NTFS mount on resume rewrites boot/MFT-mirror blocks at src
    # and dst; a completed copy must not be stranded by that.
    img, journal, vdisk, plan = fresh()
    try:
        make_executor(plan, img, journal, vdisk,
                      fault_hook=kill_at("before_table_write")).execute()
    except SimulatedPowerLoss:
        pass
    rec_op = [o for o in plan["ops"] if o["ref"] == "Recovery"][0]
    with open(img, "r+b") as f:
        for off in (rec_op["copy_src"], rec_op["copy_dst"],
                    rec_op["copy_src"] + 95 * MIB,
                    rec_op["copy_dst"] + 95 * MIB):
            f.seek(off)
            f.write(pattern("ntfs-mount-mutation", MIB))
    result = make_executor(plan, img, journal, vdisk).execute()
    assert result["executed"], result
    assert Journal(str(journal)).has("COMPLETE")
    print("12g OP_COMMIT copy skip on resume ok")

    # ---- 6: BitLocker ---------------------------------------------------
    # letterless encrypted volume seen via access-path matching
    inv = {"disks": [{"Number": 0, "FriendlyName": "V",
                      "SerialNumber": "VIRTUAL-1", "Size": IMG_SIZE,
                      "PartitionStyle": "GPT", "LogicalSectorSize": 512,
                      "PhysicalSectorSize": 512, "BusType": "NVMe",
                      "IsBoot": True, "IsSystem": True,
                      "HealthStatus": "Healthy",
                      "Guid": "{" + DISK_GUID + "}"}],
           "partitions": [
               {"DiskNumber": 0, "PartitionNumber": 3,
                "Offset": 41 * MIB, "Size": 64 * MIB, "Type": "Basic",
                "GptType": "{" + pr.GPT_BASIC + "}",
                "Guid": "{" + GUIDS[3] + "}", "DriveLetter": None,
                "AccessPaths": [r"\\?\Volume{dddddddd-0000-4000-8000-"
                                r"000000000003}\\"],
                "IsSystem": False, "IsBoot": False, "IsHidden": False,
                "IsActive": False, "MbrType": None}],
           "volumes": [], "supported_sizes": {},
           "bitlocker": [
               {"MountPoint": r"\\?\Volume{dddddddd-0000-4000-8000-"
                              r"000000000003}\\",
                "VolumeStatus": "FullyEncrypted",
                "ProtectionStatus": "On", "EncryptionPercentage": 100,
                "LockStatus": "Unlocked", "KeyProtectorTypes": ["Tpm"]}]}
    letterless = pr.parse_inventory(json.dumps(inv))[0]
    assert letterless.partitions[0].bitlocker_state() == "active", \
        letterless.partitions[0].bitlocker
    # unknown letterless basic-data blocks the gate; Recovery exempt
    img, journal, vdisk, plan = fresh()
    unknown_disk = make_disk()
    unknown_disk.find("D").bitlocker = None
    unknown_disk.find("D").drive_letter = None
    failures = pr.bitlocker_gate_failures(plan, unknown_disk)
    assert any("unknown" in x for x in failures), failures
    assert pr.bitlocker_gate_failures(plan, vdisk) == []
    # FVE donor: refused before copy without acknowledgement...
    img, journal, vdisk, plan = fresh(fve_donor=True,
                                      bitlocker_d=BL_SUSP)
    expect_error(lambda: make_executor(plan, img, journal,
                                       vdisk).execute(),
                 "suspended", "6a FVE without ack (gate)")
    assert not journal.exists() or \
        not Journal(str(journal)).has("BLOCK_INTENT")
    # ...accepted on the acknowledged suspended route
    result = make_executor(plan, img, journal, vdisk,
                           allow_suspended_bitlocker=True).execute()
    assert result["executed"]
    j = Journal(str(journal))
    assert any(r.get("oem") == "-FVE-FS-"
               for r in j.find("NTFS_VERIFY")), j.records
    # resume re-check: suspension re-armed -> refuse
    img, journal, vdisk, plan = fresh(bitlocker_d=BL_SUSP)
    try:
        make_executor(plan, img, journal, vdisk,
                      allow_suspended_bitlocker=True,
                      fault_hook=kill_at("before_step",
                                         "write_table")).execute()
    except SimulatedPowerLoss:
        pass
    expect_error(lambda: make_executor(
        plan, img, journal, make_disk(bitlocker_d=BL_ON),
        allow_suspended_bitlocker=True).execute(),
        "protection is ON", "6b resume BitLocker re-check")
    result = make_executor(plan, img, journal, vdisk,
                           allow_suspended_bitlocker=True).execute()
    assert result["executed"]
    print("6 bitlocker ok")

    # ---- 7: rollback staging -------------------------------------------
    # refused rollback (wrong disk) leaves forward execution open
    img, journal, vdisk, plan = fresh()
    try:
        make_executor(plan, img, journal, vdisk,
                      fault_hook=kill_at("before_step",
                                         "write_table")).execute()
    except SimulatedPowerLoss:
        pass
    expect_error(lambda: make_executor(
        plan, img, journal, make_disk(serial="SWAPPED")).rollback(),
        "serial", "7a rollback wrong disk refused")
    j = Journal(str(journal))
    assert not j.has("ROLLBACK_INTENT") and not j.has("ROLLBACK_STARTED")
    assert make_executor(plan, img, journal, vdisk).execute()["executed"]
    # re-entrant rollback: crash after first reversed op, resume it
    img, journal, vdisk, plan = fresh()
    try:
        make_executor(plan, img, journal, vdisk,
                      fault_hook=kill_at("before_step",
                                         "write_table")).execute()
    except SimulatedPowerLoss:
        pass
    try:
        make_executor(plan, img, journal, vdisk,
                      fault_hook=kill_at("after_rollback_op")).rollback()
        raise AssertionError("rollback should have crashed")
    except SimulatedPowerLoss:
        pass
    rb = make_executor(plan, img, journal, vdisk).rollback()
    assert rb["rolled_back"]
    j = Journal(str(journal))
    assert j.has("ROLLBACK_INTENT") and j.has("ROLLBACK_OP_COMMIT") \
        and j.has("ROLLBACK_TABLE_RESTORED") and j.has("ROLLED_BACK")
    with open(img, "rb") as f:
        t = gpt_table.parse_gpt(f, IMG_SIZE, 512)
        assert t.fingerprint() == rb["fingerprint"]
        assert make_executor(plan, img, journal,
                             vdisk)._read_sentinel(f, IMG_SIZE) is None
    # real shrink judged from disk, not OBSERVED: device + donor
    # actually shrunk + OBSERVED lost -> rollback refused, no intent
    img, journal, vdisk, plan = fresh()
    try:
        make_executor(plan, img, journal, vdisk,
                      fault_hook=kill_at("before_fs_step")).execute()
    except SimulatedPowerLoss:
        pass
    with open(img, "r+b") as f:
        t = gpt_table.parse_gpt(f, IMG_SIZE, 512)
        entries = [gpt_table.GptEntry(
            e.index, e.type_guid, e.unique_guid, e.first_lba,
            e.first_lba + 48 * MIB // 512 - 1, e.attributes, e.name)
            if e.unique_guid == GUIDS[3] else e for e in t.entries]
        gpt_table.write_gpt(f, gpt_table.GptTable(
            t.disk_guid, entries, disk_size_bytes=IMG_SIZE,
            first_usable_lba=t.first_usable_lba,
            last_usable_lba=t.last_usable_lba,
            disk_signature=t.disk_signature,
            protective_mbr_bytes=t.protective_mbr_bytes))
    real_open = pe.open_target
    pe.open_target = lambda p, allow_device=False, size_bytes=None: \
        (open(p, "r+b", buffering=0), IMG_SIZE, True)
    try:
        expect_error(lambda: make_executor(
            plan, img, journal, vdisk,
            allow_journal_same_volume=True).rollback(),
            "actually shrunk", "7c device real-shrink rollback")
    finally:
        pe.open_target = real_open
    assert not Journal(str(journal)).has("ROLLBACK_INTENT")
    print("7 rollback staging ok")

    # ---- 11: GPT parse validation ---------------------------------------
    def patched_image(mutate_header=None, mutate_entries=None):
        seq[0] += 1
        img = td / f"gpt{seq[0]}.img"
        make_image(img)
        with open(img, "r+b") as f:
            t = gpt_table.parse_gpt(f, IMG_SIZE, 512)
            if mutate_entries:
                mutate_entries(t)
                array = t.entry_array_bytes()  # bypass write validation
                for off in (2 * 512, IMG_SIZE - 512 - len(array)):
                    f.seek(off)
                    f.write(array)
                # fix header entries-CRC + header CRC for both copies
                for hdr_off in (512, IMG_SIZE - 512):
                    f.seek(hdr_off)
                    hdr = bytearray(f.read(512))
                    struct.pack_into("<I", hdr, 88,
                                     gpt_table.crc32(t.entry_array_bytes()))
                    struct.pack_into("<I", hdr, 16, 0)
                    struct.pack_into("<I", hdr, 16,
                                     gpt_table.crc32(bytes(hdr[:92])))
                    f.seek(hdr_off)
                    f.write(bytes(hdr))
            if mutate_header:
                for hdr_off in (512, IMG_SIZE - 512):
                    f.seek(hdr_off)
                    hdr = bytearray(f.read(512))
                    mutate_header(hdr)
                    struct.pack_into("<I", hdr, 16, 0)
                    struct.pack_into("<I", hdr, 16,
                                     gpt_table.crc32(bytes(hdr[:92])))
                    f.seek(hdr_off)
                    f.write(bytes(hdr))
        return img

    def parse(img):
        with open(img, "rb") as f:
            return gpt_table.parse_gpt(f, IMG_SIZE, 512)

    img = patched_image(mutate_header=lambda h:
                        struct.pack_into("<I", h, 84, 64))  # entry_size
    expect_error(lambda: parse(img), "entry_size", "11a entry_size=64")
    img = patched_image(mutate_header=lambda h:
                        struct.pack_into("<I", h, 80, 0xFFFFFFFF))
    expect_error(lambda: parse(img), "entry_count", "11b huge count")
    with open(img, "rb") as f:  # check_gpt reports, never raises
        assert not gpt_table.check_gpt(f, IMG_SIZE, 512)["ok"]

    def overlap(t):
        t.entries[1].first_lba = t.entries[0].first_lba + 10
    img = patched_image(mutate_entries=overlap)
    expect_error(lambda: parse(img), "overlap", "11c overlapping entries")

    def dup_guid(t):
        t.entries[1].unique_guid = t.entries[0].unique_guid
    img = patched_image(mutate_entries=dup_guid)
    expect_error(lambda: parse(img), "duplicate unique GUID",
                 "11d duplicate GUID")
    print("11 gpt parse validation ok")

print("ALL PASS")
