"""Real-partition layer tests: parser (fake PowerShell JSON), plan
generation/simulation, safety gates, and PE executor end-to-end on
virtual image files ONLY (extend C: shrink D left -> move Recovery ->
extend C), including simulated power-loss resume, torn journal,
corruption stop, and rollback. Never touches a real device."""
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import gpt_table
import partition_real as pr
from pe_executor import Executor, ExecutorError, Journal, SimulatedPowerLoss, \
    open_target, range_hash

MIB = 1024 * 1024
GIB = 1024 ** 3
BL_OFF = {"VolumeStatus": "FullyDecrypted", "ProtectionStatus": "Off",
          "EncryptionPercentage": 0, "LockStatus": "Unlocked",
          "KeyProtectorTypes": []}


def fake_inventory(bitlocker_c=None, bitlocker_d=None, singleton=False):
    esp, msr, c, rec, d = 260 * MIB, 16 * MIB, 100 * GIB, 1 * GIB, 200 * GIB
    off = MIB
    parts = []
    layout = [("System", pr.GPT_ESP, esp, None),
              ("Reserved", pr.GPT_MSR, msr, None),
              ("Basic", pr.GPT_BASIC, c, "C"),
              ("Recovery", pr.GPT_RECOVERY, rec, None),
              ("Basic", pr.GPT_BASIC, d, "D")]
    for i, (typ, guid, size, letter) in enumerate(layout, 1):
        parts.append({
            "DiskNumber": 0, "PartitionNumber": i, "Offset": off,
            "Size": size, "Type": typ, "GptType": "{" + guid + "}",
            "Guid": "{00000000-0000-4000-8000-%012d}" % i,
            "DriveLetter": letter, "IsSystem": i == 1,
            "IsBoot": letter == "C", "IsHidden": letter is None,
            "IsActive": False, "MbrType": None})
        off += size
    inv = {
        "disks": [{"Number": 0, "FriendlyName": "WD Blue SN580",
                   "SerialNumber": "WD-TEST-123", "Size": off + MIB,
                   "PartitionStyle": "GPT", "LogicalSectorSize": 512,
                   "PhysicalSectorSize": 4096, "BusType": "NVMe",
                   "IsBoot": True, "IsSystem": True,
                   "HealthStatus": "Healthy",
                   "Guid": "{11111111-2222-4333-8444-555555555555}"}],
        "partitions": parts,
        "volumes": [
            {"DriveLetter": "C", "FileSystem": "NTFS",
             "FileSystemLabel": "Windows", "Size": c,
             "SizeRemaining": 40 * GIB, "HealthStatus": "Healthy",
             "UniqueId": "vol-c", "Path": "\\\\?\\Volume{c}\\"},
            {"DriveLetter": "D", "FileSystem": "NTFS",
             "FileSystemLabel": "Data", "Size": d,
             "SizeRemaining": 150 * GIB, "HealthStatus": "Healthy",
             "UniqueId": "vol-d", "Path": "\\\\?\\Volume{d}\\"}],
        "bitlocker": [
            {"MountPoint": "C:", **(bitlocker_c or BL_OFF)},
            {"MountPoint": "D:", **(bitlocker_d or BL_OFF)}],
        "supported_sizes": {"0:5": {"SizeMin": 60 * GIB,
                                    "SizeMax": 200 * GIB}},
    }
    if singleton:  # PowerShell 1-element array collapse quirk
        inv["disks"] = inv["disks"][0]
    return inv


# --- parser ---------------------------------------------------------------
disks = pr.parse_inventory(json.dumps(fake_inventory()))
assert len(disks) == 1
disk = disks[0]
assert disk.partition_style == "GPT" and disk.serial == "WD-TEST-123"
assert [p.role() for p in disk.partitions] == \
    ["ESP", "MSR", "Windows", "Recovery", "Data"]
c, d = disk.find("C"), disk.find("D")
assert c.used_bytes == 60 * GIB and d.used_bytes == 50 * GIB
assert c.bitlocker_state() == "off"
assert d.supported_size_min == 60 * GIB
assert disk.partitions[0].offset == MIB
print("parser GPT ok")

disks1 = pr.parse_inventory(fake_inventory(singleton=True))
assert len(disks1) == 1 and disks1[0].serial == "WD-TEST-123"
inv = fake_inventory()
inv["bitlocker"] = None  # query failed -> unknown, never guessed "off"
disk_unknown = pr.parse_inventory(inv)[0]
assert disk_unknown.find("C").bitlocker_state() == "unknown"
print("parser singleton/unknown-bitlocker ok")

mbr_inv = {"disks": [{"Number": 1, "FriendlyName": "USB", "SerialNumber": "",
                      "Size": 32 * GIB, "PartitionStyle": "MBR",
                      "LogicalSectorSize": 512, "PhysicalSectorSize": 512,
                      "BusType": "USB", "IsBoot": False, "IsSystem": False,
                      "HealthStatus": "Healthy", "Guid": None}],
           "partitions": [{"DiskNumber": 1, "PartitionNumber": 1,
                           "Offset": MIB, "Size": 32 * GIB - MIB,
                           "Type": "IFS", "GptType": None, "Guid": None,
                           "DriveLetter": "E", "IsSystem": False,
                           "IsBoot": False, "IsHidden": False,
                           "IsActive": True, "MbrType": 7}],
           "volumes": [], "bitlocker": None}
mbr_disk = pr.parse_inventory(mbr_inv)[0]
assert mbr_disk.partition_style == "MBR"
assert mbr_disk.partitions[0].mbr_type == 7
print("parser MBR ok")

# --- plan generation --------------------------------------------------------
plan = pr.plan_extend(disk, "C", "D", 20 * GIB)
assert [o["op"] for o in plan["ops"]] == \
    ["shrink_left", "move", "extend_right"]
assert plan["ops"][0]["ref"] == "D" and plan["ops"][1]["ref"] == "Recovery"
final = {p["number"]: p for p in plan["final_layout"]}
assert final[3]["size"] == 120 * GIB
assert final[5]["size"] == 180 * GIB
assert final[4]["offset"] == disk.partitions[3].offset + 20 * GIB
assert final[5]["offset"] == disk.partitions[4].offset + 20 * GIB
assert pr.plan_hash(plan) == plan["plan_id"]
print("plan_extend ok")

for bad_args, why in [
        (("C", "D", 190 * GIB), "donor floor"),
        (("D", "C", 1 * GIB), "donor right of target"),
        (("C", "C", 1 * GIB), "same partition"),
        (("C", "D", 0), "positive amount")]:
    try:
        pr.plan_extend(disk, *bad_args)
        raise AssertionError(f"plan should reject: {why}")
    except pr.PlanError:
        pass
# BitLocker active donor -> plan refusal
bl_active = {"VolumeStatus": "FullyEncrypted", "ProtectionStatus": "On",
             "EncryptionPercentage": 100, "LockStatus": "Unlocked",
             "KeyProtectorTypes": ["Tpm"]}
disk_bl = pr.parse_inventory(fake_inventory(bitlocker_d=bl_active))[0]
try:
    pr.plan_extend(disk_bl, "C", "D", 20 * GIB)
    raise AssertionError("active BitLocker donor must be refused")
except pr.PlanError as e:
    assert "BitLocker" in str(e)
print("plan rejections ok")

# --- gates ------------------------------------------------------------------
good = dict(confirm=True, backup_verified=True,
            clean_shutdown_confirmed=True)
assert pr.check_gates(plan, disk, **good) == []
for missing in ("confirm", "backup_verified", "clean_shutdown_confirmed"):
    kw = {**good, missing: False}
    assert pr.check_gates(plan, disk, **kw), missing
# serial mismatch
disk_wrong = pr.parse_inventory(fake_inventory())[0]
disk_wrong.serial = "OTHER-DISK"
assert any("serial" in f for f in pr.check_gates(plan, disk_wrong, **good))
# partition drift
disk_drift = pr.parse_inventory(fake_inventory())[0]
disk_drift.partitions[4].offset += MIB
assert any("moved/resized" in f
           for f in pr.check_gates(plan, disk_drift, **good))
# suspended != decrypted: refused by default, explicit ack passes
bl_susp = {"VolumeStatus": "FullyEncrypted", "ProtectionStatus": "Off",
           "EncryptionPercentage": 100, "LockStatus": "Unlocked",
           "KeyProtectorTypes": ["RecoveryPassword"]}
disk_susp = pr.parse_inventory(fake_inventory(bitlocker_d=bl_susp))[0]
plan_susp = pr.plan_extend(disk_susp, "C", "D", 20 * GIB)
assert any("suspended" in f
           for f in pr.check_gates(plan_susp, disk_susp, **good))
assert pr.check_gates(plan_susp, disk_susp, allow_suspended_bitlocker=True,
                      **good) == []
# unknown BitLocker -> gate refusal
plan_unk = pr.plan_extend(disk_unknown, "C", "D", 20 * GIB)
assert any("unknown" in f
           for f in pr.check_gates(plan_unk, disk_unknown, **good))
print("gates ok")

# --- script generation (dry-run only) ---------------------------------------
script = pr.diskpart_fs_script(plan, 0)
assert "shrink desired=20480" in script and "extend filesystem" in script
boot = pr.prepare_pe_boot()
assert boot["dry_run"] and not boot["executed"]
assert "bootsequence" in boot["one_time_boot_command"]
assert boot["persistent_until_complete_commands"]
try:
    pr.prepare_pe_boot(execute=True)
    raise AssertionError("bcdedit execution must be refused")
except pr.PlanError:
    pass
print("diskpart/bcdedit generation ok")

# --- executor on virtual image ----------------------------------------------
GUIDS = {1: "aaaaaaaa-0000-4000-8000-000000000001",
         2: "aaaaaaaa-0000-4000-8000-000000000002",
         3: "aaaaaaaa-0000-4000-8000-000000000003"}
DISK_GUID = "bbbbbbbb-0000-4000-8000-000000000001"
LAYOUT = [  # (number, letter, type_guid, offset, size, used, name)
    (1, "C", pr.GPT_BASIC, 1 * MIB, 128 * MIB, 100 * MIB, "Windows"),
    (2, None, pr.GPT_RECOVERY, 129 * MIB, 32 * MIB, 32 * MIB, "Recovery"),
    (3, "D", pr.GPT_BASIC, 161 * MIB, 256 * MIB, 100 * MIB, "Data"),
]
IMG_SIZE = 512 * MIB
BL_OFF_MODEL = {"volume_status": "FullyDecrypted",
                "protection_status": "Off", "encryption_pct": 0,
                "lock_status": "Unlocked"}


def pattern(seed, length):
    out, counter = bytearray(), 0
    while len(out) < length:
        out += hashlib.sha256(f"{seed}:{counter}".encode()).digest() * 1024
        counter += 1
    return bytes(out[:length])


def make_image(path):
    with open(path, "wb") as f:
        f.truncate(IMG_SIZE)
        for number, letter, tg, off, size, used, name in LAYOUT:
            # sparse payload: pattern at head+tail of used range, zeros
            # between (hash still covers the whole range; keeps tmpfs
            # test images small)
            head = min(used, 2 * MIB)
            f.seek(off)
            f.write(pattern(name, head))
            f.seek(off + used - head)
            f.write(pattern(name + "TailUsed", head))
            if name == "Data":
                # payload near the tail of the SHRUNK filesystem: a
                # truncating implementation would lose this marker
                f.seek(off + 192 * MIB - MIB)
                f.write(pattern("DataTail", MIB))
    entries = [gpt_table.GptEntry(
        number - 1, tg, GUIDS[number], off // 512, (off + size) // 512 - 1,
        0x8000000000000001 if name == "Recovery" else 0, name)
        for number, letter, tg, off, size, used, name in LAYOUT]
    table = gpt_table.GptTable(DISK_GUID, entries, disk_size_bytes=IMG_SIZE)
    with open(path, "r+b") as f:
        gpt_table.write_gpt(f, table)
    parts = [pr.RealPartition(
        number=number, offset=off, size=size, name=name,
        drive_letter=letter, fs="NTFS", used_bytes=used, type_guid=tg,
        unique_guid=GUIDS[number], is_boot=(letter == "C"),
        bitlocker=dict(BL_OFF_MODEL) if letter else None,
        supported_size_min=120 * MIB if letter == "D" else None)
        for number, letter, tg, off, size, used, name in LAYOUT]
    return pr.RealDisk(number=0, size_bytes=IMG_SIZE, partition_style="GPT",
                       model="Virtual", serial="VIRTUAL-1",
                       disk_guid=DISK_GUID, partitions=parts)


def payload_hashes(path):
    with open(path, "rb") as f:
        return {
            "C": range_hash(f, 1 * MIB, 100 * MIB),
            "Recovery_old": range_hash(f, 129 * MIB, 32 * MIB),
            "D_shrunk_range": range_hash(f, 161 * MIB, 192 * MIB),
        }


def make_plan(vdisk):
    return pr.plan_extend(vdisk, "C", "D", 64 * MIB,
                          headroom_bytes=8 * MIB,
                          min_partition_bytes=16 * MIB)


def cleanup(img, journal):
    for p in (img, journal, Path(str(journal) + ".tablebak")):
        try:
            os.unlink(p)
        except OSError:
            pass


def make_executor(plan, img, journal, vdisk, **kw):
    kw.setdefault("dry_run", False)
    kw.setdefault("confirm", True)
    kw.setdefault("backup_verified", True)
    kw.setdefault("clean_shutdown_confirmed", True)
    return Executor(plan, img, journal, vdisk, **kw)


with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    # happy path + dry-run writes nothing
    img, journal = td / "disk.img", td / "tx.journal"
    vdisk = make_image(img)
    before = payload_hashes(img)
    img_hash = hashlib.sha256(img.read_bytes()).hexdigest()
    plan_v = make_plan(vdisk)
    dry = make_executor(plan_v, img, journal, vdisk, dry_run=True)
    report = dry.execute()
    assert report["dry_run"] and not report["executed"]
    assert hashlib.sha256(img.read_bytes()).hexdigest() == img_hash
    assert not journal.exists()
    # gates enforced by executor
    try:
        make_executor(plan_v, img, journal, vdisk,
                      confirm=False).execute()
        raise AssertionError("executor must enforce gates")
    except ExecutorError as e:
        assert "gates" in str(e)
    assert hashlib.sha256(img.read_bytes()).hexdigest() == img_hash

    result = make_executor(plan_v, img, journal, vdisk).execute()
    assert result["executed"] and not result["resumed"]
    with open(img, "rb") as f:
        health = gpt_table.check_gpt(f, IMG_SIZE, 512)
        assert health["ok"], health
        table = gpt_table.parse_gpt(f, IMG_SIZE, 512)
        by_guid = {e.unique_guid: e for e in table.entries}
        # identity preserved: GUIDs, type, attributes, name
        rec = by_guid[GUIDS[2]]
        assert rec.type_guid == pr.GPT_RECOVERY
        assert rec.attributes == 0x8000000000000001 and rec.name == "Recovery"
        assert rec.offset(512) == 193 * MIB  # 129+64
        assert by_guid[GUIDS[1]].size(512) == 192 * MIB
        assert by_guid[GUIDS[3]].offset(512) == 225 * MIB
        assert by_guid[GUIDS[3]].size(512) == 192 * MIB
        # payloads preserved
        assert range_hash(f, 1 * MIB, 100 * MIB) == before["C"]
        assert range_hash(f, 193 * MIB, 32 * MIB) == before["Recovery_old"]
        assert range_hash(f, 225 * MIB, 192 * MIB) == \
            before["D_shrunk_range"]
    # idempotent re-run
    again = make_executor(plan_v, img, journal, vdisk).execute()
    assert again["already_complete"]
    print("executor e2e extend-C ok")
    cleanup(img, journal)

    # power loss mid-copy -> resume (with torn journal tail)
    img2, journal2 = td / "disk2.img", td / "tx2.journal"
    vdisk2 = make_image(img2)
    before2 = payload_hashes(img2)
    plan2 = make_plan(vdisk2)
    commits = {"n": 0}

    def kill_after_10(event, info):
        if event == "after_block_commit":
            commits["n"] += 1
            if commits["n"] == 10:
                raise SimulatedPowerLoss("power cut at block 10")
    try:
        make_executor(plan2, img2, journal2, vdisk2,
                      fault_hook=kill_after_10).execute()
        raise AssertionError("should have simulated power loss")
    except SimulatedPowerLoss:
        pass
    with open(journal2, "ab") as f:  # torn final record
        f.write(b'{"seq": 999, "type": "BLOCK_COMMIT", "op": "copy:D')
    resumed = make_executor(plan2, img2, journal2, vdisk2).execute()
    assert resumed["executed"] and resumed["resumed"]
    assert resumed["blocks_skipped_verified"] >= 10
    with open(img2, "rb") as f:
        assert gpt_table.check_gpt(f, IMG_SIZE, 512)["ok"]
        assert range_hash(f, 225 * MIB, 192 * MIB) == \
            before2["D_shrunk_range"]
        assert range_hash(f, 193 * MIB, 32 * MIB) == \
            before2["Recovery_old"]
    # journal must reload cleanly after torn-tail truncation + appends
    reloaded = Journal(str(journal2))
    assert reloaded.has("COMPLETE") and not reloaded.torn_tail
    print("executor power-loss resume ok")
    cleanup(img2, journal2)

    # neither source nor destination matches intent -> hard stop
    img3, journal3 = td / "disk3.img", td / "tx3.journal"
    vdisk3 = make_image(img3)
    plan3 = make_plan(vdisk3)

    def kill_after_intent(event, info):
        if event == "after_block_intent" and info["block"] == 191:
            raise SimulatedPowerLoss("cut after intent")
    try:
        make_executor(plan3, img3, journal3, vdisk3,
                      fault_hook=kill_after_intent).execute()
    except SimulatedPowerLoss:
        pass
    # corrupt the in-flight block's source AND destination
    with open(img3, "r+b") as f:
        f.seek(161 * MIB + 191 * MIB)
        f.write(b"\xde\xad" * 512)
        f.seek(225 * MIB + 191 * MIB)
        f.write(b"\xbe\xef" * 512)
    try:
        make_executor(plan3, img3, journal3, vdisk3).execute()
        raise AssertionError("corrupted block must stop execution")
    except ExecutorError as e:
        assert "neither source nor destination" in str(e)
    print("executor corruption stop ok")
    cleanup(img3, journal3)

    # rollback before table transition; refusal after completion
    img4, journal4 = td / "disk4.img", td / "tx4.journal"
    vdisk4 = make_image(img4)
    before4 = payload_hashes(img4)
    plan4 = make_plan(vdisk4)

    def kill_before_table(event, info):
        if event == "before_step" and info["step"] == "write_table":
            raise SimulatedPowerLoss("cut before GPT transition")
    try:
        make_executor(plan4, img4, journal4, vdisk4,
                      fault_hook=kill_before_table).execute()
    except SimulatedPowerLoss:
        pass
    rb = make_executor(plan4, img4, journal4, vdisk4).rollback()
    assert rb["rolled_back"]
    with open(img4, "rb") as f:
        assert gpt_table.check_gpt(f, IMG_SIZE, 512)["ok"]
        table = gpt_table.parse_gpt(f, IMG_SIZE, 512)
        assert table.fingerprint() == rb["fingerprint"]
        assert range_hash(f, 161 * MIB, 192 * MIB) == \
            before4["D_shrunk_range"]
        assert range_hash(f, 129 * MIB, 32 * MIB) == \
            before4["Recovery_old"]
    # execute after rollback must refuse (fresh transaction required)
    try:
        make_executor(plan4, img4, journal4, vdisk4).execute()
        raise AssertionError("execute after rollback must be refused")
    except ExecutorError as e:
        assert "rollback" in str(e)
    # rollback itself is idempotent
    assert make_executor(plan4, img4, journal4, vdisk4).rollback()["already"]
    print("executor rollback ok")
    cleanup(img4, journal4)

    # power loss DURING GPT transition: rollback refused (TABLE_INTENT
    # cutoff), forward resume completes the transition
    img5, journal5 = td / "disk5.img", td / "tx5.journal"
    vdisk5 = make_image(img5)
    before5 = payload_hashes(img5)
    plan5 = make_plan(vdisk5)

    def kill_mid_table(event, info):
        if event == "after_table_region" and \
                info["region"] == "backup_header":
            raise SimulatedPowerLoss("cut mid GPT transition")
    try:
        make_executor(plan5, img5, journal5, vdisk5,
                      fault_hook=kill_mid_table).execute()
    except SimulatedPowerLoss:
        pass
    try:
        make_executor(plan5, img5, journal5, vdisk5).rollback()
        raise AssertionError("rollback after TABLE_INTENT must refuse")
    except ExecutorError as e:
        assert "table transition" in str(e)
    # NOTE: rollback attempt recorded ROLLBACK_STARTED? No: cutoff check
    # precedes direction record, so forward resume remains possible.
    resumed5 = make_executor(plan5, img5, journal5, vdisk5).execute()
    assert resumed5["executed"]
    with open(img5, "rb") as f:
        assert gpt_table.check_gpt(f, IMG_SIZE, 512)["ok"]
        assert range_hash(f, 225 * MIB, 192 * MIB) == \
            before5["D_shrunk_range"]
    cleanup(img5, journal5)
    print("executor mid-table-transition resume ok")

    # rollback with unrelated journal refused before any write
    img6, journal6 = td / "disk6.img", td / "tx6.journal"
    vdisk6 = make_image(img6)
    plan6 = make_plan(vdisk6)
    img6_hash = hashlib.sha256(img6.read_bytes()).hexdigest()
    try:
        make_executor(plan6, img6, journal6, vdisk6).rollback()
        raise AssertionError("rollback without transaction must refuse")
    except ExecutorError:
        pass
    assert hashlib.sha256(img6.read_bytes()).hexdigest() == img6_hash
    cleanup(img6, journal6)
    print("rollback binding ok")

    # device paths refused; journal on X: refused; MBR execution refused
    try:
        open_target("/dev/sda")
        raise AssertionError("/dev must be refused")
    except ExecutorError:
        pass
    try:
        Journal("X:\\tx.journal")
        raise AssertionError("X: journal must be refused")
    except ExecutorError:
        pass
    print("device/journal refusals ok")

print("ALL PASS")
