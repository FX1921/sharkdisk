"""AOMEI feature-matrix tests: every implemented_virtual feature is
exercised on virtual image files; plan-only features check generated
scripts; research items check refusal/documentation. No real devices."""
import hashlib
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import aomei_features as af
import gpt_table
import partition_real as pr
from engine import Partition, VirtualDisk
from pe_executor import ExecutorError, range_hash

MIB = 1024 * 1024
GIB = 1024 ** 3

# --- matrix completeness ----------------------------------------------------
matrix = af.feature_matrix()
ids = [f["id"] for f in matrix]
assert len(ids) == len(set(ids)) >= 20
valid = {"implemented", "implemented_virtual", "implemented_plan",
         "research"}
for f in matrix:
    assert f["status"] in valid, f
    assert f["where"] and f["test"], f
for required in ("resize_move", "one_click_extend", "split", "merge",
                 "clone_disk", "migrate_os", "free_space",
                 "check_partition", "repair", "partition_recovery"):
    assert required in ids, required
print(f"feature matrix ok ({len(matrix)} features)")

with tempfile.TemporaryDirectory() as td:
    td = Path(td)

    # --- virtual create/format/delete/recovery/wipe/label ------------------
    vd = VirtualDisk(str(td / "vd.img"), 256).create([
        Partition("C", 1 * MIB, 100 * MIB, used=50 * MIB),
        Partition("D", 101 * MIB, 100 * MIB, used=40 * MIB)])
    e = af.create_partition(vd, "E", 32 * MIB)
    assert e.start >= 201 * MIB
    af.format_partition(vd, "E", "NTFS", label="Stuff")
    assert vd._get("E").fs == "NTFS" and vd._get("E").used == 0
    af.set_label_letter(vd, "E", label="Stuff2", letter="E")
    assert vd._get("E").letter == "E"
    try:
        af.set_label_letter(vd, "D", letter="E")
        raise AssertionError("duplicate letter must be refused")
    except ValueError:
        pass
    # delete metadata, then recovery scan finds the NTFS signature
    e_offset = vd._get("E").start
    af.delete_partition(vd, "E")
    found = af.scan_image_for_partitions(vd.path)
    assert any(c["offset"] == e_offset and c["fs"] == "NTFS"
               and c["size_bytes"] >= 32 * MIB - MIB for c in found), found
    print("create/format/delete/recovery-scan ok")

    af.wipe_partition(vd, "D", passes=2)
    assert vd._get("D").used == 0
    with open(vd.path, "rb") as f:
        f.seek(101 * MIB)
        assert f.read(MIB) == b"\x00" * MIB
    scan = af.surface_scan(vd.path)
    assert scan["ok"] and scan["scanned_bytes"] == 256 * MIB
    print("wipe/surface-scan ok")
    os.unlink(vd.path)
    os.unlink(vd.path + ".json")

    # --- real-layout plans: split/merge/align ------------------------------
    def rp(number, offset, size, letter=None, used=0, tg=pr.GPT_BASIC):
        return pr.RealPartition(number=number, offset=offset, size=size,
                                drive_letter=letter, fs="NTFS",
                                used_bytes=used, type_guid=tg,
                                unique_guid=f"guid-{number}")
    disk = pr.RealDisk(0, 500 * GIB, "GPT", serial="S1", partitions=[
        rp(1, MIB, 200 * GIB, "C", used=80 * GIB),
        rp(2, MIB + 200 * GIB, 200 * GIB, "D", used=0)])
    sp = af.plan_split(disk, "C", 120 * GIB)
    assert sp["ops"][1]["size"] == 80 * GIB
    try:
        af.plan_split(disk, "C", 10 * GIB)
        raise AssertionError("split below used floor must be refused")
    except pr.PlanError:
        pass
    mg = af.plan_merge(disk, "C", "D")
    assert mg["ops"][1]["to_size"] == 400 * GIB
    disk2 = pr.RealDisk(0, 500 * GIB, "GPT", serial="S1", partitions=[
        rp(1, MIB, 200 * GIB, "C", used=80 * GIB),
        rp(2, MIB + 200 * GIB, 200 * GIB, "D", used=5 * GIB)])
    try:
        af.plan_merge(disk2, "C", "D")
        raise AssertionError("merge with data in target must be refused")
    except pr.PlanError:
        pass
    legacy = pr.RealDisk(0, 100 * GIB, "GPT", serial="S2", partitions=[
        rp(1, 63 * 512, 50 * GIB, "C", used=10 * GIB)])
    al = af.plan_align(legacy, "C")
    assert al["ops"][0]["to_offset"] == MIB
    assert af.plan_align(disk, "C")["ops"] == []
    print("split/merge/align plans ok")

    # --- clone virtual -------------------------------------------------------
    src = td / "src.img"
    size = 128 * MIB
    with open(src, "wb") as f:
        f.truncate(size)
        f.seek(MIB)
        f.write(hashlib.sha256(b"payload").digest() * 4096)
    entries = [gpt_table.GptEntry(
        0, pr.GPT_BASIC, "cccccccc-0000-4000-8000-000000000001",
        MIB // 512, (64 * MIB) // 512 - 1, 0, "Data")]
    table = gpt_table.GptTable("cccccccc-0000-4000-8000-0000000000ff",
                               entries, disk_size_bytes=size)
    with open(src, "r+b") as f:
        gpt_table.write_gpt(f, table)
    dst, cjournal = td / "clone.img", td / "clone.journal"
    res = af.execute_clone_virtual(str(src), str(dst), str(cjournal))
    assert res["regenerated_guids"]["entries"] == 1
    with open(src, "rb") as sf, open(dst, "rb") as df:
        assert range_hash(sf, MIB, 63 * MIB) == range_hash(df, MIB, 63 * MIB)
        assert gpt_table.check_gpt(df, size, 512)["ok"]
        clone_table = gpt_table.parse_gpt(df, size, 512)
        assert clone_table.disk_guid != table.disk_guid
        assert clone_table.entries[0].unique_guid != \
            entries[0].unique_guid
    try:
        af.execute_clone_virtual(str(src), str(dst), str(cjournal))
        raise AssertionError("clone overwrite must be refused")
    except ExecutorError:
        pass
    clone_plan = af.plan_clone(disk, 500 * GIB)
    assert clone_plan["regenerate_guids"]
    try:
        af.plan_clone(disk, 10 * GIB)
        raise AssertionError("clone to tiny target must be refused")
    except pr.PlanError:
        pass
    for p in (src, dst, cjournal):
        os.unlink(p)
    print("clone ok")

    # --- migrate OS: plan + virtual execution ------------------------------
    esp, msr, win, rec = 32 * MIB, 16 * MIB, 256 * MIB, 32 * MIB
    offs, off = [], MIB
    for sz in (esp, msr, win, rec):
        offs.append(off)
        off += sz
    src_size = off + MIB
    bl_off = {"volume_status": "FullyDecrypted",
              "protection_status": "Off", "encryption_pct": 0,
              "lock_status": "Unlocked"}
    source = pr.RealDisk(0, src_size, "GPT", serial="SRC-1",
                         partitions=[
        pr.RealPartition(1, offs[0], esp, drive_letter=None, fs="FAT32",
                         used_bytes=10 * MIB, type_guid=pr.GPT_ESP,
                         unique_guid="esp-guid", name="System"),
        pr.RealPartition(2, offs[1], msr, type_guid=pr.GPT_MSR,
                         unique_guid="msr-guid", name="Reserved"),
        pr.RealPartition(3, offs[2], win, drive_letter="C", fs="NTFS",
                         used_bytes=100 * MIB, type_guid=pr.GPT_BASIC,
                         unique_guid="win-guid", is_boot=True,
                         bitlocker=dict(bl_off), name="Windows"),
        pr.RealPartition(4, offs[3], rec, fs="NTFS",
                         used_bytes=20 * MIB, type_guid=pr.GPT_RECOVERY,
                         unique_guid="rec-guid", name="Recovery")])
    target_size = 512 * MIB
    mig = af.plan_migrate_os(source, target_size,
                             windows_headroom=16 * MIB,
                             esp_min_bytes=32 * MIB,
                             windows_min_bytes=128 * MIB)
    roles = [p["role"] for p in mig["target_layout"]]
    assert roles == ["ESP", "MSR", "Windows", "Recovery"]
    win_part = mig["target_layout"][2]
    assert win_part["size"] > win  # grew into the bigger target
    assert "create partition efi" in mig["diskpart_script"]
    assert "de94bba4" in mig["diskpart_script"]
    assert any("bcdboot" in c for c in mig["bcdboot_commands"])
    try:
        af.plan_migrate_os(source, 128 * MIB, windows_headroom=16 * MIB,
                           esp_min_bytes=32 * MIB,
                           windows_min_bytes=128 * MIB)
        raise AssertionError("migrate to tiny target must be refused")
    except pr.PlanError:
        pass
    src_img = td / "mig-src.img"
    with open(src_img, "wb") as f:
        f.truncate(src_size)
        for i, (o, sz) in enumerate(zip(offs, (esp, msr, win, rec))):
            f.seek(o)
            f.write(hashlib.sha256(f"part{i}".encode()).digest() * 8192)
            f.seek(o + sz - MIB)
            f.write(hashlib.sha256(f"part{i}tail".encode()).digest() * 8192)
    dst_img, mjournal = td / "mig-dst.img", td / "mig.journal"
    mig_res = af.execute_migrate_virtual(mig, str(src_img), str(dst_img),
                                         str(mjournal))
    assert mig_res["gpt_ok"]
    with open(dst_img, "rb") as f:
        assert gpt_table.check_gpt(f, target_size, 512)["ok"]
        t = gpt_table.parse_gpt(f, target_size, 512)
        assert len(t.entries) == 4
        assert t.entries[0].type_guid == pr.GPT_ESP
    for p in (src_img, dst_img, mjournal):
        os.unlink(p)
    print("migrate OS plan+virtual execute ok")

    # --- GPT repair / convert / rebuild MBR ---------------------------------
    img = td / "conv.img"
    size = 128 * MIB
    with open(img, "wb") as f:
        f.truncate(size)
        f.seek(MIB)
        f.write(b"HELLO" * 1024)
    mbr = gpt_table.build_mbr(
        [{"offset": MIB, "size": 64 * MIB, "type": 0x07, "bootable": True},
         {"offset": 65 * MIB, "size": 32 * MIB, "type": 0x07}],
        disk_signature=0x1234ABCD)
    with open(img, "r+b") as f:
        f.write(mbr)
    rb = af.rebuild_mbr(str(img))
    assert rb["disk_signature_preserved"] == 0x1234ABCD
    conv = af.convert_mbr_to_gpt(str(img))
    assert conv["health"]["ok"] and conv["entries"] == 2
    with open(img, "rb") as f:
        f.seek(MIB)
        assert f.read(5) == b"HELLO"  # payload untouched by conversion
    # corrupt primary GPT header -> repair from backup
    with open(img, "r+b") as f:
        f.seek(512 + 40)
        f.write(b"\xff\xff\xff\xff")
    rep = af.repair_gpt(str(img))
    assert rep["repaired"] and rep["restored_from"] == "backup"
    assert rep["health"]["ok"]
    back = af.convert_gpt_to_mbr(str(img))
    assert back["partitions"] == 2
    with open(img, "rb") as f:
        m = gpt_table.parse_mbr(f)
        assert not m["protective"] and len(m["partitions"]) == 2
        f.seek(MIB)
        assert f.read(5) == b"HELLO"
    os.unlink(img)
    print("repair/convert/rebuild-mbr ok")

    # --- generated commands --------------------------------------------------
    assert af.chkdsk_commands(disk)[0]["readonly"] == "chkdsk C:"
    assert "Optimize-Volume" in af.optimize_commands(disk)[0]["command"]
    script = af.diskpart_label_letter_script(0, 3, letter="F", label="Data")
    assert "assign letter=F" in script
    print("command generation ok")

print("ALL PASS")
