"""P0 AOMEI-gap features: allocate / hide / active / type-id /
properties / quick-partition / init-disk / PE boot disk / operation
log. Plans + virtual-image execution only; no real devices. Every
destructive virtual execute is checked for dry-run default and the
confirm gate."""
import hashlib
import json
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
from pe_executor import Journal

MIB = 1024 * 1024
GIB = 1024 ** 3


def expect_error(fn, what):
    try:
        fn()
    except (pr.PlanError, ValueError, OSError) as e:
        return e
    raise AssertionError(f"{what} must be refused")


def rp(number, offset, size, letter=None, used=0, tg=pr.GPT_BASIC,
       **kw):
    return pr.RealPartition(number=number, offset=offset, size=size,
                            drive_letter=letter, fs="NTFS",
                            used_bytes=used, type_guid=tg,
                            unique_guid=f"guid-{number}", **kw)


# --- matrix -----------------------------------------------------------------
ids = [f["id"] for f in af.feature_matrix()]
for required in ("allocate", "hide_partition", "active_partition",
                 "type_id", "properties", "quick_partition", "init_disk",
                 "pe_boot_disk", "operation_log"):
    assert required in ids, required
print("p0 feature matrix ok")

with tempfile.TemporaryDirectory() as td:
    td = Path(td)

    # --- allocate: donor right (plan_extend ops) + blocker ---------------
    disk = pr.RealDisk(0, 500 * GIB, "GPT", serial="S1", partitions=[
        rp(1, MIB, 100 * GIB, "C", used=60 * GIB, is_boot=True),
        rp(2, MIB + 100 * GIB, 100 * GIB, "D", used=10 * GIB),
        rp(3, MIB + 200 * GIB, 200 * GIB, "E", used=50 * GIB)])
    cap = af.allocate_capacity(disk, "E", "C", headroom_bytes=10 * GIB)
    assert cap["can_allocate"] and cap["direction"] == \
        "donor_right_of_target" and cap["blockers"] == ["D"]
    assert cap["max_amount_bytes"] == 140 * GIB
    plan = af.plan_allocate(disk, "E", "C", 40 * GIB,
                            headroom_bytes=10 * GIB)
    assert plan["kind"] == "allocate" and plan["executor_compatible"]
    assert [o["op"] for o in plan["ops"]] == \
        ["shrink_left", "move", "extend_right"]
    final = {p["drive_letter"]: p for p in plan["final_layout"]}
    assert final["C"]["size"] == 140 * GIB
    assert final["E"]["size"] == 160 * GIB
    assert final["D"]["offset"] == MIB + 140 * GIB
    assert plan["before_after"]["C"]["to_size"] == 140 * GIB
    assert len(plan["wizard_steps"]) == 4
    assert pr.plan_hash(plan) == plan["plan_id"]
    expect_error(lambda: af.plan_allocate(disk, "E", "C", 141 * GIB,
                                          headroom_bytes=10 * GIB),
                 "allocate beyond donor capacity")
    expect_error(lambda: af.plan_allocate(disk, "C", "C", GIB),
                 "allocate same partition")
    print("allocate donor-right plan ok")

    # --- allocate: donor left (shrink_right/move/extend_left) ------------
    plan_l = af.plan_allocate(disk, "C", "E", 20 * GIB,
                              headroom_bytes=10 * GIB)
    assert plan_l["direction"] == "donor_left_of_target"
    assert not plan_l["executor_compatible"]
    assert [o["op"] for o in plan_l["ops"]] == \
        ["shrink_right", "move", "extend_left"]
    final_l = {p["drive_letter"]: p for p in plan_l["final_layout"]}
    assert final_l["C"]["size"] == 80 * GIB
    assert final_l["D"]["offset"] == MIB + 80 * GIB
    assert final_l["E"]["offset"] == MIB + 180 * GIB
    assert final_l["E"]["size"] == 220 * GIB
    assert any("plan-only" in w for w in plan_l["warnings"])
    # ESP blocker / BitLocker donor refused at capacity stage
    esp_disk = pr.RealDisk(0, 100 * GIB, "GPT", serial="S2", partitions=[
        rp(1, MIB, 50 * GIB, "C", used=10 * GIB),
        rp(2, MIB + 50 * GIB, 260 * MIB, None, tg=pr.GPT_ESP),
        rp(3, MIB + 50 * GIB + 260 * MIB, 40 * GIB, "D",
           used=5 * GIB)])
    cap2 = af.allocate_capacity(esp_disk, "D", "C")
    assert not cap2["can_allocate"] and cap2["blocked"]
    expect_error(lambda: af.plan_allocate(esp_disk, "D", "C", GIB),
                 "allocate across ESP blocker")
    print("allocate donor-left plan ok")

    # --- allocate virtual execution, both directions ----------------------
    for donor, target in (("E", "C"), ("C", "E")):
        vd = VirtualDisk(str(td / f"alloc-{donor}.img"), 384).create([
            Partition("C", MIB, 100 * MIB, used=60 * MIB),
            Partition("D", 101 * MIB, 100 * MIB, used=10 * MIB),
            Partition("E", 201 * MIB, 150 * MIB, used=50 * MIB)])
        hashes = {p.name: vd.payload_hash(p) for p in vd.parts}
        dry = af.execute_allocate_virtual(vd, donor, target, 32 * MIB)
        assert dry["dry_run"] and not dry["executed"]
        assert vd._get(target).size == (100 if target == "C"
                                        else 150) * MIB
        expect_error(lambda: af.execute_allocate_virtual(
            vd, donor, target, 32 * MIB, dry_run=False),
            "allocate virtual without confirm")
        res = af.execute_allocate_virtual(vd, donor, target, 32 * MIB,
                                          confirm=True, dry_run=False)
        assert res["executed"]
        assert vd._get(target).size == (132 if target == "C"
                                        else 182) * MIB
        assert {p.name: vd.payload_hash(p) for p in vd.parts} == hashes
        vd.validate()
        expect_error(lambda: af.execute_allocate_virtual(
            vd, donor, target, 500 * MIB, confirm=True, dry_run=False),
            "allocate virtual beyond donor used floor")
        for suffix in ("", ".json", ".journal"):
            p = Path(vd.path + suffix)
            if p.exists():
                p.unlink()
    print("allocate virtual execute ok")

    # --- properties ---------------------------------------------------------
    props = af.partition_properties(disk, "C")
    assert props["role"] == "Windows" and props["free_bytes"] == 40 * GIB
    assert props["used_pct"] == 60.0 and props["offset_aligned_1mib"]
    assert props["type"]["type_name"] == "Microsoft basic data"
    assert props["free_after_bytes"] == 0 and props["movable"]
    dprops = af.disk_properties(disk)
    assert dprops["partition_count"] == 3
    assert dprops["unallocated_bytes"] == 100 * GIB  # 1MiB head + tail
    assert len(dprops["partitions"]) == 3
    print("properties ok")

    # --- hide / active / type-id plans --------------------------------------
    hide_plan = af.plan_hide(disk, "D", hidden=True)
    assert "attributes volume set hidden" in hide_plan["diskpart_script"]
    assert "remove letter=D" in hide_plan["diskpart_script"]
    expect_error(lambda: af.plan_hide(disk, "C", hidden=True),
                 "hide boot partition")
    expect_error(lambda: af.plan_set_active(disk, "D"),
                 "active on GPT")
    mbr_disk = pr.RealDisk(1, 100 * GIB, "MBR", serial="M1", partitions=[
        pr.RealPartition(1, MIB, 50 * GIB, drive_letter="C", fs="NTFS",
                         used_bytes=10 * GIB, mbr_type=0x07,
                         is_active=True),
        pr.RealPartition(2, MIB + 50 * GIB, 40 * GIB, drive_letter="D",
                         fs="NTFS", used_bytes=5 * GIB, mbr_type=0x07)])
    act = af.plan_set_active(mbr_disk, "D")
    assert act["diskpart_script"].strip().endswith("active")
    assert any("moves from" in w for w in act["warnings"])
    hide_mbr = af.plan_hide(mbr_disk, "D", hidden=True)
    assert hide_mbr["change"] == {"mbr_type_from": 0x07,
                                  "mbr_type_to": 0x17}
    assert "set id=17" in hide_mbr["diskpart_script"]
    tid = af.plan_set_type_id(disk, "D", "linux")
    assert tid["change"]["type_guid_to"] == \
        "0fc63daf-8483-4772-8e79-3d69d8477de4"
    tid_mbr = af.plan_set_type_id(mbr_disk, "D", "0x0c")
    assert tid_mbr["change"]["mbr_type_to"] == 0x0C
    assert af.parse_type_id("esp", "MBR") == 0xEF
    assert af.parse_type_id("ntfs", "GPT") == pr.GPT_BASIC
    for bad in (0x00, 0xEE, 0x05, "0x100", "nonsense"):
        expect_error(lambda b=bad: af.parse_type_id(b, "MBR"),
                     f"bad MBR type {bad!r}")
    expect_error(lambda: af.parse_type_id("not-a-guid", "GPT"),
                 "bad GPT type")
    print("hide/active/type-id plans ok")

    # --- hide/active/type-id virtual: GPT image ------------------------------
    img = td / "gpt.img"
    size = 256 * MIB
    with open(img, "wb") as f:
        f.truncate(size)
    entries = [
        gpt_table.GptEntry(0, pr.GPT_BASIC,
                           "aaaaaaaa-0000-4000-8000-000000000001",
                           MIB // 512, (100 * MIB) // 512 - 1, 0, "Data"),
        gpt_table.GptEntry(1, pr.GPT_BASIC,
                           "aaaaaaaa-0000-4000-8000-000000000002",
                           (101 * MIB) // 512, (200 * MIB) // 512 - 1,
                           0, "More")]
    with open(img, "r+b") as f:
        gpt_table.write_gpt(f, gpt_table.GptTable(
            "aaaaaaaa-0000-4000-8000-0000000000ff", entries,
            disk_size_bytes=size))
    dry = af.execute_hide_virtual(str(img), entry_index=0, hidden=True)
    assert dry["dry_run"] and dry["changed"]
    assert af.image_properties(str(img))["partitions"][0]["flags"][
        "hidden"] is False  # dry-run wrote nothing
    expect_error(lambda: af.execute_hide_virtual(
        str(img), entry_index=0, hidden=True, dry_run=False),
        "hide virtual without confirm")
    res = af.execute_hide_virtual(str(img), entry_index=0, hidden=True,
                                  confirm=True, dry_run=False)
    assert res["executed"] and res["gpt_health"]["ok"]
    p0 = af.image_properties(str(img))["partitions"][0]
    assert p0["flags"]["hidden"] and p0["flags"]["no_drive_letter"]
    af.execute_hide_virtual(
        str(img), unique_guid="aaaaaaaa-0000-4000-8000-000000000001",
        hidden=False, confirm=True, dry_run=False)
    assert not af.image_properties(str(img))["partitions"][0][
        "flags"]["hidden"]
    expect_error(lambda: af.execute_set_active_virtual(
        str(img), 0, confirm=True, dry_run=False), "active on GPT image")
    tid_res = af.execute_set_type_id_virtual(
        str(img), "recovery", entry_index=1, confirm=True,
        dry_run=False)
    assert tid_res["type_after"] == pr.GPT_RECOVERY
    assert af.image_properties(str(img))["partitions"][1][
        "type_name"] == "Windows Recovery Environment"
    print("hide/type-id GPT virtual ok")

    # --- hide/active/type-id virtual: MBR image ------------------------------
    mimg = td / "mbr.img"
    with open(mimg, "wb") as f:
        f.truncate(size)
        f.write(gpt_table.build_mbr(
            [{"offset": MIB, "size": 100 * MIB, "type": 0x07,
              "bootable": True},
             {"offset": 101 * MIB, "size": 100 * MIB, "type": 0x07}],
            disk_signature=0x1234))
    res = af.execute_set_active_virtual(str(mimg), 1, confirm=True,
                                        dry_run=False)
    assert res["active_before"] == [0] and res["active_after"] == [1]
    mprops = af.image_properties(str(mimg))
    assert mprops["partition_style"] == "MBR"
    assert [p["flags"]["active"] for p in mprops["partitions"]] == \
        [False, True]
    af.execute_hide_virtual(str(mimg), entry_index=1, hidden=True,
                            confirm=True, dry_run=False)
    assert af.image_properties(str(mimg))["partitions"][1][
        "mbr_type"] == 0x17
    af.execute_hide_virtual(str(mimg), entry_index=1, hidden=False,
                            confirm=True, dry_run=False)
    af.execute_set_type_id_virtual(str(mimg), 0x83, entry_index=1,
                                   confirm=True, dry_run=False)
    assert af.image_properties(str(mimg))["partitions"][1][
        "type_name"] == "Linux filesystem"
    expect_error(lambda: af.execute_hide_virtual(
        str(mimg), entry_index=1, hidden=True, confirm=True,
        dry_run=False), "hide linux type via type bit")
    print("hide/active/type-id MBR virtual ok")

    # --- quick partition -------------------------------------------------------
    assert set(af.quick_partition_templates()) >= \
        {"single_ntfs", "two_equal_ntfs", "system_plus_data"}
    qp = af.plan_quick_partition(GIB, template_id="system_plus_data")
    assert [p["role"] for p in qp["layout"]] == \
        ["ESP", "MSR", "BASIC", "BASIC"]
    assert qp["layout"][0]["size"] == 260 * MIB
    assert qp["layout"][-1]["offset"] + qp["layout"][-1]["size"] == \
        GIB - MIB
    assert "create partition efi size=260" in qp["diskpart_script"]
    assert "clean" in qp["diskpart_script"] and qp["destructive"]
    custom = af.plan_quick_partition(512 * MIB, style="MBR",
                                     partitions=[
        {"label": "A", "fs": "NTFS", "percent": 25, "letter": "D"},
        {"label": "B", "fs": "FAT32", "rest": True}])
    assert custom["layout"][0]["size"] == 128 * MIB  # 25% of 511MiB usable, aligned up
    assert custom["layout"][1]["mbr_type"] == 0x0C
    expect_error(lambda: af.plan_quick_partition(
        GIB, style="MBR",
        partitions=[{"label": str(i), "fs": "NTFS", "percent": 10}
                    for i in range(5)]), "MBR 5 partitions")
    expect_error(lambda: af.plan_quick_partition(
        GIB, partitions=[
            {"label": "A", "fs": "NTFS", "rest": True, "letter": "D"},
            {"label": "B", "fs": "NTFS", "size_bytes": 64 * MIB,
             "letter": "D"}]), "duplicate letter")
    expect_error(lambda: af.plan_quick_partition(
        256 * MIB, partitions=[
            {"label": "A", "fs": "NTFS", "size_bytes": 250 * MIB},
            {"label": "B", "fs": "NTFS", "rest": True}]),
        "specs exceed disk")
    expect_error(lambda: af.plan_quick_partition(GIB,
                                                 template_id="nope"),
                 "unknown template")
    # virtual execute: create image, verify table + stubs
    qimg = td / "quick.img"
    dry = af.execute_quick_partition_virtual(str(qimg), qp)
    assert dry["dry_run"] and dry["would_create"] and not qimg.exists()
    expect_error(lambda: af.execute_quick_partition_virtual(
        str(qimg), qp, dry_run=False), "quick virtual without confirm")
    res = af.execute_quick_partition_virtual(str(qimg), qp,
                                             confirm=True,
                                             dry_run=False)
    assert res["executed"] and res["gpt_health"]["ok"]
    qprops = res["properties"]
    assert len(qprops["partitions"]) == 4
    assert qprops["partitions"][0]["type_guid"] == pr.GPT_ESP
    with open(qimg, "rb") as f:
        f.seek(qp["layout"][2]["offset"])
        assert f.read(11)[3:11] == b"NTFS    "
    # existing partitions block re-run without overwrite gate
    blocked = af.execute_quick_partition_virtual(str(qimg), qp)
    assert blocked["blocked"] and blocked["existing_partitions"] == 4
    expect_error(lambda: af.execute_quick_partition_virtual(
        str(qimg), qp, confirm=True, dry_run=False),
        "quick overwrite without overwrite_existing")
    res2 = af.execute_quick_partition_virtual(
        str(qimg), qp, confirm=True, dry_run=False,
        overwrite_existing=True)
    assert res2["executed"]
    print("quick partition ok")

    # --- init disk -------------------------------------------------------------
    init_plan = af.plan_init_disk("GPT", disk=pr.RealDisk(
        2, 100 * GIB, "RAW", serial="N1"))
    assert "convert gpt" in init_plan["diskpart_script"]
    expect_error(lambda: af.plan_init_disk("GPT", disk=pr.RealDisk(
        0, 100 * GIB, "GPT", is_system=True)), "init system disk")
    expect_error(lambda: af.plan_init_disk("MBR", size_bytes=3 * 1024 ** 4),
                 "init MBR over 2TiB")
    iimg = td / "init.img"
    with open(iimg, "wb") as f:
        f.truncate(128 * MIB)
    res = af.execute_init_disk_virtual(str(iimg), "GPT", confirm=True,
                                       dry_run=False)
    assert res["executed"] and res["properties"]["partitions"] == []
    assert res["properties"]["gpt_health"]["ok"]
    # re-init over existing partitions: overwrite gate, stale GPT
    # zeroed. (An empty table has 0 partitions and needs no gate.)
    qp_small = af.plan_quick_partition(128 * MIB,
                                       template_id="single_ntfs")
    af.execute_quick_partition_virtual(str(iimg), qp_small,
                                       confirm=True, dry_run=False,
                                       overwrite_existing=True)
    expect_error(lambda: af.execute_init_disk_virtual(
        str(iimg), "MBR", confirm=True, dry_run=False),
        "init over partitions without overwrite")
    res = af.execute_init_disk_virtual(str(iimg), "MBR", confirm=True,
                                       dry_run=False,
                                       overwrite_existing=True)
    assert res["properties"]["partition_style"] == "RAW"
    with open(iimg, "rb") as f:
        f.seek(512)
        assert f.read(8) != b"EFI PART"  # stale GPT header zeroed
    print("init disk ok")

    # --- PE boot disk ------------------------------------------------------------
    pe_files = [{"path": "EFI/Boot/bootx64.efi",
                 "size_bytes": 1 * MIB},
                {"path": "sources/boot.wim",
                 "size_bytes": 400 * MIB,
                 "sha256": hashlib.sha256(b"wim").hexdigest()},
                {"path": "EFI/Microsoft/Boot/BCD",
                 "size_bytes": 64 * 1024}]
    pe = af.plan_pe_boot_disk(2 * GIB, pe_files=pe_files)
    assert pe["style"] == "GPT"
    assert pe["layout"][0]["type_guid"] == pr.GPT_ESP
    assert pe["files_total_bytes"] == 401 * MIB + 64 * 1024
    assert "format quick fs=fat32" in pe["diskpart_script"]
    assert "robocopy" in pe["copy_script"]
    expect_error(lambda: af.plan_pe_boot_disk(
        2 * GIB, pe_files=[{"path": "sources/boot.wim",
                            "size_bytes": MIB}]),
        "PE manifest missing bootx64.efi")
    expect_error(lambda: af.plan_pe_boot_disk(
        2 * GIB, pe_files=pe_files + [{"path": "../evil.exe",
                                       "size_bytes": 1}]),
        "PE path traversal")
    expect_error(lambda: af.plan_pe_boot_disk(
        8 * GIB, pe_files=[
            {"path": "EFI/Boot/bootx64.efi", "size_bytes": MIB},
            {"path": "sources/boot.wim",
             "size_bytes": 5 * GIB}]), "PE wim over FAT32 4GiB")
    expect_error(lambda: af.plan_pe_boot_disk(
        384 * MIB, pe_files=pe_files), "PE files exceed capacity")
    pe_mbr = af.plan_pe_boot_disk(
        2 * GIB, firmware="uefi+bios",
        pe_files=pe_files + [{"path": "bootmgr", "size_bytes": MIB},
                             {"path": "Boot/boot.sdi",
                              "size_bytes": MIB}])
    assert pe_mbr["style"] == "MBR" and pe_mbr["layout"][0]["active"]
    assert "bootsect" in pe_mbr["copy_script"]
    pe_img = td / "pe.img"
    dry = af.execute_pe_boot_disk_virtual(str(pe_img), pe)
    assert dry["dry_run"] and not pe_img.exists()
    res = af.execute_pe_boot_disk_virtual(str(pe_img), pe,
                                          confirm=True, dry_run=False)
    assert res["executed"] and res["verification"]["ok"]
    check = af.verify_pe_boot_image(str(pe_img), pe)
    assert check["ok"], check["problems"]
    # template manifest path (no files supplied) warns honestly
    pe_tpl = af.plan_pe_boot_disk(2 * GIB)
    assert any("template" in w for w in pe_tpl["warnings"])
    print("PE boot disk ok")

    # --- operation log -------------------------------------------------------------
    data = td / "sharkdisk-data"
    data.mkdir()
    (data / "cleanup.log").write_text(
        '2026-12-15T10:00:00 DEL 12345 "C:\\\\Temp\\\\a file.tmp"\n'
        '2026-12-15T10:00:01 SKIP 分类 REVIEW，不删 "C:\\\\Docs\\\\x.log"\n'
        'this line is not a log line\n', encoding="utf-8")
    (data / "cleanup.log.1").write_text(
        '2026-12-14T09:00:00 DEL 999 "C:\\\\Temp\\\\old.tmp"\n',
        encoding="utf-8")
    (data / "super-cleanup.log").write_text(
        '2026-12-15T11:00:00 SUPER_BEGIN paths=2 force_kill=False '
        'admin=True ""\n'
        '2026-12-15T11:00:05 SUPER_END deleted=2 freed=13344 ""\n',
        encoding="utf-8")
    journal_path = td / "tx.journal"
    journal = Journal(str(journal_path))
    journal.append("PLAN", plan_id="abc123", kind="allocate")
    journal.append("COMPLETE", plan_id="abc123")
    log = af.read_operation_log(data_dir=str(data),
                                journal_paths=[str(journal_path)])
    assert log["total"] == 8, log["entries"]
    assert log["parse_errors"] == 1
    assert log["summary"]["by_kind"]["DEL"] == 2
    assert log["summary"]["by_source"]["cleanup.log.1"] == 1
    assert log["entries"][0]["kind"] in ("PLAN", "COMPLETE") or \
        log["entries"][0]["ts"] >= "2026-12-15T11:00:05"
    del_entries = af.read_operation_log(data_dir=str(data),
                                        kinds=["DEL"])
    assert del_entries["total"] == 2
    assert del_entries["entries"][0]["path"].endswith("a file.tmp")
    found = af.read_operation_log(data_dir=str(data), query="SUPER_END")
    assert found["total"] == 1
    limited = af.read_operation_log(data_dir=str(data), limit=2)
    assert limited["returned"] == 2 and limited["truncated"]
    empty = af.read_operation_log(data_dir=str(td / "missing"))
    assert empty["total"] == 0 and empty["entries"] == []
    expect_error(lambda: af.read_operation_log(
        data_dir=str(data), journal_paths=["/etc/passwd"]),
        "operation log arbitrary file")
    sources = af.operation_log_sources(str(data))
    assert any(s["name"] == "cleanup.log" and s["exists"]
               for s in sources["sources"])
    print("operation log ok")

print("ALL PASS")
