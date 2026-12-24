"""P1 features: duplicate finder, SSD secure erase gate, WinToGo,
NTFS->FAT32 rebuild. Virtual/temp only, nothing touches a real disk."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import aomei_features as af
from engine import Partition, VirtualDisk
import partition_real as pr

MIB = 1024 * 1024


def expect_error(fn, label):
    try:
        fn()
    except (pr.PlanError, af.ExecutorError, ValueError, KeyError):
        print("refused ok:", label)
        return
    raise AssertionError(f"expected refusal: {label}")


def test_duplicates(tmp):
    root = os.path.join(tmp, "dups")
    os.makedirs(os.path.join(root, "sub"))
    payload = b"A" * 200000
    for rel in ("a.bin", "sub/b.bin", "sub/c.bin"):
        with open(os.path.join(root, rel), "wb") as f:
            f.write(payload)
    # Same size, same head/tail, different middle: must NOT group.
    tricky = bytearray(payload)
    tricky[100000] = ord("B")
    with open(os.path.join(root, "tricky.bin"), "wb") as f:
        f.write(bytes(tricky))
    with open(os.path.join(root, "unique.bin"), "wb") as f:
        f.write(b"unique")
    os.symlink(os.path.join(root, "a.bin"), os.path.join(root, "link.bin"))
    scan = af.find_duplicates([root])
    assert scan["group_count"] == 1, scan
    g = scan["groups"][0]
    assert g["count"] == 3 and g["reclaimable_bytes"] == 400000
    assert scan["skipped_symlinks"] == 1
    assert all("tricky" not in f["path"] for f in g["files"])
    print("duplicate scan ok", g["keeper_suggestion"])

    plan = af.plan_duplicate_cleanup(scan)
    assert plan["delete_count"] == 2
    dry = af.execute_duplicate_cleanup(plan)
    assert dry["executed"] is False and len(dry["would_delete"]) == 2
    expect_error(lambda: af.execute_duplicate_cleanup(
        plan, confirm="true", dry_run=False), "string confirm")
    # Delete-all-copies refused.
    expect_error(lambda: af.plan_duplicate_cleanup(
        scan, [f["path"] for f in g["files"]]), "delete all copies")
    # Change one planned file after scan: it must be skipped.
    victim = plan["delete"][0]["path"]
    with open(victim, "ab") as f:
        f.write(b"changed")
    res = af.execute_duplicate_cleanup(plan, confirm=True, dry_run=False)
    assert len(res["deleted"]) == 1 and len(res["skipped"]) == 1, res
    assert os.path.exists(g["keeper_suggestion"])
    assert os.path.exists(victim)
    print("duplicate cleanup ok", res["reclaimed_bytes"])


def test_secure_erase(tmp):
    nvme = af.plan_secure_erase(
        {"model": "X", "media_type": "SSD", "bus": "NVMe",
         "size_bytes": 512 * 1024 ** 3, "sanitize_supported": True})
    assert nvme["method"] == "nvme_sanitize" and not nvme["blocked"]
    sata = af.plan_secure_erase(
        {"media_type": "SSD", "bus": "SATA",
         "secure_erase_supported": True})
    assert sata["method"] == "ata_secure_erase_enhanced"
    sysdisk = af.plan_secure_erase(
        {"media_type": "SSD", "bus": "NVMe", "is_system": True})
    assert sysdisk["blocked"]
    usb = af.plan_secure_erase({"media_type": "SSD", "bus": "USB"})
    assert usb["blocked"] and usb["method"] == "overwrite_fallback"
    frozen = af.plan_secure_erase(
        {"media_type": "SSD", "bus": "SATA", "frozen": True})
    assert any("frozen" in b for b in frozen["blocked"])
    print("secure erase plans ok")

    img = os.path.join(tmp, "erase.img")
    with open(img, "wb") as f:
        f.write(b"\x5a" * (4 * MIB))
    dry = af.execute_secure_erase_virtual(img)
    assert dry["executed"] is False and dry["would_zero_bytes"] == 4 * MIB
    expect_error(lambda: af.execute_secure_erase_virtual(
        img, confirm=True, dry_run=False, confirm_phrase="erase",
        backup_ack=True, power_ack=True), "wrong phrase")
    expect_error(lambda: af.execute_secure_erase_virtual(
        img, confirm=True, dry_run=False,
        confirm_phrase=af.SECURE_ERASE_PHRASE,
        backup_ack=True, power_ack=False), "missing power ack")
    res = af.execute_secure_erase_virtual(
        img, confirm=True, dry_run=False,
        confirm_phrase=af.SECURE_ERASE_PHRASE,
        backup_ack=True, power_ack=True)
    assert res["verified_all_zero"]
    with open(img, "rb") as f:
        assert f.read().strip(b"\x00") == b""
    expect_error(lambda: af.execute_secure_erase_virtual(
        "/dev/sda", confirm=True, dry_run=False,
        confirm_phrase=af.SECURE_ERASE_PHRASE,
        backup_ack=True, power_ack=True), "device path")
    print("secure erase virtual ok")


def test_wintogo(tmp):
    plan = af.plan_wintogo(64 * 1024 ** 3, firmware="uefi")
    assert plan["style"] == "GPT" and len(plan["layout"]) == 3
    assert "dism /Apply-Image" in plan["apply_script"]
    assert "bcdboot" in plan["apply_script"]
    bios = af.plan_wintogo(32 * 1024 ** 3, firmware="bios")
    assert bios["style"] == "MBR" and bios["layout"][0]["active"]
    expect_error(lambda: af.plan_wintogo(8 * 1024 ** 3), "too small")
    expect_error(lambda: af.plan_wintogo(
        32 * 1024 ** 3, windows_image_bytes=40 * 1024 ** 3),
        "image does not fit")
    img = os.path.join(tmp, "wintogo.img")
    dry = af.execute_wintogo_virtual(img, plan)
    assert dry["executed"] is False and dry["would_create"]
    expect_error(lambda: af.execute_wintogo_virtual(
        img, plan, confirm="yes", dry_run=False), "string confirm")
    res = af.execute_wintogo_virtual(img, plan, confirm=True,
                                     dry_run=False)
    assert res["executed"] and res["properties"]["partition_style"] == "GPT"
    assert len(res["properties"]["partitions"]) == 3
    # Overwrite gate: second run without overwrite_existing refused.
    expect_error(lambda: af.execute_wintogo_virtual(
        img, plan, confirm=True, dry_run=False), "overwrite gate")
    os.remove(img)
    print("wintogo ok")


def test_convert(tmp):
    src = {"fs": "NTFS", "size_bytes": 64 * 1024 ** 3,
           "used_bytes": 10 * 1024 ** 3, "label": "Data", "letter": "D"}
    plan = af.plan_convert_ntfs_to_fat32(
        src, files=[{"path": "docs/a.txt", "size_bytes": 100}])
    assert plan["style"] == "rebuild" and not plan["blocked"]
    big = af.plan_convert_ntfs_to_fat32(
        src, files=[{"path": "movie.mkv",
                     "size_bytes": 5 * 1024 ** 3}])
    assert big["blocked"] and big["file_problems"]
    bad = af.plan_convert_ntfs_to_fat32(
        src, files=[{"path": "a<b>.txt", "size_bytes": 1},
                    {"path": "CON.txt", "size_bytes": 1}])
    assert len(bad["file_problems"]) == 2
    sysvol = af.plan_convert_ntfs_to_fat32({**src, "is_system": True})
    assert sysvol["blocked"]
    expect_error(lambda: af.plan_convert_ntfs_to_fat32(
        {**src, "fs": "FAT32"}), "non-NTFS source")
    print("convert plans ok")

    vd = VirtualDisk(os.path.join(tmp, "vd.img"), size_mb=64)
    vd.create([Partition("data", MIB, 32 * MIB, "NTFS", 8 * MIB)])
    dry = af.execute_convert_virtual(vd, "data")
    assert dry["executed"] is False
    expect_error(lambda: af.execute_convert_virtual(
        vd, "data", confirm=1, dry_run=False), "non-bool confirm")
    res = af.execute_convert_virtual(vd, "data", confirm=True,
                                     dry_run=False)
    assert res["payload_preserved"]
    assert vd._get("data").fs == "FAT32"
    expect_error(lambda: af.execute_convert_virtual(
        vd, "data", confirm=True, dry_run=False), "already FAT32")
    print("convert virtual ok")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        test_duplicates(tmp)
        test_secure_erase(tmp)
        test_wintogo(tmp)
        test_convert(tmp)
    print("ALL PASS")


if __name__ == "__main__":
    main()
