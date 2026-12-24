#!/usr/bin/env python3
"""Professional health upgrade: SMART raw parse, transparent score,
read-only surface scan engine (fake reader/clock), disk-number
validation, async job API gates. No real disk is touched."""
import base64
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import health_pro as hp


def smart_blob(entries, threshold=False):
    """entries: [(id, value, worst, raw)] or [(id, threshold)]."""
    blob = bytearray(512)
    blob[0] = 0x10  # revision low byte, ignored by parser
    for i, e in enumerate(entries):
        off = 2 + i * 12
        blob[off] = e[0]
        if threshold:
            blob[off + 1] = e[1]
        else:
            blob[off + 3] = e[1]          # value
            blob[off + 4] = e[2]          # worst
            blob[off + 5:off + 11] = e[3].to_bytes(6, "little")
    return bytes(blob)


def test_smart_parse_and_threshold_status():
    data = smart_blob([
        (5, 100, 100, 3),        # reallocated raw>0 -> warning (critical)
        (9, 98, 98, 12345),      # power-on hours -> ok
        (197, 100, 100, 0),      # pending 0 -> ok
        (198, 1, 1, 7),          # value 1 <= threshold 5 -> failed
        (194, 70, 60, 41),       # temperature raw 41 -> ok
        (231, 8, 8, 8),          # SSD life left 8 -> warning
        (250, 100, 100, 0),      # known catalog, ok
        (253, 100, 100, 0),      # unknown id -> vendor-specific name
    ])
    thr = smart_blob([(5, 5), (197, 0), (198, 5), (231, 5)],
                     threshold=True)
    attrs = hp.parse_smart_attributes(data, thr)
    by_id = {a["id"]: a for a in attrs}
    assert len(attrs) == 8
    assert by_id[5]["raw"] == 3 and by_id[5]["status"] == "warning"
    assert by_id[5]["critical"] is True
    assert "重映射" in by_id[5]["name_zh"]
    assert by_id[5]["name_en"] == "Reallocated Sectors Count"
    assert by_id[9]["raw"] == 12345 and by_id[9]["status"] == "ok"
    assert by_id[9]["threshold"] is None  # missing stays None, never 0-faked
    assert by_id[197]["status"] == "ok" and by_id[197]["critical"] is True
    assert by_id[198]["status"] == "failed" and by_id[198]["threshold"] == 5
    assert by_id[194]["status"] == "ok"
    assert by_id[231]["status"] == "warning"
    assert by_id[253]["name_en"].startswith("Vendor-specific")
    # base64 + list inputs (PowerShell transport forms)
    b64 = base64.b64encode(data).decode()
    assert hp.parse_smart_attributes(b64, list(thr))[0]["id"] == 5
    # garbage / short blobs never invent attributes
    assert hp.parse_smart_attributes(b"") == []
    assert hp.parse_smart_attributes(b"\x00" * 512) == []
    assert hp.parse_smart_attributes(None) == []
    # honest unsupported section (NVMe-style)
    sec = hp.smart_section()
    assert sec["supported"] is False and sec["attributes"] == []
    assert sec["note"]
    sec2 = hp.smart_section(data, thr, predict_failure=True)
    assert sec2["supported"] is True and sec2["predict_failure"] is True
    assert len(sec2["attributes"]) == 8


def test_score_deductions_transparent():
    healthy = {"health_status": "Healthy", "operational_status": "Online",
               "temperature_c": 40, "wear_percent": 10,
               "smart": hp.smart_section(), "event_errors": {"count": 0}}
    score, grade, ded, recs = hp.score_disk(healthy)
    assert score == 100 and grade == "A" and ded == [] and recs

    bad = {"health_status": "Warning", "operational_status": "Online",
           "temperature_c": 72, "temperature_max_c": 85,
           "wear_percent": 92, "read_errors_uncorrected": 2,
           "read_latency_max_ms": 6000,
           "smart": {"supported": True, "predict_failure": True,
                     "attributes": [
                         {"id": 5, "name_zh": "重映射扇区数", "raw": 12,
                          "status": "warning", "critical": True},
                         {"id": 198, "name_zh": "离线不可纠正", "raw": 3,
                          "status": "failed", "critical": True}]},
           "event_errors": {"count": 25}}
    score, grade, ded, recs = hp.score_disk(bad)
    assert score == max(0, 100 - sum(d["points"] for d in ded))
    assert score < 50 and grade in ("D", "F")
    reasons = " ".join(d["reason"] for d in ded)
    for kw in ("HealthStatus", "PredictFailure", "阈值", "温度", "磨损",
               "不可纠正", "系统日志"):
        assert kw in reasons, kw
    assert any("备份" in r for r in recs)

    # missing counters deduct nothing (never treated as 0 or as bad)
    sparse = {"health_status": "Healthy"}
    assert hp.score_disk(sparse)[0] == 100
    # enrich fills contract defaults honestly
    d = hp.enrich_disk({"friendly_name": "X"})
    for k in ("disk_number", "partition_style", "is_boot", "is_system",
              "logical_sector_bytes", "physical_sector_bytes"):
        assert d[k] is None
    assert d["smart"]["supported"] is False
    assert d["event_errors"] == {"days": 30, "count": 0,
                                 "by_provider": {}, "recent": []}
    assert d["score"] == 100 and d["grade"] == "A" and d["recommendations"]


def test_event_disk_attribution():
    assert hp.event_disk_number(
        {"message": r"The device, \Device\Harddisk2\DR2, has a bad block"}
    ) == 2
    assert hp.event_disk_number({"message": "Disk 0 reset"}) == 0
    assert hp.event_disk_number({"message": "no reference"}) is None
    s = hp.summarise_events([
        {"time": "t", "provider": "disk", "id": 7, "message": "x" * 900},
        {"time": "t", "provider": "Ntfs", "id": 55, "message": "y"}])
    assert s["count"] == 2 and s["by_provider"] == {"disk": 1, "Ntfs": 1}
    assert len(s["recent"][0]["message"]) == 500


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def test_surface_engine_histogram_bad_slow():
    clock = FakeClock()
    lat = {0: 1, 4096: 5, 8192: 30, 12288: 100, 16384: 200,
           20480: 900}

    def reader(offset, length):
        if offset == 24576:
            clock.t += 0.01
            raise OSError("CRC error")
        clock.t += lat[offset] / 1000.0
        return b"\x00" * length

    sc = hp.SurfaceScanner(7 * 4096, 4096, "full", reader, clock=clock)
    snap = sc.run()
    assert snap["state"] == "done" and snap["verdict"] == "bad_blocks_found"
    assert snap["histogram"] == {"lt3": 1, "ms3_10": 1, "ms10_50": 1,
                                 "ms50_150": 1, "ms150_500": 1,
                                 "gt500": 1, "error": 1}
    assert snap["bad_blocks"][0]["offset"] == 24576
    assert snap["bad_blocks"][0]["lba"] == 24576 // 512
    assert "CRC" in snap["bad_blocks"][0]["error"]
    assert [b["offset"] for b in snap["slow_blocks"]] == [16384, 20480]
    assert snap["percent"] == 100.0 and snap["blocks_done"] == 7
    assert snap["speed_mbps"] > 0 and snap["eta_s"] is None
    for k in ("state", "mode", "total_bytes", "scanned_bytes", "percent",
              "blocks_total", "blocks_done", "elapsed_s", "eta_s",
              "speed_mbps", "current_offset", "histogram", "bad_blocks",
              "slow_blocks", "verdict", "error"):
        assert k in snap, k


def test_surface_quick_sampling_and_cancel():
    seen = []

    def reader(offset, length):
        seen.append(offset)
        return (b"\x00" * length, 1.0)  # tuple form: explicit latency

    total = 10000 * 4096
    sc = hp.SurfaceScanner(total, 4096, "quick", reader, quick_samples=100)
    snap = sc.run()
    assert snap["verdict"] == "ok_sampled"
    assert snap["blocks_total"] <= 101 < 10000  # sampled, not every block
    assert seen[0] == 0 and seen[-1] == total - 4096  # first + last
    strides = {b - a for a, b in zip(seen, seen[1:])}
    assert len(strides) <= 2  # even stride (+ final partial stride)

    cancel = threading.Event()
    calls = [0]

    def cancelling_reader(offset, length):
        calls[0] += 1
        if calls[0] == 3:
            cancel.set()
        return b"\x00" * length

    sc2 = hp.SurfaceScanner(100 * 4096, 4096, "full", cancelling_reader)
    snap2 = sc2.run(cancel_event=cancel)
    assert snap2["state"] == "cancelled" and snap2["verdict"] == "cancelled"
    assert snap2["blocks_done"] == 3 and snap2["percent"] < 100


def test_disk_number_validation():
    assert hp.validate_disk_number(0) == 0
    assert hp.validate_disk_number(3) == 3
    assert hp.physical_drive_path(2) == "\\\\.\\PhysicalDrive2"
    for bad in (True, "0", 1.0, -1, 1024, None, "0; format c:"):
        try:
            hp.validate_disk_number(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted bad disk_number {bad!r}")


def test_surface_job_manager_gates_and_lifecycle():
    mgr = hp.SurfaceJobManager(
        reader_factory=lambda n: (lambda off, ln: b"\x00" * ln),
        size_provider=lambda n: 8 * 4096)
    # strict confirm gate
    assert mgr.start({"disk_number": 0, "mode": "quick"}).get("error")
    assert mgr.start({"disk_number": 0, "mode": "quick",
                      "confirm": "true"}).get("error")
    assert mgr.start({"disk_number": "0", "mode": "quick",
                      "confirm": True}).get("error")
    assert mgr.start({"disk_number": 0, "mode": "deep",
                      "confirm": True}).get("error")
    ok = mgr.start({"disk_number": 0, "mode": "full", "block_kb": 4,
                    "confirm": True})
    assert ok.get("job_id"), ok
    for _ in range(100):
        st = mgr.status(ok["job_id"])
        if st["state"] != "running":
            break
        time.sleep(0.02)
    assert st["state"] == "done" and st["verdict"] == "ok"
    assert st["disk_number"] == 0 and st["percent"] == 100.0
    assert mgr.status("nope").get("error")
    assert mgr.cancel("nope").get("error")

    # one job at a time: slow reader blocks the second start
    gate = threading.Event()

    def slow_reader(off, ln):
        gate.wait(5)
        return b"\x00" * ln

    mgr2 = hp.SurfaceJobManager(reader_factory=lambda n: slow_reader,
                                size_provider=lambda n: 4 * 4096)
    first = mgr2.start({"disk_number": 1, "mode": "full", "block_kb": 4,
                        "confirm": True})
    assert first.get("job_id")
    second = mgr2.start({"disk_number": 1, "mode": "full", "block_kb": 4,
                         "confirm": True})
    assert second.get("error") and "已有" in second["error"]
    mgr2.cancel(first["job_id"])
    gate.set()
    for _ in range(100):
        if mgr2.status(first["job_id"])["state"] != "running":
            break
        time.sleep(0.02)
    assert mgr2.status(first["job_id"])["state"] == "cancelled"

    # open failure (e.g. no admin) surfaces honestly as job error
    def denied(n):
        raise OSError("Permission denied: need administrator")

    mgr3 = hp.SurfaceJobManager(reader_factory=denied,
                                size_provider=lambda n: 4096)
    job = mgr3.start({"disk_number": 0, "mode": "quick", "confirm": True})
    for _ in range(100):
        st = mgr3.status(job["job_id"])
        if st["state"] != "running":
            break
        time.sleep(0.02)
    assert st["state"] == "error" and "administrator" in st["error"]


def test_health_page_and_report_wording():
    html = (HERE / "index.html").read_text(encoding="utf-8")
    for s in ("专业健康检查", "SMART 属性", "扣分明细", "坏道检测",
              "只读表面扫描", "快速抽检", "完整检测", "surfaceDisk",
              "/api/health/surface/start", "/api/health/surface/status",
              "/api/health/surface/cancel", "管理员权限", "未暴露"):
        assert s in html, s
    import disk_audit
    assert "MSStorageDriver_FailurePredictData" in disk_audit.HEALTH_PS
    assert "Get-Disk" in disk_audit.HEALTH_PS
    assert "Get-WinEvent" in disk_audit.HEALTH_PS
    assert "SerialNumber" not in disk_audit.HEALTH_PS


if __name__ == "__main__":
    for name, fn in sorted(dict(globals()).items()):
        if name.startswith("test_"):
            fn()
            print("OK", name)
    print("health_pro tests passed")
