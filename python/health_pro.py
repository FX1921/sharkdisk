#!/usr/bin/env python3
"""Professional drive-health logic for SharkDisk (pure / testable).

Everything here is read-only:
  - SMART attribute parsing from the raw 512-byte VendorSpecific blobs that
    Windows WMI (root\\wmi MSStorageDriver_FailurePredictData/Thresholds)
    exposes for ATA/SATA disks. NVMe disks normally have no such blob;
    callers must report supported=False honestly instead of inventing
    attributes.
  - A transparent 0-100 health score: every deduction is listed with its
    reason, so the number can always be explained.
  - A read-only surface / bad-sector scan engine with an injected reader
    (unit tests use a fake reader + fake clock; the real reader opens
    \\\\.\\PhysicalDriveN read-only and only ever reads).

Missing counters stay None ("未暴露"); nothing is faked as 0. Serial
numbers are never collected or stored.
"""
import base64
import math
import os
import re
import threading
import time
import uuid

# ---------------------------------------------------------------- SMART ---

# id -> (name_en, name_zh, critical). Critical = a non-zero raw value (or a
# threshold breach) is a recognised failure precursor.
SMART_CATALOG = {
    1: ("Raw Read Error Rate", "原始读取错误率", False),
    2: ("Throughput Performance", "吞吐性能", False),
    3: ("Spin-Up Time", "起转时间", False),
    4: ("Start/Stop Count", "启停次数", False),
    5: ("Reallocated Sectors Count", "重映射扇区数（坏道已替换）", True),
    6: ("Read Channel Margin", "读通道裕量", False),
    7: ("Seek Error Rate", "寻道错误率", False),
    8: ("Seek Time Performance", "寻道时间性能", False),
    9: ("Power-On Hours", "通电时间（小时）", False),
    10: ("Spin Retry Count", "主轴重试次数", True),
    11: ("Calibration Retry Count", "校准重试次数", False),
    12: ("Power Cycle Count", "通电周期次数", False),
    13: ("Soft Read Error Rate", "软读取错误率", False),
    22: ("Current Helium Level", "氦气余量", True),
    100: ("Erase/Program Cycles", "擦写周期", False),
    160: ("Uncorrectable Sector Count", "不可纠正扇区数", True),
    161: ("Valid Spare Blocks", "有效备用块", False),
    163: ("Initial Bad Blocks", "初始坏块数", False),
    164: ("Total Erase Count", "总擦除次数", False),
    165: ("Maximum Erase Count", "最大擦除次数", False),
    166: ("Minimum Erase Count", "最小擦除次数", False),
    167: ("Average Erase Count", "平均擦除次数", False),
    168: ("Max NAND Erase Count", "NAND 最大擦除次数", False),
    169: ("Remaining Life Percentage", "剩余寿命百分比", False),
    170: ("Available Reserved Space", "可用保留空间", True),
    171: ("Program Fail Count", "编程失败次数", True),
    172: ("Erase Fail Count", "擦除失败次数", True),
    173: ("Wear Leveling Count", "磨损均衡计数", False),
    174: ("Unexpected Power Loss", "意外断电次数", False),
    175: ("Program Fail Count (chip)", "编程失败（芯片）", True),
    176: ("Erase Fail Count (chip)", "擦除失败（芯片）", True),
    177: ("Wear Range Delta", "磨损范围差", False),
    178: ("Used Reserved Block Count", "已用保留块数", False),
    179: ("Used Reserved Block Count (total)", "已用保留块总数", False),
    180: ("Unused Reserved Block Count", "未用保留块数", False),
    181: ("Program Fail Count (total)", "编程失败总数", True),
    182: ("Erase Fail Count (total)", "擦除失败总数", True),
    183: ("SATA Downshift Error Count", "SATA 降速错误次数", False),
    184: ("End-to-End Error", "端到端错误（缓存校验）", True),
    185: ("Head Stability", "磁头稳定性", False),
    186: ("Induced Op-Vibration Detection", "振动检测", False),
    187: ("Reported Uncorrectable Errors", "报告的不可纠正错误", True),
    188: ("Command Timeout", "命令超时次数", True),
    189: ("High Fly Writes", "高飞写入次数", False),
    190: ("Airflow Temperature", "气流温度", False),
    191: ("G-Sense Error Rate", "震动感应错误率", False),
    192: ("Power-Off Retract Count", "断电磁头收回次数", False),
    193: ("Load/Unload Cycle Count", "磁头加载/卸载次数", False),
    194: ("Temperature", "温度", False),
    195: ("Hardware ECC Recovered", "硬件 ECC 纠正次数", False),
    196: ("Reallocation Event Count", "重映射事件次数", True),
    197: ("Current Pending Sector Count", "待处理扇区数（疑似坏道）", True),
    198: ("Offline Uncorrectable", "离线不可纠正扇区数", True),
    199: ("UltraDMA CRC Error Count", "接口 CRC 错误次数（线缆/接口）", True),
    200: ("Multi-Zone Error Rate", "多区域错误率", False),
    201: ("Soft Read Error Rate", "软读取错误率", False),
    202: ("Data Address Mark Errors", "数据地址标记错误", False),
    203: ("Run Out Cancel", "溢出取消", False),
    204: ("Soft ECC Correction", "软 ECC 纠正", False),
    205: ("Thermal Asperity Rate", "热粗糙度率", False),
    206: ("Flying Height", "磁头飞行高度", False),
    207: ("Spin High Current", "起转大电流", False),
    208: ("Spin Buzz", "起转蜂鸣", False),
    209: ("Offline Seek Performance", "离线寻道性能", False),
    210: ("Vibration During Write", "写入振动", False),
    211: ("Vibration During Read", "读取振动", False),
    212: ("Shock During Write", "写入冲击", False),
    220: ("Disk Shift", "盘体位移", False),
    221: ("G-Sense Error Rate", "震动感应错误率", False),
    222: ("Loaded Hours", "加载小时数", False),
    223: ("Load/Unload Retry Count", "加载/卸载重试次数", False),
    224: ("Load Friction", "加载摩擦", False),
    225: ("Load/Unload Cycle Count", "加载/卸载周期", False),
    226: ("Load-In Time", "加载时间", False),
    227: ("Torque Amplification Count", "扭矩放大次数", False),
    228: ("Power-Off Retract Cycle", "断电收回周期", False),
    230: ("GMR Head Amplitude", "磁头振幅", False),
    231: ("SSD Life Left", "SSD 剩余寿命", True),
    232: ("Endurance Remaining", "耐久余量", False),
    233: ("Media Wearout Indicator", "介质磨损指示", True),
    234: ("Average Erase Count / NAND Writes", "平均擦除/NAND 写入", False),
    235: ("Good Block Count / NAND Writes", "好块数/NAND 写入", False),
    240: ("Head Flying Hours", "磁头飞行小时", False),
    241: ("Total LBAs Written", "总写入 LBA", False),
    242: ("Total LBAs Read", "总读取 LBA", False),
    243: ("Total LBAs Written Expanded", "总写入 LBA（扩展）", False),
    244: ("Total LBAs Read Expanded", "总读取 LBA（扩展）", False),
    249: ("NAND Writes (1GiB)", "NAND 写入量（GiB）", False),
    250: ("Read Error Retry Rate", "读错误重试率", False),
    251: ("Minimum Spares Remaining", "最小备用块余量", True),
    252: ("Newly Added Bad Flash Block", "新增坏闪存块", True),
    254: ("Free Fall Sensor", "自由落体传感器", False),
}

# Critical attributes where raw > 0 alone is already a warning, even if the
# normalised value has not crossed its threshold yet.
RAW_WARNING_IDS = {5, 10, 160, 171, 172, 175, 176, 181, 182, 184, 187,
                   188, 196, 197, 198, 199, 252}


def _as_bytes(blob):
    """Accept bytes / bytearray / list-of-ints / base64 str; else b''."""
    if blob is None:
        return b""
    if isinstance(blob, (bytes, bytearray)):
        return bytes(blob)
    if isinstance(blob, (list, tuple)):
        try:
            return bytes(int(b) & 0xFF for b in blob)
        except (TypeError, ValueError):
            return b""
    if isinstance(blob, str) and blob:
        try:
            return base64.b64decode(blob, validate=False)
        except Exception:
            return b""
    return b""


def smart_status(attr_id, value, threshold, raw):
    """ok | warning | failed for one attribute.

    failed: normalised value at/below a non-zero vendor threshold.
    warning: critical raw counter non-zero, value close to threshold,
    or a known-bad temperature / SSD-life reading.
    """
    if threshold and value is not None and value <= threshold:
        return "failed"
    if attr_id in RAW_WARNING_IDS and raw:
        return "warning"
    if threshold and value is not None and value <= threshold + 10:
        return "warning"
    if attr_id == 194 and raw is not None and (raw & 0xFF) >= 65:
        return "warning"
    if attr_id in (231, 233) and value is not None and value <= 10:
        return "warning"
    return "ok"


def parse_smart_attributes(data_blob, thresholds_blob=None):
    """Parse MSStorageDriver VendorSpecific blobs into attribute dicts.

    Layout (ATA SMART READ DATA / READ THRESHOLDS, 512 bytes): byte 0-1
    revision, then 30 entries of 12 bytes at offset 2. Data entry:
    id, flags(2), value, worst, raw(6, little-endian), reserved.
    Threshold entry: id, threshold, reserved(10). Entries with id 0 are
    padding and skipped. Short/garbage blobs yield [] (never invented).
    """
    data = _as_bytes(data_blob)
    thr_blob = _as_bytes(thresholds_blob)
    thresholds = {}
    for i in range(30):
        off = 2 + i * 12
        if off + 12 > len(thr_blob):
            break
        tid = thr_blob[off]
        if tid:
            thresholds[tid] = thr_blob[off + 1]
    attrs = []
    for i in range(30):
        off = 2 + i * 12
        if off + 12 > len(data):
            break
        e = data[off:off + 12]
        aid = e[0]
        if not aid:
            continue
        value, worst = e[3], e[4]
        raw = int.from_bytes(e[5:11], "little")
        threshold = thresholds.get(aid)
        name_en, name_zh, critical = SMART_CATALOG.get(
            aid, (f"Vendor-specific attribute {aid}", f"厂商自定义属性 {aid}",
                  aid in RAW_WARNING_IDS))
        attrs.append({
            "id": aid, "name_en": name_en, "name_zh": name_zh,
            "value": value, "worst": worst, "threshold": threshold,
            "raw": raw, "critical": bool(critical),
            "status": smart_status(aid, value, threshold, raw),
        })
    return attrs


def smart_section(data_blob=None, thresholds_blob=None, predict_failure=None,
                  source=None, note=None):
    """Build the contract smart{} dict; honest when unsupported."""
    attrs = parse_smart_attributes(data_blob, thresholds_blob) \
        if data_blob else []
    if attrs:
        return {"supported": True,
                "source": source or "WMI MSStorageDriver_FailurePredictData",
                "predict_failure": predict_failure,
                "attributes": attrs, "note": note}
    return {"supported": False,
            "source": source,
            "predict_failure": predict_failure,
            "attributes": [],
            "note": note or ("此盘未通过 Windows WMI 暴露 ATA SMART 属性"
                             "（NVMe / USB 桥接盘常见）；温度、磨损等以"
                             "可靠性计数器为准，完整 SMART 日志需厂商"
                             "工具或 smartctl。未伪造任何属性。")}


# ------------------------------------------------------------ event log ---

_DISK_REF = re.compile(
    r"(?:Harddisk|Disk|磁盘|硬盘)\s*(\d+)", re.IGNORECASE)


def event_disk_number(event):
    """Disk number explicitly named in an event message, else None."""
    m = _DISK_REF.search(str((event or {}).get("message") or ""))
    return int(m.group(1)) if m else None


def summarise_events(events, days=30, recent_cap=20):
    events = [e for e in (events or []) if isinstance(e, dict)]
    by_provider = {}
    for e in events:
        p = str(e.get("provider") or "unknown")
        by_provider[p] = by_provider.get(p, 0) + 1
    recent = [{
        "time": e.get("time"), "provider": e.get("provider"),
        "id": e.get("id"),
        "message": str(e.get("message") or "")[:500],
    } for e in events[:recent_cap]]
    return {"days": days, "count": len(events),
            "by_provider": by_provider, "recent": recent}


# ---------------------------------------------------------------- score ---

def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) \
        and math.isfinite(v) else None


def grade_for(score):
    return ("A" if score >= 90 else "B" if score >= 80 else
            "C" if score >= 65 else "D" if score >= 50 else "F")


def score_disk(d):
    """Transparent 0-100 score. Returns (score, grade, deductions,
    recommendations). Missing counters deduct nothing and are never
    treated as 0."""
    deductions, recs = [], []

    def deduct(points, reason):
        if points > 0:
            deductions.append({"points": points, "reason": reason})

    hs = str(d.get("health_status") or "").lower()
    if hs and hs != "healthy":
        deduct(25 if hs == "warning" else 50,
               f"Windows HealthStatus = {d.get('health_status')}")
        recs.append("Windows 已报告此盘不健康：先备份重要数据，再考虑换盘。")
    op = str(d.get("operational_status") or "")
    if op and not any(k in op for k in ("Online", "OK")):
        deduct(20, f"运行状态 OperationalStatus = {op}")
    smart = d.get("smart") or {}
    if smart.get("predict_failure") is True:
        deduct(50, "SMART 预测此盘即将故障（PredictFailure）")
        recs.append("SMART 已预测故障：立即备份，尽快换盘，不要再写入重要数据。")
    attrs = smart.get("attributes") or []
    failed = [a for a in attrs if a.get("status") == "failed"]
    if failed:
        deduct(min(40, 20 * len(failed)),
               "SMART 属性跌破厂商阈值：" +
               "、".join(f"{a['id']} {a.get('name_zh', '')}" for a in failed))
        recs.append("有 SMART 属性已跌破阈值：备份后换盘。")
    warn_crit = [a for a in attrs if a.get("status") == "warning"
                 and a.get("critical")]
    if warn_crit:
        deduct(min(24, 8 * len(warn_crit)),
               "关键 SMART 原始计数非零：" +
               "、".join(f"{a['id']} {a.get('name_zh', '')}={a.get('raw')}"
                         for a in warn_crit))
        recs.append("关键 SMART 计数非零（坏道/待处理扇区/接口错误等）："
                    "备份数据，跑一次只读坏道检测确认，并留意计数是否继续增长。")
    temp, tmax = _num(d.get("temperature_c")), _num(d.get("temperature_max_c"))
    if temp is not None:
        if tmax and temp >= tmax - 5:
            deduct(20, f"温度 {temp}°C 接近上限 {tmax}°C")
        elif temp >= 70:
            deduct(15, f"温度偏高 {temp}°C")
        elif temp >= 60:
            deduct(8, f"温度偏高 {temp}°C")
        elif temp >= 55:
            deduct(4, f"温度略高 {temp}°C")
        if temp >= 60:
            recs.append("温度偏高：改善散热/风道，SSD 加散热片，避免长时间满载。")
    wear = _num(d.get("wear_percent"))
    if wear is not None:
        if wear >= 90:
            deduct(30, f"磨损 {wear}%，寿命将尽")
        elif wear >= 80:
            deduct(20, f"磨损 {wear}%")
        elif wear >= 70:
            deduct(12, f"磨损 {wear}%")
        elif wear >= 50:
            deduct(5, f"磨损 {wear}%")
        if wear >= 70:
            recs.append("磨损较高：规划换盘，重要数据保持异盘/云端备份。")
    for key, label in (("read_errors_uncorrected", "读不可纠正错误"),
                       ("write_errors_uncorrected", "写不可纠正错误")):
        v = _num(d.get(key))
        if v:
            deduct(25, f"{label} {int(v)} 次")
            recs.append(f"出现{label}：先备份，再做只读坏道检测；"
                        "计数增长就换盘。")
    for key, label in (("read_errors_total", "读错误总数"),
                       ("write_errors_total", "写错误总数")):
        v = _num(d.get(key))
        if v:
            deduct(5, f"{label} {int(v)} 次")
    lat = max([_num(d.get(k)) or 0 for k in
               ("read_latency_max_ms", "write_latency_max_ms",
                "flush_latency_max_ms")] or [0])
    if lat >= 5000:
        deduct(10, f"最大延迟 {int(lat)} ms（卡顿明显）")
    elif lat >= 1000:
        deduct(5, f"最大延迟 {int(lat)} ms")
    if lat >= 1000:
        recs.append("最大延迟很高：可能有慢扇区/重试，做只读坏道检测看慢块分布。")
    ev = (d.get("event_errors") or {}).get("count")
    ev = _num(ev)
    if ev:
        deduct(15 if ev >= 20 else 8 if ev >= 5 else 3,
               f"近 30 天系统日志磁盘相关错误 {int(ev)} 条")
        recs.append("系统日志里有磁盘相关错误：看下方事件明细，"
                    "若持续新增先备份再检测。")
    poh = _num(d.get("power_on_hours"))
    if poh and poh >= 40000:
        deduct(5, f"通电时间 {int(poh)} 小时（高龄盘）")
        recs.append("通电时间很长：老盘请保持备份，重要数据不要只放这一块。")
    score = max(0, 100 - sum(x["points"] for x in deductions))
    if not recs:
        recs.append("各项指标正常：保持定期备份即可，可偶尔跑快速坏道抽检。")
    return score, grade_for(score), deductions, recs


def enrich_disk(d):
    """Fill contract fields (defaults honest None/unsupported), score it."""
    for k in ("disk_number", "partition_style", "is_boot", "is_system",
              "logical_sector_bytes", "physical_sector_bytes"):
        d.setdefault(k, None)
    if not isinstance(d.get("smart"), dict):
        d["smart"] = smart_section()
    if not isinstance(d.get("event_errors"), dict):
        d["event_errors"] = summarise_events([])
    score, grade, deductions, recs = score_disk(d)
    d["score"], d["grade"] = score, grade
    d["score_deductions"] = deductions
    d["recommendations"] = recs
    return d


# --------------------------------------------------------- surface scan ---

HISTOGRAM_BUCKETS = ("lt3", "ms3_10", "ms10_50", "ms50_150",
                     "ms150_500", "gt500", "error")
SLOW_MS = 150.0
MAX_LISTED_BLOCKS = 1000


def bucket_for(latency_ms):
    if latency_ms < 3:
        return "lt3"
    if latency_ms < 10:
        return "ms3_10"
    if latency_ms < 50:
        return "ms10_50"
    if latency_ms < 150:
        return "ms50_150"
    if latency_ms < 500:
        return "ms150_500"
    return "gt500"


def validate_disk_number(value):
    """Strict int disk number (bool/str/float rejected)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("disk_number 必须是整数")
    if not 0 <= value <= 1023:
        raise ValueError("disk_number 超出范围（0-1023）")
    return value


def physical_drive_path(disk_number):
    """The only real target ever constructed, from a validated int."""
    return "\\\\.\\PhysicalDrive%d" % validate_disk_number(disk_number)


class SurfaceScanner:
    """Read-only block scan. reader(offset, length) -> bytes, or
    (bytes, latency_ms) for fakes; raises OSError on a bad block.
    quick = evenly sampled stride across the whole disk (first+last
    included); full = every block. Cancel via threading.Event."""

    def __init__(self, total_bytes, block_bytes, mode, reader,
                 sector_bytes=512, clock=time.monotonic,
                 quick_samples=1024):
        if mode not in ("quick", "full"):
            raise ValueError("mode 必须是 quick 或 full")
        if not isinstance(total_bytes, int) or total_bytes <= 0:
            raise ValueError("total_bytes 必须为正整数")
        if not isinstance(block_bytes, int) or block_bytes < 4096 \
                or block_bytes % 512 or block_bytes > 64 * 1024 * 1024:
            raise ValueError("block_bytes 必须是 512 的倍数（4KB-64MB）")
        self.total_bytes = total_bytes
        self.block_bytes = block_bytes
        self.mode = mode
        self.reader = reader
        self.sector_bytes = sector_bytes if sector_bytes and \
            sector_bytes % 512 == 0 else 512
        self.clock = clock
        self.offsets = self._plan_offsets(quick_samples)
        self.blocks_total = len(self.offsets)
        self.blocks_done = 0
        self.scanned_bytes = 0
        self.current_offset = 0
        self.histogram = {b: 0 for b in HISTOGRAM_BUCKETS}
        self.bad_blocks = []
        self.slow_blocks = []
        self.state = "running"
        self.error = None
        self._started = None
        self._elapsed = 0.0

    def _plan_offsets(self, quick_samples):
        n = (self.total_bytes + self.block_bytes - 1) // self.block_bytes
        if self.mode == "full" or n <= quick_samples:
            return [i * self.block_bytes for i in range(n)]
        stride = (n + quick_samples - 1) // quick_samples
        offsets = list(range(0, n, stride))
        if offsets[-1] != n - 1:
            offsets.append(n - 1)
        return [i * self.block_bytes for i in offsets]

    def _length_at(self, offset):
        remain = self.total_bytes - offset
        length = min(self.block_bytes, remain)
        aligned = (length // self.sector_bytes) * self.sector_bytes
        return aligned or length

    def run(self, cancel_event=None, on_progress=None):
        self._started = self.clock()
        try:
            for offset in self.offsets:
                if cancel_event is not None and cancel_event.is_set():
                    self.state = "cancelled"
                    break
                self.current_offset = offset
                length = self._length_at(offset)
                t0 = self.clock()
                try:
                    out = self.reader(offset, length)
                    if isinstance(out, tuple):
                        data, latency_ms = out
                    else:
                        data = out
                        latency_ms = (self.clock() - t0) * 1000.0
                    if data is not None and len(data) < length:
                        raise OSError(
                            f"short read: {len(data)}/{length} bytes")
                except OSError as e:
                    self.histogram["error"] += 1
                    if len(self.bad_blocks) < MAX_LISTED_BLOCKS:
                        self.bad_blocks.append({
                            "offset": offset,
                            "lba": offset // self.sector_bytes,
                            "length": length, "error": str(e)})
                else:
                    self.histogram[bucket_for(latency_ms)] += 1
                    if latency_ms >= SLOW_MS and \
                            len(self.slow_blocks) < MAX_LISTED_BLOCKS:
                        self.slow_blocks.append({
                            "offset": offset,
                            "lba": offset // self.sector_bytes,
                            "length": length,
                            "latency_ms": round(float(latency_ms), 2)})
                self.blocks_done += 1
                self.scanned_bytes += length
                self._elapsed = self.clock() - self._started
                if on_progress:
                    on_progress(self.snapshot())
            else:
                self.state = "done"
        except Exception as e:  # reader bug / open failure surfaced honestly
            self.state = "error"
            self.error = str(e)
        if self._started is not None:
            self._elapsed = self.clock() - self._started
        return self.snapshot()

    @property
    def verdict(self):
        if self.state == "running":
            return "running"
        if self.state == "cancelled":
            return "cancelled"
        if self.state == "error":
            return "error"
        if self.histogram["error"]:
            return "bad_blocks_found"
        if self.slow_blocks or self.histogram["ms150_500"] \
                or self.histogram["gt500"]:
            return "slow_blocks_found"
        return "ok_sampled" if self.mode == "quick" else "ok"

    def snapshot(self):
        elapsed = self._elapsed
        if self.state == "running" and self._started is not None:
            elapsed = self.clock() - self._started
        speed = (self.scanned_bytes / 1048576.0 / elapsed) if elapsed > 0 \
            else 0.0
        percent = (100.0 * self.blocks_done / self.blocks_total) \
            if self.blocks_total else 100.0
        eta = None
        if self.state == "running" and self.blocks_done and elapsed > 0:
            eta = elapsed / self.blocks_done * \
                (self.blocks_total - self.blocks_done)
        return {
            "state": self.state, "mode": self.mode,
            "total_bytes": self.total_bytes,
            "scanned_bytes": self.scanned_bytes,
            "percent": round(percent, 2),
            "blocks_total": self.blocks_total,
            "blocks_done": self.blocks_done,
            "elapsed_s": round(float(elapsed), 2),
            "eta_s": round(float(eta), 2) if eta is not None else None,
            "speed_mbps": round(float(speed), 2),
            "current_offset": self.current_offset,
            "histogram": dict(self.histogram),
            "bad_blocks": list(self.bad_blocks),
            "slow_blocks": list(self.slow_blocks),
            "verdict": self.verdict, "error": self.error,
        }


class WindowsPhysicalDriveReader:
    """Real read-only reader for \\\\.\\PhysicalDriveN (Windows only).

    Opening a physical drive usually needs administrator rights; the
    OSError is surfaced honestly by the job, never hidden."""

    def __init__(self, disk_number):
        self.path = physical_drive_path(disk_number)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        self._fd = os.open(self.path, flags)

    def __call__(self, offset, length):
        os.lseek(self._fd, offset, os.SEEK_SET)
        chunks, got = [], 0
        while got < length:
            chunk = os.read(self._fd, length - got)
            if not chunk:
                break
            chunks.append(chunk)
            got += len(chunk)
        return b"".join(chunks)

    def close(self):
        try:
            os.close(self._fd)
        except OSError:
            pass


def windows_disk_size(disk_number):
    """Disk length via IOCTL_DISK_GET_LENGTH_INFO (Windows, read-only)."""
    if os.name != "nt":
        raise OSError("物理盘坏道检测只支持 Windows 真机")
    import ctypes
    from ctypes import wintypes
    path = physical_drive_path(disk_number)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = kernel32.CreateFileW(
        path, 0x80000000, 0x00000001 | 0x00000002, None, 3, 0, None)
    if handle == ctypes.c_void_p(-1).value or not handle:
        raise OSError(
            f"打不开 {path}（错误码 {ctypes.get_last_error()}）："
            "通常需要以管理员身份运行 SharkDisk")
    try:
        length = ctypes.c_int64(0)
        returned = wintypes.DWORD(0)
        ok = kernel32.DeviceIoControl(
            handle, 0x0007405C, None, 0, ctypes.byref(length), 8,
            ctypes.byref(returned), None)
        if not ok or length.value <= 0:
            raise OSError(
                f"读不到磁盘 {disk_number} 的容量"
                f"（错误码 {ctypes.get_last_error()}）")
        return int(length.value)
    finally:
        kernel32.CloseHandle(handle)


class SurfaceJobManager:
    """One surface-scan job at a time, run on a daemon thread."""

    def __init__(self, reader_factory=None, size_provider=None):
        self._lock = threading.Lock()
        self._job = None
        self._reader_factory = reader_factory
        self._size_provider = size_provider

    def start(self, body):
        if not isinstance(body, dict) or body.get("confirm") is not True:
            return {"error": "未确认（confirm 必须为布尔 true），未开始检测"}
        try:
            disk_number = validate_disk_number(body.get("disk_number"))
        except ValueError as e:
            return {"error": str(e)}
        mode = body.get("mode", "quick")
        if mode not in ("quick", "full"):
            return {"error": "mode 必须是 quick 或 full"}
        block_kb = body.get("block_kb", 1024)
        if isinstance(block_kb, bool) or not isinstance(block_kb, int) \
                or not 4 <= block_kb <= 65536 or block_kb % 4:
            return {"error": "block_kb 必须是 4 的倍数（4-65536）"}
        with self._lock:
            if self._job and self._job["state"] == "running":
                return {"error": "已有坏道检测在进行，等它完成或先取消"}
            job = {"job_id": uuid.uuid4().hex[:16],
                   "disk_number": disk_number, "mode": mode,
                   "state": "running", "scanner": None,
                   "cancel": threading.Event(), "snapshot": None,
                   "error": None}
            self._job = job
        thread = threading.Thread(target=self._run,
                                  args=(job, block_kb * 1024),
                                  daemon=True)
        thread.start()
        return self.status(job["job_id"])

    def _run(self, job, block_bytes):
        reader = None
        try:
            size = (self._size_provider or windows_disk_size)(
                job["disk_number"])
            reader = (self._reader_factory or WindowsPhysicalDriveReader)(
                job["disk_number"])
            scanner = SurfaceScanner(size, block_bytes, job["mode"], reader)
            with self._lock:
                job["scanner"] = scanner
            job["snapshot"] = scanner.run(cancel_event=job["cancel"])
            job["state"] = scanner.state
        except Exception as e:
            job["state"] = "error"
            job["error"] = str(e)
            job["snapshot"] = None
        finally:
            if reader is not None and hasattr(reader, "close"):
                reader.close()

    def status(self, job_id):
        with self._lock:
            job = self._job
            if not job or job["job_id"] != job_id:
                return {"error": "job 不存在（可能已过期或 id 不对）"}
            scanner = job["scanner"]
            snap = scanner.snapshot() if scanner is not None else \
                (job["snapshot"] or {})
        base = {"job_id": job["job_id"], "state": job["state"],
                "disk_number": job["disk_number"], "mode": job["mode"],
                "total_bytes": 0, "scanned_bytes": 0, "percent": 0.0,
                "blocks_total": 0, "blocks_done": 0, "elapsed_s": 0.0,
                "eta_s": None, "speed_mbps": 0.0, "current_offset": 0,
                "histogram": {b: 0 for b in HISTOGRAM_BUCKETS},
                "bad_blocks": [], "slow_blocks": [],
                "verdict": job["state"], "error": job["error"]}
        base.update(snap)
        base["job_id"] = job["job_id"]
        base["disk_number"] = job["disk_number"]
        if job["error"]:
            base["error"] = job["error"]
            base["state"] = "error"
        return base

    def cancel(self, job_id):
        with self._lock:
            job = self._job
            if not job or job["job_id"] != job_id:
                return {"error": "job 不存在（可能已过期或 id 不对）"}
            job["cancel"].set()
        return self.status(job_id)


# ------------------------------------------------- NVMe SMART/Health log --
# Log Page 02h via IOCTL_STORAGE_QUERY_PROPERTY +
# StorageAdapterProtocolSpecificProperty (49) / ProtocolTypeNvme /
# NVMeDataTypeLogPage. Verified on UMIS RPITJ512VME2OWD 2026-12-17:
# power cycles/hours, data units read/written etc. all real.
# Read-only; honest error string when the driver refuses.

def parse_nvme_log(data):
    """Parse 512-byte NVMe SMART/Health Information Log Page 02h."""
    if not data or len(data) < 192:
        return None
    import struct as _st
    u128 = lambda o: int.from_bytes(data[o:o + 16], "little")
    temp_k = _st.unpack_from("<H", data, 1)[0]
    if not (200 <= temp_k <= 400) or data[3] > 100:
        return None
    read_units, written_units = u128(32), u128(48)
    return {
        "critical_warning": data[0],
        "temperature_c": temp_k - 273,
        "available_spare": data[3],
        "available_spare_threshold": data[4],
        "percentage_used": data[5],
        "data_units_read": read_units,
        "data_units_written": written_units,
        # 1 data unit = 512 KB (1000 * 512 bytes)
        "data_read_tb": round(read_units * 512000 / 1e12, 2),
        "data_written_tb": round(written_units * 512000 / 1e12, 2),
        "host_read_commands": u128(64),
        "host_write_commands": u128(80),
        "controller_busy_minutes": u128(96),
        "power_cycles": u128(112),
        "power_on_hours": u128(128),
        "unsafe_shutdowns": u128(144),
        "media_errors": u128(160),
        "error_log_entries": u128(176),
        "source": "NVMe SMART/Health Log Page 02h (IOCTL_STORAGE_QUERY_PROPERTY)",
    }


def read_nvme_log_windows(disk_number):
    """(nvme_dict|None, error_str|None). Windows only, read-only."""
    if os.name != "nt":
        return None, "NVMe 日志读取只支持 Windows"
    if isinstance(disk_number, bool) or not isinstance(disk_number, int) \
            or disk_number < 0:
        return None, "磁盘号不对"
    import ctypes
    import struct as _st
    from ctypes import wintypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    path = f"\\\\.\\PhysicalDrive{disk_number}"
    h = k.CreateFileW(path, 0xC0000000, 3, None, 3, 0, None)
    if h in (-1, 0xFFFFFFFFFFFFFFFF):
        err = ctypes.get_last_error()
        h = k.CreateFileW(path, 0, 3, None, 3, 0, None)
        if h in (-1, 0xFFFFFFFFFFFFFFFF):
            return None, f"打开 {path} 失败 Win32 错误 {err}（可能需管理员）"
    try:
        buf = bytearray(8 + 40 + 4096)
        _st.pack_into("<II", buf, 0, 49, 0)  # AdapterProtocolSpecific
        # ProtocolTypeNvme=3, LogPage=2, page 0x02, offset 40, len 4096
        _st.pack_into("<IIIIIIIIII", buf, 8, 3, 2, 0x02, 0, 40, 4096,
                      0, 0, 0, 0)
        out = ctypes.create_string_buffer(16384)
        ret = wintypes.DWORD(0)
        ok = k.DeviceIoControl(h, 0x002D1400, bytes(buf), len(buf),
                               out, 16384, ctypes.byref(ret), None)
        if not ok:
            return None, (f"IOCTL_STORAGE_QUERY_PROPERTY 失败 Win32 错误 "
                          f"{ctypes.get_last_error()}（驱动可能拦截，需管理员）")
        data = out.raw[:ret.value]
        # Descriptor: Version, Size, ProtocolSpecificData(40) then log
        for off in (48, 44, 40):
            parsed = parse_nvme_log(data[off:off + 512])
            if parsed:
                return parsed, None
        return None, f"NVMe 日志返回 {ret.value} 字节但解析不通过"
    finally:
        k.CloseHandle(h)


def merge_nvme(d):
    """Fill missing counters from NVMe log; never fake. Returns d."""
    if str(d.get("bus_type") or "").upper() != "NVME":
        return d
    nvme, err = read_nvme_log_windows(d.get("disk_number"))
    if not nvme:
        d["nvme"] = None
        d["nvme_error"] = err
        return d
    d["nvme"] = nvme
    d.pop("nvme_error", None)
    # NVMe log is authoritative for these counters.
    d["temperature_c"] = nvme["temperature_c"]
    d["wear_percent"] = nvme["percentage_used"]
    d["power_on_hours"] = nvme["power_on_hours"]
    d["start_stop_cycles"] = nvme["power_cycles"]
    if d.get("read_errors_uncorrected") is None:
        d["read_errors_uncorrected"] = nvme["media_errors"]
    return d
