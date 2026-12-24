"""Virtual-disk partition engine prototype. Operates ONLY on image files.

Layout model: partitions are byte regions in a raw image file; each
partition payload is preserved byte-for-byte across move/resize. Journal +
checksums provide crash-recovery semantics for the prototype.

Hardened 2026-12-16:
  - No asserts for validation (python -O strips them): every check raises
    ValueError, and every operation is pre-validated on a layout copy
    BEFORE any byte is written, so an invalid move/resize can no longer
    corrupt a neighbouring partition and only fail afterwards.
  - In-memory state rolls back if persisting metadata fails.
  - Metadata is written atomically (tmp + fsync + os.replace).
  - move() copies in chunks (no whole-partition read into RAM), uses a
    unique snapshot name, and always cleans the snapshot up.
  - payload_hash() raises on a truncated image instead of spinning.
  - create()/clone_to() refuse device paths and refuse to overwrite an
    existing file.
  - auto_extend_plan() validates inputs and moves blocker partitions
    right-to-left so each step lands in already-freed space.
"""
import copy, hashlib, json, os, secrets, shutil

SECTOR = 512
CHUNK = 1024 * 1024


def align(n, a=1024 * 1024):
    return (n + a - 1) // a * a


class Partition:
    def __init__(self, name, start, size, fs="NTFS", used=0):
        self.name = name
        self.start = start
        self.size = size
        self.fs = fs
        self.used = used

    def to_dict(self):
        return vars(self).copy()


def _check_image_path(path):
    path = os.fspath(path)
    low = path.replace("\\", "/").lower()
    if low.startswith(("/dev/", "//./physicaldrive", "//./")) \
            or low in ("/dev/null",):
        raise ValueError(f"refusing device path: {path}")
    return path


def _validate_layout(parts, disk_size):
    names = set()
    for p in parts:
        if not isinstance(p.name, str) or not p.name:
            raise ValueError("partition name must be a non-empty string")
        if p.name in names:
            raise ValueError(f"duplicate partition name {p.name}")
        names.add(p.name)
        for field in ("start", "size", "used"):
            v = getattr(p, field)
            if isinstance(v, bool) or not isinstance(v, (int, float)) \
                    or v != v or v in (float("inf"), float("-inf")):
                raise ValueError(f"{p.name}.{field} is not a finite number")
        if p.start < 0 or p.size <= 0 or p.used < 0:
            raise ValueError(f"{p.name}: start/size/used out of range")
        if p.used > p.size:
            raise ValueError(f"{p.name}: used > size")
        if p.start + p.size > disk_size:
            raise ValueError(f"{p.name}: out of bounds")
    prev_end = 0
    for p in sorted(parts, key=lambda x: x.start):
        if p.start < prev_end:
            raise ValueError(f"overlap at {p.name}")
        prev_end = p.start + p.size
    return True


class VirtualDisk:
    def __init__(self, path, size_mb=512):
        self.path = _check_image_path(path)
        if isinstance(size_mb, bool) or not isinstance(size_mb, (int, float)) \
                or size_mb <= 0:
            raise ValueError("size_mb must be positive")
        self.size = int(size_mb * 1024 * 1024)
        self.parts = []

    @classmethod
    def open(cls, path):
        """Open a virtual image and validate its persisted metadata."""
        path = _check_image_path(path)
        with open(path + ".json", encoding="utf-8") as stream:
            metadata = json.load(stream)
        if not isinstance(metadata, dict):
            raise ValueError("image metadata must be an object")
        size = metadata.get("size")
        rows = metadata.get("parts")
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            raise ValueError("image metadata size is invalid")
        if not isinstance(rows, list):
            raise ValueError("image metadata parts must be a list")
        parts = []
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("name"), str):
                raise ValueError("image metadata contains an invalid partition")
            parts.append(Partition(row["name"], row.get("start"),
                                   row.get("size"), row.get("fs", "NTFS"),
                                   row.get("used")))
        vd = cls(path, 1)
        vd.size = size
        vd.parts = parts
        actual_size = os.path.getsize(path)
        if actual_size != size:
            raise ValueError(f"image size mismatch: metadata {size} bytes, "
                             f"file {actual_size} bytes")
        vd.validate()
        return vd

    # -- persistence ---------------------------------------------------
    @property
    def _recovery_path(self):
        return self.path + ".recovery"

    def _ensure_clear(self):
        pending = self.incomplete_transactions()
        if pending:
            raise ValueError("unresolved virtual-disk transaction; recovery "
                             "is required before mutation")

    def _write_recovery_marker(self, entry):
        tmp = f"{self._recovery_path}.tmp-{os.getpid()}-{secrets.token_hex(4)}"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(entry, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self._recovery_path)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)

    def _save_meta(self):
        """Persist metadata for a caller that already owns transaction intent."""
        tmp = f"{self.path}.json.tmp-{os.getpid()}-{secrets.token_hex(4)}"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"size": self.size,
                           "parts": [p.to_dict() for p in self.parts]},
                          f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path + ".json")
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)

    def save_meta(self):
        self._ensure_clear()
        self._save_meta()

    @staticmethod
    def _transaction_key(entry):
        return {k: v for k, v in entry.items()
                if k != "phase"}

    def journal(self, entry):
        phase = entry.get("phase")
        path = self.path + ".journal"
        if phase == "begin":
            self._ensure_clear()
            self._write_recovery_marker(entry)
        elif phase in ("commit", "rollback"):
            try:
                with open(self._recovery_path, encoding="utf-8") as f:
                    marker = json.load(f)
            except FileNotFoundError as e:
                raise ValueError("transaction recovery marker is missing") from e
            if self._transaction_key(marker) != self._transaction_key(entry):
                raise ValueError("transaction completion does not match intent")
        with open(self.path + ".journal", "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
            f.flush()
            os.fsync(f.fileno())
        if phase in ("commit", "rollback"):
            os.remove(self._recovery_path)

    def incomplete_transactions(self):
        """Return all unresolved/corrupt transaction evidence, fail-closed."""
        path = self.path + ".journal"
        marker = None
        if os.path.exists(self._recovery_path):
            try:
                with open(self._recovery_path, encoding="utf-8") as f:
                    marker = json.load(f)
                if not isinstance(marker, dict) or marker.get("phase") != "begin":
                    raise ValueError("invalid recovery marker")
            except (OSError, ValueError) as e:
                marker = {"error": f"corrupt recovery marker: {e}"}
        open_ops = []
        corrupt = []
        if os.path.exists(path):
            with open(path, encoding="utf-8", errors="replace") as f:
                for line_no, line in enumerate(f, 1):
                    try:
                        e = json.loads(line)
                    except ValueError:
                        corrupt.append({"error": f"corrupt journal line {line_no}"})
                        continue
                    if not isinstance(e, dict):
                        corrupt.append({"error": f"invalid journal record {line_no}"})
                        continue
                    if e.get("phase") == "begin":
                        open_ops.append(e)
                    elif e.get("phase") in ("commit", "rollback"):
                        key = self._transaction_key(e)
                        match = next((i for i in range(len(open_ops) - 1, -1, -1)
                                      if self._transaction_key(open_ops[i]) == key), None)
                        if match is None:
                            corrupt.append({"error": "unmatched transaction completion",
                                            "record": e})
                        else:
                            open_ops.pop(match)
                    else:
                        corrupt.append({"error": f"unknown journal phase at line {line_no}"})
        elif marker is not None:
            corrupt.append({"error": "journal missing while recovery marker exists"})
        if marker is not None:
            if isinstance(marker.get("error"), str):
                open_ops.append(marker)
            elif marker not in open_ops:
                open_ops.append(marker)
        open_ops.extend(corrupt)
        return open_ops

    # -- helpers ---------------------------------------------------------
    def _get(self, name):
        for p in self.parts:
            if p.name == name:
                return p
        raise KeyError(name)

    def validate(self):
        return _validate_layout(self.parts, self.size)

    def _apply(self, new_parts, journal_entry):
        """Validate the candidate layout, journal, persist, then commit
        in memory. On any failure the old state is kept."""
        self._ensure_clear()
        _validate_layout(new_parts, self.size)
        entry = dict(journal_entry)
        self.journal({**entry, "phase": "begin"})
        old = self.parts
        self.parts = new_parts
        try:
            self._save_meta()
        except BaseException:
            self.parts = old
            raise
        self.journal({**entry, "phase": "commit"})

    def _fill(self, p):
        block = (p.name.encode() * 4096)[:65536]
        with open(self.path, "r+b") as f:
            f.seek(p.start)
            remaining = p.used
            while remaining > 0:
                n = min(remaining, len(block))
                written = f.write(block[:n])
                if written <= 0:
                    raise OSError("short write while filling image")
                remaining -= written

    def payload_hash(self, p):
        h = hashlib.sha256()
        with open(self.path, "rb") as f:
            f.seek(p.start)
            remaining = p.used
            while remaining > 0:
                chunk = f.read(min(remaining, CHUNK))
                if not chunk:
                    raise OSError(
                        f"image truncated: {p.name} payload incomplete")
                h.update(chunk)
                remaining -= len(chunk)
        return h.hexdigest()

    @staticmethod
    def _file_hash(path):
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(CHUNK)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()

    # -- operations ------------------------------------------------------
    def create(self, parts):
        self._ensure_clear()
        _validate_layout(parts, self.size)  # before touching any file
        if os.path.exists(self.path):
            raise ValueError(f"image already exists, refusing to "
                             f"overwrite: {self.path}")
        with open(self.path, "wb") as f:
            f.truncate(self.size)
        self.parts = parts
        try:
            for p in parts:
                self._fill(p)
            self.save_meta()
        except BaseException:
            self.parts = []
            raise
        return self

    def move(self, name, new_start):
        self._ensure_clear()
        p = self._get(name)
        candidate = copy.deepcopy(self.parts)
        next(x for x in candidate if x.name == name).start = new_start
        _validate_layout(candidate, self.size)  # before writing any byte
        before = self.payload_hash(p)
        snapshot = f"{self.path}.recovery-snapshot-{os.getpid()}-{secrets.token_hex(4)}"
        try:
            with open(self.path, "rb") as src, open(snapshot, "xb") as dst:
                shutil.copyfileobj(src, dst, CHUNK)
                dst.flush()
                os.fsync(dst.fileno())
            if os.path.getsize(snapshot) != self.size \
                    or self._file_hash(snapshot) != self._file_hash(self.path):
                raise OSError("recovery snapshot verification failed")
        except BaseException:
            if os.path.exists(snapshot):
                os.remove(snapshot)
            raise

        entry = {"op": "move", "name": name, "from": p.start,
                 "to": new_start, "hash": before,
                 "recovery_snapshot": snapshot,
                 "recovery_snapshot_hash": self._file_hash(snapshot)}
        self.journal({**entry, "phase": "begin"})
        old_start = p.start

        def restore_snapshot():
            shutil.copyfile(snapshot, self.path)
            with open(self.path, "r+b") as restored:
                restored.flush()
                os.fsync(restored.fileno())
            if os.path.getsize(self.path) != self.size \
                    or self._file_hash(self.path) != self._file_hash(snapshot):
                raise OSError("restored image failed full snapshot verification")

        try:
            with open(snapshot, "rb") as t, open(self.path, "r+b") as f:
                t.seek(p.start)
                f.seek(new_start)
                remaining = p.used
                while remaining > 0:
                    chunk = t.read(min(remaining, CHUNK))
                    if not chunk:
                        raise OSError("snapshot truncated during move")
                    written = f.write(chunk)
                    if written != len(chunk):
                        raise OSError("short write during move")
                    remaining -= len(chunk)
                f.flush()
                os.fsync(f.fileno())
            p.start = new_start
            if self.payload_hash(p) != before:
                raise OSError("payload corrupted on move")
            self._save_meta()
        except BaseException as error:
            p.start = old_start
            try:
                restore_snapshot()
                self._save_meta()
                self.journal({**entry, "phase": "rollback"})
            except BaseException as rollback_error:
                raise OSError(
                    f"move failed ({error}); rollback failed ({rollback_error}); "
                    f"verified recovery snapshot retained at {snapshot}") from error
            os.remove(snapshot)
            raise
        self.journal({**entry, "phase": "commit"})
        try:
            os.remove(snapshot)
        except OSError:
            pass
        return p

    def recover_move_snapshot(self):
        """Restore one interrupted move from its journal-bound full snapshot."""
        pending = self.incomplete_transactions()
        if len(pending) != 1:
            raise ValueError("recovery requires exactly one unresolved transaction")
        entry = pending[0]
        if entry.get("op") != "move" or entry.get("phase") != "begin":
            raise ValueError("only an interrupted move can use snapshot recovery")
        try:
            with open(self._recovery_path, encoding="utf-8") as stream:
                marker = json.load(stream)
        except (OSError, ValueError) as error:
            raise ValueError("recovery marker is missing or corrupt") from error
        if not isinstance(marker, dict) or marker.get("phase") != "begin" \
                or self._transaction_key(marker) != self._transaction_key(entry):
            raise ValueError("recovery marker does not match the pending move")
        snapshot = entry.get("recovery_snapshot")
        expected_hash = entry.get("recovery_snapshot_hash")
        if not isinstance(snapshot, str) or not isinstance(expected_hash, str):
            raise ValueError("recovery snapshot identity or hash is missing")
        expected_dir = os.path.abspath(os.path.dirname(self.path) or ".")
        if os.path.abspath(os.path.dirname(snapshot) or ".") != expected_dir \
                or not os.path.basename(snapshot).startswith(
                    os.path.basename(self.path) + ".recovery-snapshot-") \
                or os.path.islink(snapshot):
            raise ValueError("recovery snapshot is outside the image recovery area")
        if os.path.getsize(snapshot) != self.size \
                or self._file_hash(snapshot) != expected_hash:
            raise OSError("recovery snapshot failed length or hash verification")
        name = entry.get("name")
        old_start = entry.get("from")
        if isinstance(old_start, bool) or not isinstance(old_start, int) \
                or old_start < 0:
            raise ValueError("recovery move origin is invalid")
        candidate = copy.deepcopy(self.parts)
        part = next((p for p in candidate if p.name == name), None)
        if part is None:
            raise ValueError("recovery partition is missing from metadata")
        part.start = old_start
        _validate_layout(candidate, self.size)

        with open(snapshot, "rb") as source, open(self.path, "r+b") as restored:
            remaining = self.size
            restored.seek(0)
            while remaining > 0:
                chunk = source.read(min(remaining, CHUNK))
                if not chunk:
                    raise OSError("recovery snapshot was truncated during restore")
                written = restored.write(chunk)
                if written != len(chunk):
                    raise OSError("short write while restoring recovery snapshot")
                remaining -= written
            restored.flush()
            os.fsync(restored.fileno())
        if os.path.getsize(self.path) != self.size \
                or self._file_hash(self.path) != expected_hash:
            raise OSError("restored image failed full snapshot verification")
        previous = self.parts
        self.parts = candidate
        try:
            self._save_meta()
        except BaseException:
            self.parts = previous
            raise
        self.journal({**entry, "phase": "rollback"})
        try:
            os.remove(snapshot)
        except OSError:
            pass
        return self.check()

    def resize(self, name, new_size):
        candidate = copy.deepcopy(self.parts)
        next(x for x in candidate if x.name == name).size = new_size
        self._apply(candidate, {"op": "resize", "name": name,
                                "to": new_size})
        return self._get(name)

    def split(self, name, at, new_name):
        p = self._get(name)
        if not (p.used <= at < p.size):
            raise ValueError("split point must be >= used and < size")
        candidate = copy.deepcopy(self.parts)
        cp = next(x for x in candidate if x.name == name)
        candidate.append(Partition(new_name, cp.start + at, cp.size - at,
                                   cp.fs, 0))
        cp.size = at
        candidate.sort(key=lambda x: x.start)
        self._apply(candidate, {"op": "split", "name": name, "at": at})
        return self._get(new_name)

    def merge(self, a, b):
        pa, pb = self._get(a), self._get(b)
        if pa.start + pa.size != pb.start:
            raise ValueError("partitions are not adjacent")
        if pb.used != 0:
            raise ValueError("merge target must be empty in prototype")
        candidate = copy.deepcopy(self.parts)
        ca = next(x for x in candidate if x.name == a)
        cb = next(x for x in candidate if x.name == b)
        ca.size += cb.size
        candidate.remove(cb)
        self._apply(candidate, {"op": "merge", "a": a, "b": b})
        return self._get(a)

    def clone_to(self, dst_path):
        self._ensure_clear()
        dst_path = _check_image_path(dst_path)
        if os.path.exists(dst_path):
            raise ValueError(f"destination exists, refusing to "
                             f"overwrite: {dst_path}")
        tmp = f"{dst_path}.tmp-{os.getpid()}-{secrets.token_hex(4)}"
        try:
            with open(self.path, "rb") as src, open(tmp, "wb") as dst:
                shutil.copyfileobj(src, dst, CHUNK)
                dst.flush()
                os.fsync(dst.fileno())
            os.replace(tmp, dst_path)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
        shutil.copyfile(self.path + ".json", dst_path + ".json")
        return dst_path

    def check(self):
        self.validate()
        incomplete = self.incomplete_transactions()
        return {"parts": len(self.parts),
                "incomplete_transactions": incomplete,
                "hashes": {p.name: self.payload_hash(p)[:12]
                           for p in self.parts},
                "ok": not incomplete}


def auto_extend_plan(parts, target, donor, amount):
    """One-click extend: shrink donor from the left, move blockers
    right-to-left into the freed space, extend target. Plan only."""
    if isinstance(amount, bool) or not isinstance(amount, (int, float)) \
            or amount != amount or amount in (float("inf"),) or amount <= 0:
        raise ValueError("amount must be a finite number > 0")
    names = [p["name"] for p in parts]
    if len(set(names)) != len(names):
        raise ValueError("duplicate partition names")
    if target not in names or donor not in names:
        raise ValueError("target/donor not in partition list")
    ti, di = names.index(target), names.index(donor)
    if di <= ti:
        raise ValueError("donor must be right of target in prototype")
    ops = [{"op": "shrink_left", "name": donor, "amount": amount}]
    # Rightmost blocker first: it moves into the space freed by the donor,
    # then each next blocker moves into the space the previous one vacated.
    for p in reversed(parts[ti + 1:di]):
        ops.append({"op": "move_right", "name": p["name"],
                    "amount": amount})
    ops.append({"op": "extend_right", "name": target, "amount": amount})
    return ops
