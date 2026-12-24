"""Virtual image recovery only. No device paths or live partition operations."""
import hashlib
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import engine
from engine import Partition, VirtualDisk


class VirtualRecovery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "disk.img"
        self.log = self.path.with_suffix(".img.journal")
        self.vd = VirtualDisk(self.path, 1 / 16).create([
            Partition("A", 0, 32768, used=16384)])
        self.path.write_bytes(bytes(range(251)) * 261 + bytes(25))

    def test_unrelated_commit_cannot_clear_interruption(self):
        self.vd.journal({"op": "move", "name": "A", "phase": "begin"})
        with self.log.open("a", encoding="utf-8") as stream:
            stream.write('{"op":"move","name":"B","phase":"commit"}\n')
        report = self.vd.check()
        self.assertFalse(report["ok"])
        self.assertEqual(report["incomplete_transactions"][0]["name"], "A")
        original = self.path.read_bytes()
        clone = self.path.with_name("clone.img")
        with self.assertRaises(ValueError):
            self.vd.move("A", 1024)
        with self.assertRaises(ValueError):
            self.vd.resize("A", 32769)
        with self.assertRaises(ValueError):
            self.vd.save_meta()
        with self.assertRaises(ValueError):
            self.vd.clone_to(clone)
        self.assertFalse(clone.exists())
        self.assertEqual(self.path.read_bytes(), original)

    def test_move_failure_restores_image_and_clears_intent(self):
        original = self.path.read_bytes()
        before = self.vd.payload_hash(self.vd.parts[0])
        real_save = self.vd._save_meta
        calls = [0]

        def fail_once_then_save():
            calls[0] += 1
            if calls[0] == 1:
                raise OSError("simulated metadata failure")
            return real_save()

        with mock.patch.object(self.vd, "_save_meta",
                               side_effect=fail_once_then_save):
            with self.assertRaisesRegex(OSError, "metadata failure"):
                self.vd.move("A", 1024)
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(self.vd.parts[0].start, 0)
        self.assertEqual(self.vd.payload_hash(self.vd.parts[0]), before)
        self.assertEqual(self.vd.incomplete_transactions(), [])
        self.assertFalse(list(self.path.parent.glob("disk.img.recovery-snapshot-*")))

    def test_failed_rollback_retains_verified_snapshot_and_blocks_writes(self):
        original = self.path.read_bytes()
        with mock.patch.object(self.vd, "_save_meta",
                               side_effect=OSError("simulated metadata failure")):
            with mock.patch.object(engine.shutil, "copyfile",
                                   side_effect=OSError("simulated rollback failure")):
                with self.assertRaisesRegex(OSError, "recovery snapshot"):
                    self.vd.move("A", 1024)
        snapshots = list(self.path.parent.glob("disk.img.recovery-snapshot-*"))
        self.assertEqual(len(snapshots), 1)
        self.assertEqual(snapshots[0].read_bytes(), original)
        self.assertTrue(self.vd.incomplete_transactions())
        with self.assertRaises(ValueError):
            self.vd.move("A", 2048)

        interrupted = self.path.read_bytes()
        snapshot_bytes = snapshots[0].read_bytes()
        snapshots[0].write_bytes(snapshot_bytes[:-1] + bytes([snapshot_bytes[-1] ^ 1]))
        with self.assertRaisesRegex(OSError, "snapshot failed"):
            self.vd.recover_move_snapshot()
        self.assertEqual(self.path.read_bytes(), interrupted)
        snapshots[0].write_bytes(snapshot_bytes)

        # Once the metadata-path failure is removed, the retained durable
        # snapshot is an explicit, repeatable recovery path.
        self.vd = VirtualDisk.open(self.path)
        self.vd.recover_move_snapshot()
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(self.vd.parts[0].start, 0)
        self.assertEqual(self.vd.incomplete_transactions(), [])
        self.assertTrue(self.vd.check()["ok"])
        self.assertFalse(snapshots[0].exists())

    def test_commit_failure_is_reported_and_keeps_mutations_blocked(self):
        real_journal = self.vd.journal

        def fail_commit(entry):
            if entry.get("phase") == "commit":
                raise OSError("simulated journal commit failure")
            return real_journal(entry)

        with mock.patch.object(self.vd, "journal", side_effect=fail_commit):
            with self.assertRaisesRegex(OSError, "journal commit failure"):
                self.vd.resize("A", 32768)
        self.assertFalse(self.vd.check()["ok"])
        with self.assertRaises(ValueError):
            self.vd.resize("A", 32768)

    def test_incomplete_snapshot_is_rejected_before_any_move(self):
        original = self.path.read_bytes()
        with mock.patch.object(engine.shutil, "copyfileobj",
                               side_effect=lambda src, dst, *_: dst.write(src.read(128))):
            with self.assertRaisesRegex(OSError, "snapshot verification"):
                self.vd.move("A", 1024)
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(self.vd.incomplete_transactions(), [])
        self.assertFalse(list(self.path.parent.glob("disk.img.recovery-snapshot-*")))

    def test_interrupted_move_recovers_after_reopening_image(self):
        original = self.path.read_bytes()
        before = self.vd.payload_hash(self.vd.parts[0])
        snapshot = self.path.with_name("disk.img.recovery-snapshot-crash")
        snapshot.write_bytes(original)
        entry = {"op": "move", "name": "A", "from": 0, "to": 1024,
                 "hash": before, "recovery_snapshot": str(snapshot),
                 "recovery_snapshot_hash": hashlib.sha256(original).hexdigest()}
        self.vd.journal({**entry, "phase": "begin"})

        with self.path.open("r+b") as image:
            image.seek(1024)
            image.write(original[:16384])
            image.flush()
        self.vd.parts[0].start = 1024
        self.vd._save_meta()

        reopened = VirtualDisk.open(self.path)
        self.assertFalse(reopened.check()["ok"])
        reopened.recover_move_snapshot()
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(reopened.parts[0].start, 0)
        self.assertTrue(reopened.check()["ok"])
        self.assertFalse(snapshot.exists())


if __name__ == "__main__":
    unittest.main()
