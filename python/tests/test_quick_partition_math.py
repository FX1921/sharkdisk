"""Quick-partition layout arithmetic at the public planner boundary."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import aomei_features as af

MIB = 1024 * 1024


class QuickPartitionMathTests(unittest.TestCase):
    def test_equal_percentages_fill_odd_usable_capacity_without_overlap(self):
        specs = [
            {"label": "Data1", "fs": "NTFS", "percent": 50},
            {"label": "Data2", "fs": "NTFS", "percent": 50},
        ]
        original = [dict(spec) for spec in specs]

        plan = af.plan_quick_partition(65 * MIB, partitions=specs)

        self.assertEqual(plan["usable_bytes"], 63 * MIB)
        self.assertEqual([p["size"] for p in plan["layout"]],
                         [32 * MIB, 31 * MIB])
        self.assertEqual(sum(p["size"] for p in plan["layout"]),
                         plan["usable_bytes"])
        self.assertEqual(plan["layout"][0]["offset"] +
                         plan["layout"][0]["size"],
                         plan["layout"][1]["offset"])
        self.assertEqual(specs, original)

    def test_percentage_group_rounds_up_once_and_rest_uses_remaining_capacity(self):
        specs = [
            {"label": "Data", "fs": "NTFS", "percent": 25},
            {"label": "Archive", "fs": "NTFS", "rest": True},
        ]

        plan = af.plan_quick_partition(512 * MIB, style="MBR",
                                       partitions=specs)

        self.assertEqual(plan["usable_bytes"], 511 * MIB)
        self.assertEqual([p["size"] for p in plan["layout"]],
                         [128 * MIB, 383 * MIB])
        self.assertEqual(sum(p["size"] for p in plan["layout"]),
                         plan["usable_bytes"])


if __name__ == "__main__":
    unittest.main()
