"""Unit tests for memory admission gate and diagnostic lanes."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import bridge_diagnostic_lanes as lanes
import bridge_memory_resources as mem


class MemoryGateAndLanesTests(unittest.TestCase):
    def test_can_admit_run_allows_healthy_memory(self) -> None:
        fake_snap = {
            "system": {"MemAvailable": 1024 * 1024},
            "totals": {"rss_kib": 200 * 1024},
        }
        with patch("bridge_memory_resources.snapshot", return_value=fake_snap):
            allowed, reason, metrics = mem.can_admit_run(min_available_kib=256 * 1024, max_browser_rss_kib=512 * 1024)
        self.assertTrue(allowed)
        self.assertEqual(reason, "ok")
        self.assertEqual(metrics["mem_available_kib"], 1024 * 1024)

    def test_can_admit_run_blocks_low_memory(self) -> None:
        fake_snap = {
            "system": {"MemAvailable": 100 * 1024},
            "totals": {"rss_kib": 100 * 1024},
        }
        with patch("bridge_memory_resources.snapshot", return_value=fake_snap):
            allowed, reason, _ = mem.can_admit_run(min_available_kib=256 * 1024)
        self.assertFalse(allowed)
        self.assertEqual(reason, "low_system_memory")

    def test_can_admit_run_blocks_excess_browser_rss(self) -> None:
        fake_snap = {
            "system": {"MemAvailable": 1024 * 1024},
            "totals": {"rss_kib": 900 * 1024},
        }
        with patch("bridge_memory_resources.snapshot", return_value=fake_snap):
            allowed, reason, _ = mem.can_admit_run(min_available_kib=256 * 1024, max_browser_rss_kib=512 * 1024)
        self.assertFalse(allowed)
        self.assertEqual(reason, "browser_rss_exceeded")

    def test_diagnostic_lanes_skips_connectivity_under_pressure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            with patch("bridge_diagnostic_lanes.can_admit_run", return_value=(False, "low_system_memory", {"mem_available_kib": 64})):
                res = lanes.run_diagnostic_lanes(state_dir, force=True, now=1000.0)
            self.assertIsNotNone(res)
            self.assertFalse(res["memory"]["allowed"])
            self.assertEqual(res["connectivity"]["status"], "skipped_memory_pressure")
            persisted = json.loads((state_dir / "diagnostic_lanes.json").read_text(encoding="utf-8"))
            self.assertEqual(persisted["memory"]["reason"], "low_system_memory")


if __name__ == "__main__":
    unittest.main()
