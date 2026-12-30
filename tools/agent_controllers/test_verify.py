"""The verifier must be safe even when a CLI returns malformed counters."""

import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from agent_controllers import verify


class ReportBoundaryTests(unittest.TestCase):
    def test_log_views_are_typed_disjoint_and_reconciled_with_measured_bytes(self):
        sizes = {"facts": 20, "text": 30, "context": 40, "triage": 50, "slice": 60}

        def count(n, size):
            return {"calls": n, "complete": n, "output_bytes": size}

        def view(n, size, forced):
            return {**count(n, size), "forced_rework_calls": forced, "planned_check_calls": n - forced}

        views = {
            "status": "complete", "total_views": count(3, 90), "unattributed": count(0, 0),
            "log_facts": view(1, 20, 1), "log_facts_projected": view(1, 20, 1),
            "log_facts_key_only": view(0, 0, 0), "grep_view": view(2, 70, 1),
        }
        operations = {
            "grep_view": count(3, 90), "log_triage": count(1, 50), "slice_budget": count(1, 60),
        }
        window = {
            "metrics": {"logs": count(5, 200), "log_views": views},
            "counts": {"operations": operations},
        }

        def check():
            rec = verify.CheckRecorder()
            verify._check_query_window("last_30_days", window, rec, sizes)
            return verify._scenario_result(rec, {})

        self.assertTrue(check()["ok"])
        marker = "PRIVATE_FIXTURE"
        for target, key, bad in (
            (views["grep_view"], "calls", 3),  # Legacy total includes the projection.
            (views["total_views"], "calls", 4),
            (views["log_facts_projected"], "calls", True),
            (views["log_facts_key_only"], "output_bytes", False),
            (views["log_facts"], "complete", 1.0),
            (views["grep_view"], "planned_check_calls", marker),
            (views["grep_view"], "output_bytes", {marker: 70}),
            (views, "status", marker),
            (operations["slice_budget"], "output_bytes", 59),
            (operations["grep_view"], "output_bytes", 110),
            (window["metrics"]["logs"], "calls", 6),
        ):
            with self.subTest(key=key, bad=bad):
                original = target[key]
                target[key] = bad
                report = check()
                self.assertFalse(report["ok"])
                self.assertNotIn(marker, json.dumps(report))
                target[key] = original

    def test_untrusted_counters_are_never_serialized(self):
        marker = "PRIVATE_FIXTURE"
        for value in (marker, {"nested": marker}, [marker], None, -1, True, 1.0, 2**64):
            with self.subTest(kind=type(value)):
                rec = verify.CheckRecorder()
                rec.expect("exit", True)
                report = verify._scenario_result(rec, {"report_pairs_7d": value})
                self.assertFalse(report["ok"])
                self.assertEqual(report["totals"], {})
                self.assertNotIn(marker, json.dumps(report))

    def test_nested_counts_require_numbers_even_when_windows_agree(self):
        rec = verify.CheckRecorder()
        expected = {"steps": {"recovered": 1}, "extra": [0]}
        self.assertTrue(rec.expect_eq("counts", {"extra": [0], "steps": {"recovered": 1}}, expected))
        for bad in ({"steps": {"recovered": True}, "extra": [0]},
                    {"steps": {"recovered": 1}, "extra": [False]}):
            self.assertFalse(rec.expect_eq("counts", bad, expected))
            self.assertFalse(verify.windows_equal({
                "last_7_days": {"counts": expected},
                "last_30_days": {"counts": bad},
            }))
        self.assertEqual(verify.get_calls({"scan": {"calls": True}}, "scan"), -1)

    def test_only_boolean_values_can_describe_window_equality(self):
        rec = verify.CheckRecorder()
        rec.expect("exit", True)
        values = {"calls_7d": 0, "steps_30d": 2**64 - 1, "windows_equal": False}
        self.assertEqual(verify._scenario_result(rec, values)["totals"], values)
        self.assertFalse(verify._scenario_result(rec, {"windows_equal": 1})["ok"])
        self.assertFalse(rec.expect_eq("empty_count", False, 0))
