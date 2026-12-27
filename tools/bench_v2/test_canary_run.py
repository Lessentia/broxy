"""Exercise the cold-cache boundary without invoking a model or clearing a real cache."""
import argparse
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import canary_v2 as canary


class ColdRun(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.corpus = self.root / "corpus.jsonl"
        config = self.root / "model.json"
        config.write_text('{"report":{"config":{}}}', encoding="utf-8")
        self.args = argparse.Namespace(
            no_build=True, cold=True, small_dir=self.root, base_dir=self.root, runtime=self.root,
            cache_dir=self.root / "cache", corpus=self.corpus, expected_tier="dev", stage="precision",
            coefficients=config, cascade_fit=config, out=None, e8=None, workers=1,
        )
        self.row = dict(id="case", tier="dev", stratum="S1", text="test", polarity="clean", gold_spans=[])
        self.effects = []
        self.enterContext(patch.multiple(
            canary, ensure_engine_binary=lambda **kw: self.root / "engine",
            ensure_gate2d_binary=lambda **kw: self.root / "gate", collect_provenance=lambda **kw: {},
            make_policy_file=lambda *args: self.effects.append("policy"),
            _clear_canary_cold_cache_dir=lambda *args, **kw: self.effects.append("purge"),
            validate_canary_report=lambda report: None, attach_provenance=lambda *args: None,
        ))
        self.enterContext(patch.object(canary.subprocess, "run", self.engine))
        mkdtemp = tempfile.mkdtemp
        self.enterContext(patch.object(canary.tempfile, "mkdtemp", lambda **kw: mkdtemp(dir=self.root)))

    def engine(self, cmd, **kwargs):
        self.effects.append("engine")
        Path(cmd[cmd.index("--out") + 1]).write_text("{}", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0)

    def test_invalid_input_never_purges(self):
        row = json.dumps(self.row)
        audit = json.dumps(self.row | {"tier": "audit", "local_audit_only": True})
        for tier, data in [
            ("dev", None), ("dev", ""), ("dev", audit), (None, row + "\n" + audit),
            ("dev", row.replace('"tier": "dev"', '"tier": "audit", "tier": "dev"')),
            ("dev", row + "\n{"), ("dev", "null"), ("dev", json.dumps(self.row | {"text": ""})),
            ("dev", json.dumps(self.row | {"polarity": "sensitive", "gold_spans": [{"substring": "test"}]})),
            ("dev", json.dumps(self.row | {"doctor_probe": 1})),
            ("dev", json.dumps(self.row | {"pair_id": 9})),
            ("dev", json.dumps(self.row | {"must_preserve_tokens": [1]})),
        ]:
            with self.subTest(tier=tier, data=data):
                self.args.expected_tier = tier
                if data is not None:
                    self.corpus.write_text(data, encoding="utf-8")
                with self.assertRaises((ValueError, FileNotFoundError, RuntimeError)):
                    canary.cmd_run(self.args)
                self.assertEqual(self.effects, [])

    def test_warm_audit_accepts_engine_defaults_and_keeps_cache(self):
        self.args.cold = False
        self.args.expected_tier = "audit"
        row = self.row | {"tier": "audit", "local_audit_only": True}
        del row["gold_spans"]
        self.corpus.write_text(json.dumps(row), encoding="utf-8")
        self.assertEqual(canary.cmd_run(self.args)["mode"], "warm")
        self.assertEqual(self.effects, ["policy", "engine"])

    def test_purge_follows_policy_and_is_excluded_from_timing(self):
        self.corpus.write_text(json.dumps(self.row), encoding="utf-8")
        self.args.expected_tier = None
        with patch.object(canary.time, "monotonic", side_effect=[0, 1, 6, 8]):
            report = canary.cmd_run(self.args)
        self.assertEqual(self.effects, ["policy", "purge", "engine"])
        self.assertEqual(report["wall_ms"], 3000.0)
