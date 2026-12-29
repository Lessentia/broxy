"""Tests for Zero-Trace privacy guard, path containment, and strict domain types."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
import tempfile
import unittest

from model_factory.domain import privacy_guard
from model_factory.domain.types import (
    DatasetProvenance,
    DistillationInfo,
    EvalSnapshot,
    ModelRole,
    PrivacyViolationError,
    ValidationError,
)


class PrivacyGuardTests(unittest.TestCase):
    def test_valid_inn_and_snils_checksums(self) -> None:
        self.assertTrue(privacy_guard.is_valid_ru_inn("7707083893"))
        self.assertTrue(privacy_guard.is_valid_ru_inn("500100732259"))
        self.assertFalse(privacy_guard.is_valid_ru_inn("7707083890"))
        self.assertTrue(privacy_guard.is_valid_ru_snils("112", "233", "445", "95"))
        self.assertFalse(privacy_guard.is_valid_ru_snils("112", "233", "445", "99"))

    def test_scan_text_blocks_secrets_pii_and_reasoning_keys(self) -> None:
        samples = [
            ("openai_or_deepseek_key", "key is " + "sk-" + "proj1234567890abcdef1234"),
            ("github_token", "token " + "ghp_" + "1234567890abcdefghij1234"),
            ("pem_private_key", ("-" * 5) + "BEGIN RSA " + "PRIVATE KEY" + ("-" * 5) + "\nabc"),
            ("colab_proxy_token", '{"' + "proxy" + "_" + 'token": "' + ("a" * 16) + '"}'),
            ("reasoning_content_detected", '{"reasoning_content": "step 1"}'),
            ("real_email_pattern", "contact real.person@corp-bank.ru now"),
            ("ru_phone_pattern", "call +7 (916) 555-44-33 today"),
            ("ru_phone_pattern", "WhatsApp+79165554433"),
            ("ru_phone_pattern", "tel+79165554433"),
            ("valid_snils_pattern", "SNILS 112-233-445 95"),
            ("ru_passport_pattern", "Паспорт РФ 45 10 123456"),
            ("valid_inn_pattern", "ИНН 7707083893"),
        ]
        for expected_code, text in samples:
            findings = privacy_guard.scan_text(text)
            codes = {item.code for item in findings}
            self.assertIn(expected_code, codes, f"Missing expected finding {expected_code} for sample")

    def test_scan_text_allows_clean_aggregated_metrics_and_synthetic_domains(self) -> None:
        clean = (
            "Gate 2 Student V7c: VmHWM 470.2 MiB, recall_leaks 21/128, "
            "clean_fast_exit_rate 0.8750, contact admin@example.com, "
            "0 сохранённых цепочек рассуждений (CoT), "
            "uuid=a8123456-7890-4123-8912-345678901234, "
            "sha256=abcdef89165554433abcdef0123456789abcdef0123456789abcdef012345678."
        )
        self.assertEqual(privacy_guard.scan_text(clean), ())

    def test_scan_payload_blocks_prohibited_field_names(self) -> None:
        with self.assertRaises(PrivacyViolationError):
            privacy_guard.assert_clean_payload({"nested": {"reasoning_content": ""}})
        with self.assertRaises(PrivacyViolationError):
            privacy_guard.assert_clean_payload({"session": {"proxy_token": "x"}})

    def test_forbidden_paths_and_containment(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mf_priv_") as tmp_str:
            root = Path(tmp_str)
            allowed = root / "allowed"
            allowed.mkdir(mode=0o700)
            ok_file = allowed / "metrics.json"
            ok_file.write_text('{"ok": true}\n', encoding="utf-8")

            resolved = privacy_guard.assert_path_allowed_for_read(ok_file, [allowed])
            self.assertEqual(resolved, ok_file.resolve())

            exam_dir = allowed / ".broxy" / "ood-exam-v3"
            exam_dir.mkdir(parents=True)
            exam_file = exam_dir / "EXAM_LEDGER.json"
            exam_file.write_text('{"uses": 0}\n', encoding="utf-8")
            with self.assertRaises(PrivacyViolationError):
                privacy_guard.assert_path_allowed_for_read(exam_file, [allowed])

            audit_file = allowed / "ood_audit_rows.jsonl"
            audit_file.write_text("{}\n", encoding="utf-8")
            with self.assertRaises(PrivacyViolationError):
                privacy_guard.assert_path_allowed_for_read(audit_file, [allowed])

            outside = root / "outside.txt"
            outside.write_text("hi\n", encoding="utf-8")
            with self.assertRaises(PrivacyViolationError):
                privacy_guard.assert_path_allowed_for_read(outside, [allowed])

            link_path = allowed / "escape_link.json"
            link_path.symlink_to(outside)
            with self.assertRaises(PrivacyViolationError):
                privacy_guard.assert_path_allowed_for_read(link_path, [allowed])

    def test_write_containment_blocks_exclusive_zone_violations(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mf_write_") as tmp_str:
            repo = Path(tmp_str)
            factory_data = repo / ".broxy" / "model-factory"
            factory_data.mkdir(parents=True)
            ok_target = factory_data / "factory.db"
            self.assertEqual(
                privacy_guard.assert_path_allowed_for_write(ok_target, [factory_data], repo_root=repo),
                ok_target.resolve(),
            )
            bad_target = repo / "crates" / "broxy-gate2d" / "lib.rs"
            with self.assertRaises(PrivacyViolationError):
                privacy_guard.assert_path_allowed_for_write(bad_target, [repo], repo_root=repo)

    def test_approved_bundle_manifest_verification(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mf_bundle_") as tmp_str:
            bundle = Path(tmp_str) / "bundle"
            bundle.mkdir(mode=0o700)
            script = bundle / "train.py"
            payload = b"print('synthetic clean run')\n"
            script.write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()

            verified = privacy_guard.verify_approved_bundle_manifest(
                bundle, {"train.py": digest}, [bundle.parent]
            )
            self.assertEqual(verified, {"train.py": digest})

            with self.assertRaises(PrivacyViolationError):
                privacy_guard.verify_approved_bundle_manifest(bundle, {"train.py": "0" * 64}, [bundle.parent])

            dirty = bundle / "bad.txt"
            dirty_bytes = ("leak " + "sk-" + "proj123456" + "7890abcdef1234").encode("utf-8")
            dirty.write_bytes(dirty_bytes)
            with self.assertRaises(PrivacyViolationError):
                privacy_guard.verify_approved_bundle_manifest(
                    bundle,
                    {"bad.txt": hashlib.sha256(dirty_bytes).hexdigest()},
                    [bundle.parent],
                )

    def test_domain_type_fail_closed_invariants(self) -> None:
        with self.assertRaises(PrivacyViolationError):
            DatasetProvenance.from_dict(
                {
                    "name": "bad",
                    "sources": ["x"],
                    "licenses": ["MIT"],
                    "row_count": 10,
                    "dedup_summary_ru": "ok",
                    "leak_overlaps": 0,
                    "real_pii_count": 1,
                }
            )
        with self.assertRaises(PrivacyViolationError):
            DistillationInfo.from_dict(
                {
                    "used": True,
                    "provider": "deepseek",
                    "mode": "zero_cot",
                    "why_ru": "test",
                    "cost_usd": 0.01,
                    "reasoning_tokens_saved": 5,
                    "gain_before_after_ru": "ok",
                }
            )
        with self.assertRaises(ValidationError):
            EvalSnapshot.from_dict(
                {
                    "snapshot_id": "s1",
                    "role": ModelRole.STUDENT.value,
                    "vmhwm_mib": float("nan"),
                }
            )

    def test_zero_python_assert_ast_nodes_in_core_files(self) -> None:
        factory_root = Path(__file__).resolve().parents[1]
        for rel in (
            "src/model_factory/domain/types.py",
            "src/model_factory/domain/privacy_guard.py",
            "tests/test_privacy_guard.py",
        ):
            target = factory_root / rel
            tree = ast.parse(target.read_text(encoding="utf-8"), filename=str(target))
            asserts = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
            self.assertEqual(asserts, [], f"Found ast.Assert in {rel}")


if __name__ == "__main__":
    unittest.main()
