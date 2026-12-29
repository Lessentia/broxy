"""Unit tests for Module C: plain-Russian explainer, Zero-Trace SQLite store, and seeded history.

Uses pure Python 3.13 stdlib `unittest` with ZERO Python `assert` statements (`ast.Assert == 0`).
"""

from __future__ import annotations

import ast
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest

from model_factory.domain.explainer import (
    EM_DASH,
    USER_BENEFIT_MARKER,
    build_plain_card,
    lint_plain_card,
)
from model_factory.domain.privacy_guard import scan_payload
from model_factory.domain.types import (
    BacklogStatus,
    ColabQuotaSnapshot,
    ColabRunRecord,
    ColabRunState,
    ComputeBackend,
    ExperimentRecord,
    ModelTrack,
    PlainCard,
    PrivacyViolationError,
    ValidationError,
    Verdict,
)
from model_factory.shell.seed_history import (
    build_seeded_backlog,
    build_seeded_experiments,
    seed_store,
    sync_external_sources,
)
from model_factory.shell.store import FactoryStore


_PACKAGE_ROOT = Path(__file__).resolve().parents[1]
_OWNED_MODULE_C_FILES: tuple[Path, ...] = (
    _PACKAGE_ROOT / "src" / "model_factory" / "domain" / "explainer.py",
    _PACKAGE_ROOT / "src" / "model_factory" / "shell" / "store.py",
    _PACKAGE_ROOT / "src" / "model_factory" / "shell" / "seed_history.py",
    Path(__file__).resolve(),
)


class TestPlainExplainerAndSeedData(unittest.TestCase):
    def test_zero_python_assert_statements_in_module_c(self) -> None:
        for file_path in _OWNED_MODULE_C_FILES:
            tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
            assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
            self.assertEqual(
                len(assert_nodes),
                0,
                msg=f"Found forbidden ast.Assert in {file_path}",
            )

    def test_seeded_experiments_roundtrip_and_pass_plain_lint_and_privacy_guard(self) -> None:
        experiments = build_seeded_experiments()
        expected_ids = [
            "exp-r4-dual3-champion",
            "exp-ft7-v2-r3-colab-t4",
            "exp-ft7-v2-r6-r3-colab-t4",
            "exp-selective-int8-v3",
            "exp-wave5-test1-globaltail-v7c",
            "exp-wave5-test2-canonview-guards",
            "exp-wave5-test3b-zerocot-pilot",
            "exp-visual-w4-axis-d-pplcnet",
            "exp-bitwarden-w4-vault-crypto",
            "exp-wave6c-student-v7c-interim",
            "exp-wave6c-v2-guard-a",
        ]
        self.assertEqual([rec.experiment_id for rec in experiments], expected_ids)

        for rec in experiments:
            self.assertEqual(ExperimentRecord.from_dict(rec.to_dict()), rec)
            for digest in (rec.dataset.sha256, rec.training.review_sha256, rec.artifact_sha256):
                if digest is not None:
                    self.assertRegex(digest, r"^[a-f0-9]{64}$")
                    self.assertFalse(digest.endswith("0" * 16))
            self.assertEqual(
                scan_payload(rec.to_dict(), location=rec.experiment_id),
                (),
                msg=f"Privacy violation in seeded record {rec.experiment_id}",
            )
            self.assertIsNotNone(rec.plain_card)
            card = rec.plain_card
            if card is None:
                self.fail(f"Missing plain_card for {rec.experiment_id}")
            self.assertTrue(
                card.style_lint_passed,
                msg=f"PlainCard lint failed for {rec.experiment_id}: {card.style_lint_warnings}",
            )
            self.assertEqual(card.style_lint_warnings, ())
            passed, warnings = lint_plain_card(card)
            self.assertTrue(passed, msg=f"Re-lint failed for {rec.experiment_id}: {warnings}")
            self.assertEqual(warnings, ())
            self.assertIn(USER_BENEFIT_MARKER, card.section_1_model_role_ru)
            self.assertIn("Когда есть смысл вернуться:", card.section_6_result_explainer_ru)

            sections = (
                card.section_1_model_role_ru,
                card.section_2_before_state_ru,
                card.section_3_dataset_ru,
                card.section_4_training_ru,
                card.section_5_distillation_ru,
                card.section_6_result_explainer_ru,
            )
            for idx, sec in enumerate(sections, start=1):
                self.assertTrue(sec.strip(), msg=f"Empty section {idx} in {rec.experiment_id}")
                self.assertNotIn(EM_DASH, sec, msg=f"Em-dash in section {idx} of {rec.experiment_id}")
                self.assertRegex(sec, r"[А-Яа-яЁё] / [A-Za-z]", msg=f"{rec.experiment_id} section {idx}")

            self.assertEqual(scan_payload(card.to_dict(), location=f"card:{rec.experiment_id}"), ())

            if rec.experiment_id == "exp-wave5-test3b-zerocot-pilot":
                self.assertIn("$0.003628", card.section_5_distillation_ru)
                self.assertIn("= 0", card.section_5_distillation_ru)
                self.assertIn("6.04", card.section_5_distillation_ru)
            elif rec.experiment_id == "exp-wave6c-student-v7c-interim":
                self.assertIn("$0.269674290", card.section_5_distillation_ru)
            else:
                self.assertIn("$0.00", card.section_5_distillation_ru)

    def test_unknown_measurements_are_not_zero_or_inferred_from_candidate(self) -> None:
        rec = build_seeded_experiments()[-1]
        card = build_plain_card(replace(
            rec,
            dataset=replace(rec.dataset, row_count=None, sha256=None),
            training=replace(rec.training, duration_seconds=None, cu_spent=None),
            distillation=replace(rec.distillation, cost_usd=None),
            baseline_eval=None,
            candidate_eval=replace(rec.candidate_eval, vmhwm_mib=None, model_size_mib=None),
        ))
        self.assertIn("не зафиксирована", card.section_4_training_ru)
        self.assertIn("н/д", card.section_4_training_ru)
        self.assertIn("н/д", card.section_3_dataset_ru)
        self.assertIn("н/д", card.section_5_distillation_ru)
        self.assertIn("VmHWM н/д", card.section_6_result_explainer_ru)
        self.assertNotIn("p50=", card.section_2_before_state_ru)
        self.assertTrue(card.style_lint_passed, card.style_lint_warnings)
        text = json.dumps(card.to_dict(), ensure_ascii=False)
        for invented in ("0 сек", "0 мин Colab GPU", "0 строк", "0 записей", "$0.00", "None"):
            self.assertNotIn(invented, text)

    def test_lint_plain_card_catches_style_and_privacy_violations(self) -> None:
        base_rec = build_seeded_experiments()[0]
        good_card = build_plain_card(base_rec)
        self.assertTrue(good_card.style_lint_passed)

        em_dash_card = replace(
            good_card,
            section_2_before_state_ru=f"{good_card.section_2_before_state_ru} {EM_DASH} проверка",
        )
        ok_em, warn_em = lint_plain_card(em_dash_card)
        self.assertFalse(ok_em)
        self.assertIn("em_dash_found:section_2_before_state_ru", warn_em)

        missing_benefit = replace(
            good_card,
            section_1_model_role_ru="Модель для текста (каскад / dual cascade).",
        )
        ok_ben, warn_ben = lint_plain_card(missing_benefit)
        self.assertFalse(ok_ben)
        self.assertIn("missing_user_benefit_marker", warn_ben)

        no_ru_en = PlainCard(
            experiment_id="exp-minimal",
            title_ru="Заголовок",
            verdict_badge_ru="Удержание",
            user_benefit_ru="Польза для пользователя",
            section_1_model_role_ru=f"{USER_BENEFIT_MARKER}: защита текстов.",
            section_2_before_state_ru="Было пять ошибок.",
            section_3_dataset_ru="Синтетический набор без утечек.",
            section_4_training_ru="Запуск на процессоре за минуту.",
            section_5_distillation_ru="Внешний сервис не применялся, ноль рублей.",
            section_6_result_explainer_ru="Оставили текущую версию. Когда есть смысл вернуться: после сбора данных.",
            lessons_ru=("Урок первый.",),
            return_trigger_ru="После сбора новых примеров.",
            next_step_ru="Собрать данные.",
            style_lint_passed=False,
        )
        ok_pair, warn_pair = lint_plain_card(no_ru_en)
        self.assertFalse(ok_pair)
        self.assertIn("missing_ru_en_term_pair", warn_pair)
        one_unpaired_section = replace(good_card, section_4_training_ru="Обучение заняло минуту.")
        self.assertIn("missing_ru_en_term_pair", lint_plain_card(one_unpaired_section)[1])

        leaky_card = replace(
            good_card,
            section_6_result_explainer_ru=(
                f"{good_card.section_6_result_explainer_ru} "
                'Утечка "reasoning_content": "hidden chain" и ' + "".join(("sk", "-", "secret", "1234567890abcdef"))
            ),
        )
        ok_priv, warn_priv = lint_plain_card(leaky_card)
        self.assertFalse(ok_priv)
        self.assertTrue(any(w.startswith("privacy_violation:") for w in warn_priv))
        with self.assertRaises(PrivacyViolationError):
            build_plain_card(replace(base_rec, user_value_ru=leaky_card.section_6_result_explainer_ru))

        dirty_upstream_rec = replace(
            base_rec,
            before_summary_ru=f"Старое состояние {EM_DASH} много ошибок",
        )
        sanitized_card = build_plain_card(dirty_upstream_rec)
        self.assertTrue(sanitized_card.style_lint_passed)
        self.assertNotIn(EM_DASH, sanitized_card.section_2_before_state_ru)

    def test_seeded_backlog_prioritizes_contrasts_before_bounded_stage_2(self) -> None:
        items = build_seeded_backlog()
        self.assertEqual(len(items), 15)
        synthesis, stage2 = [item for item in items if item.priority == "P0"]
        self.assertEqual((synthesis.status, stage2.status), (BacklogStatus.READY, BacklogStatus.QUEUED))
        self.assertEqual(synthesis.track, ModelTrack.DATA_DISTILLATION)
        for target in ("Zero-CoT", "медицинск", "коммерческ", "неславянск", "вывес"):
            self.assertIn(target, synthesis.title_ru + synthesis.hypothesis_ru)
        self.assertIn("Stage 2", stage2.title_ru)
        self.assertEqual(stage2.recommended_backend, ComputeBackend.COLAB_T4)
        self.assertEqual(stage2.estimated_minutes, 3)
        for limit in ("90", "150", "180"):
            self.assertIn(limit, stage2.hypothesis_ru)
        tracks = {item.track for item in items}
        self.assertEqual(
            tracks,
            {
                ModelTrack.GATE2_152FZ,
                ModelTrack.DATA_DISTILLATION,
                ModelTrack.VISUAL_OCR,
                ModelTrack.SECRETS_BITWARDEN,
            },
        )
        priorities = {item.priority for item in items}
        self.assertEqual(priorities, {"P0", "P1", "P2", "ARCHIVED"})

        dropped = [item for item in items if item.status == BacklogStatus.DROPPED]
        self.assertEqual(len(dropped), 6)
        dropped_ids = {item.backlog_id for item in dropped}
        self.assertEqual(
            dropped_ids,
            {
                "bl-drop-full-fp32-teacher",
                "bl-drop-naive-full-delete-non-name-suffixes",
                "bl-drop-cot-enabled-deepseek-synthesis",
                "bl-drop-generative-llm-cpu-gate2",
                "bl-drop-heavy-weak-encoders",
                "bl-drop-static-qdq-and-qat",
            },
        )
        for item in items:
            self.assertEqual(scan_payload(item.to_dict(), location=item.backlog_id), ())
            self.assertNotIn(EM_DASH, item.title_ru)
            self.assertNotIn(EM_DASH, item.hypothesis_ru)
            self.assertNotIn(EM_DASH, item.return_trigger_ru)
            if item.status == BacklogStatus.DROPPED:
                self.assertTrue(item.return_trigger_ru.strip())
                self.assertIsNotNone(item.drop_reason_ru)
                if item.drop_reason_ru is not None:
                    self.assertNotIn(EM_DASH, item.drop_reason_ru)


class TestFactoryStoreAndExternalSync(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="broxy-mf-test-")
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "state"
        self.db_path = self.state_dir / "factory.sqlite3"
        self.store = FactoryStore(self.db_path, allowed_write_roots=[self.root])
        self.store.initialize()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_permissions_pragmas_and_write_containment(self) -> None:
        dir_mode = stat.S_IMODE(os.stat(self.state_dir).st_mode)
        db_mode = stat.S_IMODE(os.stat(self.db_path).st_mode)
        self.assertEqual(dir_mode, 0o700)
        self.assertEqual(db_mode, 0o600)

        with self.store._read_connection() as conn:
            journal_mode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
            synchronous = int(conn.execute("PRAGMA synchronous;").fetchone()[0])
            foreign_keys = int(conn.execute("PRAGMA foreign_keys;").fetchone()[0])
            busy_timeout = int(conn.execute("PRAGMA busy_timeout;").fetchone()[0])
            tables = {
                str(row[0])
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table';"
                ).fetchall()
            }

        self.assertEqual(journal_mode, "wal")
        self.assertEqual(synchronous, 2)
        self.assertEqual(foreign_keys, 1)
        self.assertEqual(busy_timeout, 5000)
        for required_table in (
            "schema_meta",
            "experiments",
            "backlog_items",
            "colab_runs",
            "quota_snapshots",
            "sync_status",
        ):
            self.assertIn(required_table, tables)

        outside_db = self.root.parent / "outside_forbidden_test.sqlite3"
        with self.assertRaises(PrivacyViolationError):
            FactoryStore(outside_db, allowed_write_roots=[self.root])

        forbidden_db = self.root / ".broxy" / "ood-exam-v3" / "factory.sqlite3"
        with self.assertRaises(PrivacyViolationError):
            FactoryStore(forbidden_db, allowed_write_roots=[self.root])

        symlink_db = self.state_dir / "link.sqlite3"
        symlink_db.symlink_to(self.db_path)
        with self.assertRaises(PrivacyViolationError):
            FactoryStore(symlink_db, allowed_write_roots=[self.root])

    def test_seed_idempotency_filtering_runs_quota_and_policy(self) -> None:
        quota = ColabQuotaSnapshot(
            captured_at_utc="2026-12-26T09:00:00Z",
            balance_cu=97.5,
            usage_rate_cu_hr=0.0,
            active_assignments=0,
            active_session_names=(),
            source="colab_cli",
        )
        counts_1 = seed_store(self.store, initial_quota=quota)
        counts_2 = seed_store(self.store, initial_quota=quota)
        self.assertEqual(counts_1, {"experiments": 11, "backlog_items": 15, "quota_snapshots": 1})
        self.assertEqual(counts_2, counts_1)

        champ = self.store.get_experiment("exp-r4-dual3-champion")
        self.assertIsNotNone(champ)
        if champ is not None:
            self.assertEqual(champ.verdict, Verdict.BASELINE_CHAMPION)
            self.assertIsNotNone(champ.plain_card)

        self.assertIsNone(self.store.get_experiment("exp-does-not-exist"))

        gate2_holds = self.store.list_experiments(
            track=ModelTrack.GATE2_152FZ,
            verdict=Verdict.HOLD,
        )
        self.assertEqual(len(gate2_holds), 6)

        promotes = self.store.list_experiments(verdict=Verdict.PROMOTE_CANDIDATE)
        self.assertEqual(len(promotes), 4)

        all_backlog = self.store.list_backlog()
        self.assertEqual(all_backlog[:2], build_seeded_backlog()[:2])
        self.assertEqual(all_backlog[0].priority, "P0")
        self.assertEqual(all_backlog[-1].priority, "ARCHIVED")
        dropped_backlog = self.store.list_backlog(status=BacklogStatus.DROPPED)
        self.assertEqual(len(dropped_backlog), 6)
        visual_backlog = self.store.list_backlog(track=ModelTrack.VISUAL_OCR)
        self.assertEqual(len(visual_backlog), 2)

        self.assertIsNone(self.store.has_unconfirmed_release())
        run_unconfirmed = ColabRunRecord(
            run_id="run-001",
            backlog_id="bl-p1-teacher-colab-l4-selective-int8",
            experiment_id=None,
            job_uuid="11111111-2222-3333-4444-555555555555",
            session_name="broxy-run-001",
            backend=ComputeBackend.COLAB_L4,
            state=ColabRunState.RELEASE_UNCONFIRMED,
            started_at_utc="2026-12-26T09:10:00Z",
            wall_budget_s=2400,
            estimated_cu=3.62,
            before_cu=97.5,
        )
        self.store.upsert_colab_run(run_unconfirmed)
        stuck = self.store.has_unconfirmed_release()
        self.assertIsNotNone(stuck)
        if stuck is not None:
            self.assertEqual(stuck.run_id, "run-001")

        fetched_run = self.store.get_colab_run("run-001")
        self.assertEqual(fetched_run, run_unconfirmed)
        self.assertEqual(len(self.store.list_colab_runs(limit=10)), 1)

        self.store.upsert_colab_run(
            replace(
                run_unconfirmed,
                state=ColabRunState.RELEASED,
                finished_at_utc="2026-12-26T09:15:00Z",
                post_active_assignments=0,
            )
        )
        self.assertIsNone(self.store.has_unconfirmed_release())

        latest_quota = self.store.get_latest_quota()
        self.assertEqual(latest_quota, quota)

        policy = self.store.get_nightly_policy()
        self.assertFalse(policy.enabled)
        self.assertFalse(policy.step3_enabled)
        self.assertTrue(policy.requires_owner_approval)
        self.assertEqual(policy.min_reserve_cu, 25.0)

    def test_privacy_guard_blocks_pii_secrets_and_reasoning_before_sqlite_write(self) -> None:
        base_exp = build_seeded_experiments()[0]
        bad_exp_email = replace(
            base_exp,
            experiment_id="exp-bad-email",
            user_value_ru="Написать на petrov@real-company.ru срочно",
        )
        with self.assertRaises(PrivacyViolationError):
            self.store.upsert_experiment(bad_exp_email)
        self.assertIsNone(self.store.get_experiment("exp-bad-email"))

        bad_exp_reasoning = replace(
            base_exp,
            experiment_id="exp-bad-cot",
            after_summary_ru='Сохранили "reasoning_content": "hidden chain"',
        )
        with self.assertRaises(PrivacyViolationError):
            self.store.upsert_experiment(bad_exp_reasoning)
        self.assertIsNone(self.store.get_experiment("exp-bad-cot"))

        bad_backlog_phone = replace(
            build_seeded_backlog()[0],
            backlog_id="bl-bad-phone",
            hypothesis_ru="Телефон клиента +7 (916) 555-44-33",
        )
        with self.assertRaises(PrivacyViolationError):
            self.store.upsert_backlog_item(bad_backlog_phone)
        self.assertEqual(self.store.list_backlog(), [])

        bad_run_secret = ColabRunRecord(
            run_id="run-bad-secret",
            backlog_id=None,
            experiment_id=None,
            job_uuid="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            session_name="broxy-bad",
            backend=ComputeBackend.COLAB_T4,
            state=ColabRunState.FAILED,
            started_at_utc="2026-12-26T09:20:00Z",
            error_summary="leaked key " + "".join(("sk", "-", "live", "1234567890abcdef1234")),
        )
        with self.assertRaises(PrivacyViolationError):
            self.store.upsert_colab_run(bad_run_secret)
        self.assertIsNone(self.store.get_colab_run("run-bad-secret"))

        with self.assertRaises(PrivacyViolationError):
            self.store.record_sync_status(
                "bad_source",
                "synced",
                "".join(("-" * 5, "BEGIN RSA ", "PRIVATE ", "KEY", "-" * 5)),
                "2026-12-26T09:20:00Z",
            )
        self.assertEqual(self.store.list_sync_status(), [])

        raw_conn = sqlite3.connect(str(self.db_path))
        try:
            exp_count = int(raw_conn.execute("SELECT COUNT(*) FROM experiments;").fetchone()[0])
            bl_count = int(raw_conn.execute("SELECT COUNT(*) FROM backlog_items;").fetchone()[0])
            run_count = int(raw_conn.execute("SELECT COUNT(*) FROM colab_runs;").fetchone()[0])
        finally:
            raw_conn.close()
        self.assertEqual((exp_count, bl_count, run_count), (0, 0, 0))

    def test_atomic_json_snapshot_and_backup_restore_roundtrip(self) -> None:
        quota = ColabQuotaSnapshot(
            captured_at_utc="2026-12-26T09:30:00Z",
            balance_cu=88.25,
            usage_rate_cu_hr=0.0,
            active_assignments=0,
        )
        seed_store(self.store, initial_quota=quota)
        run = ColabRunRecord(
            run_id="run-backup-test",
            backlog_id="bl-p0-zerocot-wave6-triplets",
            experiment_id="exp-wave5-test3b-zerocot-pilot",
            job_uuid="22222222-3333-4444-5555-666666666666",
            session_name="broxy-backup-test",
            backend=ComputeBackend.VINT_CPU,
            state=ColabRunState.RELEASED,
            started_at_utc="2026-12-26T09:25:00Z",
            finished_at_utc="2026-12-26T09:26:00Z",
            post_active_assignments=0,
        )
        self.store.upsert_colab_run(run)
        self.store.record_sync_status(
            "model_experiments_ledger",
            "unavailable",
            "absent in fixture",
            "2026-12-26T09:31:00Z",
        )

        snapshot_path = self.root / "exports" / "factory_snapshot.json"
        snap_sha = self.store.export_json_snapshot(snapshot_path)
        self.assertEqual(len(snap_sha), 64)
        self.assertEqual(
            hashlib.sha256(snapshot_path.read_bytes()).hexdigest(),
            snap_sha,
        )
        self.assertEqual(stat.S_IMODE(os.stat(snapshot_path).st_mode), 0o600)
        parsed_snap = json.loads(snapshot_path.read_text(encoding="utf-8"))
        self.assertEqual(len(parsed_snap["experiments"]), 11)
        self.assertEqual(len(parsed_snap["backlog_items"]), 15)
        self.assertEqual(len(parsed_snap["colab_runs"]), 1)
        self.assertEqual(len(parsed_snap["quota_snapshots"]), 1)
        self.assertEqual(len(parsed_snap["sync_status"]), 1)
        self.assertEqual(scan_payload(parsed_snap, location="exported_snapshot"), ())
        leftover_tmps = list(snapshot_path.parent.glob("*.tmp"))
        self.assertEqual(leftover_tmps, [])

        backup_path = self.root / "backups" / "factory_backup.sqlite3"
        backup_sha = self.store.backup_to(backup_path)
        self.assertEqual(len(backup_sha), 64)
        self.assertEqual(
            hashlib.sha256(backup_path.read_bytes()).hexdigest(),
            backup_sha,
        )
        self.assertEqual(stat.S_IMODE(os.stat(backup_path).st_mode), 0o600)

        # Mutate live DB after backup to verify restore rolls back cleanly even over existing WAL files.
        self.store.upsert_colab_run(
            replace(run, run_id="run-post-backup-only", state=ColabRunState.FAILED)
        )
        self.assertEqual(len(self.store.list_colab_runs()), 2)

        restored_same = FactoryStore.restore_from_backup(
            backup_path,
            self.db_path,
            allowed_write_roots=[self.root],
        )
        self.assertEqual(len(restored_same.list_experiments()), 11)
        self.assertEqual(len(restored_same.list_backlog()), 15)
        self.assertEqual(len(restored_same.list_colab_runs()), 1)
        self.assertIsNone(restored_same.get_colab_run("run-post-backup-only"))
        self.assertEqual(restored_same.get_colab_run("run-backup-test"), run)
        self.assertEqual(restored_same.get_latest_quota(), quota)
        self.assertEqual(len(restored_same.list_sync_status()), 1)

        fresh_db_path = self.root / "restored_fresh" / "factory.sqlite3"
        restored_fresh = FactoryStore.restore_from_backup(
            backup_path,
            fresh_db_path,
            allowed_write_roots=[self.root],
        )
        self.assertEqual(
            [rec.experiment_id for rec in restored_fresh.list_experiments()],
            [rec.experiment_id for rec in restored_same.list_experiments()],
        )

        corrupt_backup = self.root / "backups" / "corrupt.sqlite3"
        corrupt_backup.write_bytes(b"not a valid sqlite database")
        with self.assertRaises((ValidationError, sqlite3.DatabaseError)):
            FactoryStore.restore_from_backup(
                corrupt_backup,
                self.root / "corrupt_target" / "factory.sqlite3",
                allowed_write_roots=[self.root],
            )

        symlink_backup = self.root / "backups" / "link.sqlite3"
        symlink_backup.symlink_to(backup_path)
        with self.assertRaises(PrivacyViolationError):
            FactoryStore.restore_from_backup(
                symlink_backup,
                self.root / "symlink_target" / "factory.sqlite3",
                allowed_write_roots=[self.root],
            )

    def test_sync_hashes_only_approved_reports_and_persists_safe_summaries(self) -> None:
        repo = self.root / "repo"
        reports = {
            "model_experiments_ledger": repo / "docs/engineering/knowledge/MODEL-EXPERIMENTS-LEDGER.md",
            "wave6_ml": repo / "tools/gate2_lab/wave6_ml/RESULTS-WAVE6C.md",
        }
        for name, path in reports.items():
            path.parent.mkdir(parents=True)
            path.write_bytes(f"# Test {name}\r\n| `KEEP` | private fixture |\n".encode())
        result = sync_external_sources(self.store, repo, synced_at_utc="2026-12-29T00:00:00Z")
        saved = {row["source_name"]: row for row in self.store.list_sync_status()}
        for name, path in reports.items():
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(result[name]["status"], "synced")
            self.assertEqual(result[name]["sha256"], digest)
            self.assertIn(digest, saved[name]["detail"])
            self.assertEqual(result[name]["headings"], 1)
            self.assertNotIn("private fixture", str(result[name]))
        self.assertEqual(result["model_experiments_ledger"]["keep_rows"], 1)
        self.assertEqual(scan_payload(saved), ())
        wave = reports["wave6_ml"]
        wave.write_text("".join(("sk", "-", "secret", "1234567890abcdef")), encoding="utf-8")
        with self.assertRaises(PrivacyViolationError):
            sync_external_sources(self.store, repo, synced_at_utc="2026-12-29T00:01:00Z")
        self.assertEqual(scan_payload(self.store.list_sync_status()), ())
        wave.unlink()
        wave.symlink_to(reports["model_experiments_ledger"])
        with self.assertRaises(PrivacyViolationError):
            sync_external_sources(self.store, repo, synced_at_utc="2026-12-29T00:02:00Z")

    def test_sync_external_sources_unavailable_synced_and_rejects_symlinks_or_forbidden(self) -> None:
        fake_repo = self.root / "fake_repo"
        fake_repo.mkdir(parents=True, exist_ok=True)
        res = sync_external_sources(
            self.store,
            fake_repo,
            synced_at_utc="2026-12-26T09:35:00Z",
        )
        self.assertEqual(res["model_experiments_ledger"]["status"], "unavailable")
        self.assertEqual(res["wave6_ml"]["status"], "unavailable")
        statuses = {item["source_name"]: item["status"] for item in self.store.list_sync_status()}
        self.assertEqual(
            statuses,
            {
                "model_experiments_ledger": "unavailable",
                "wave6_ml": "unavailable",
            },
        )

        ledger_path = fake_repo / "docs" / "engineering" / "knowledge" / "MODEL-EXPERIMENTS-LEDGER.md"
        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        ledger_content = "# Model Ledger\n\n- R4 baseline ok\n"
        ledger_path.write_text(ledger_content, encoding="utf-8")
        wave6_dir = fake_repo / ".broxy" / "wave6-ml"
        wave6_dir.mkdir(parents=True, exist_ok=True)
        (wave6_dir / "summary.json").write_text('{"status": "ok"}\n', encoding="utf-8")

        res_synced = sync_external_sources(
            self.store,
            fake_repo,
            synced_at_utc="2026-12-26T09:36:00Z",
        )
        self.assertEqual(res_synced["model_experiments_ledger"]["status"], "synced")
        self.assertEqual(res_synced["wave6_ml"]["status"], "synced")
        self.assertEqual(ledger_path.read_text(encoding="utf-8"), ledger_content)

        # Symlinked ledger must be rejected by privacy_guard before opening.
        symlink_repo = self.root / "symlink_repo"
        sym_ledger = symlink_repo / "docs" / "engineering" / "knowledge" / "MODEL-EXPERIMENTS-LEDGER.md"
        sym_ledger.parent.mkdir(parents=True, exist_ok=True)
        sym_ledger.symlink_to(ledger_path)
        with self.assertRaises(PrivacyViolationError):
            sync_external_sources(
                self.store,
                symlink_repo,
                synced_at_utc="2026-12-26T09:37:00Z",
            )

        # Forbidden filename inside .broxy/wave6-ml must be rejected.
        forbidden_entry_repo = self.root / "forbidden_entry_repo"
        bad_wave6 = forbidden_entry_repo / ".broxy" / "wave6-ml"
        bad_wave6.mkdir(parents=True, exist_ok=True)
        (bad_wave6 / "ood_audit_forbidden.json").write_text("{}\n", encoding="utf-8")
        with self.assertRaises(PrivacyViolationError):
            sync_external_sources(
                self.store,
                forbidden_entry_repo,
                synced_at_utc="2026-12-26T09:38:00Z",
            )

        # Forbidden repo_root containing ood-exam-v3 must be rejected.
        forbidden_repo = self.root / "ood-exam-v3"
        forbidden_repo.mkdir(parents=True, exist_ok=True)
        with self.assertRaises(PrivacyViolationError):
            sync_external_sources(
                self.store,
                forbidden_repo,
                synced_at_utc="2026-12-26T09:39:00Z",
            )


if __name__ == "__main__":
    unittest.main()
