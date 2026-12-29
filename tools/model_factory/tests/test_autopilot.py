"""Offline proof of the 24/7 gates, durable single tick, and user unit generator."""

from __future__ import annotations

import ast
from dataclasses import replace
from datetime import UTC, datetime, timedelta
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from model_factory.domain.autopilot import (
    AutopilotConfig, AutopilotMode, AutopilotSpendEntry, AutopilotState, AutopilotStatus,
    apply_tick_outcome, classify_utc_window, compute_rolling_spend, evaluate_autopilot_tick,
)
from model_factory.domain.types import (
    BacklogItem, BacklogStatus, ColabQuotaSnapshot, ColabRunRecord, ColabRunState,
    ComputeBackend, ModelRole, ModelTrack, PrivacyViolationError, ValidationError,
)
from model_factory.shell.autopilot_daemon import AutopilotDaemon
from model_factory.shell.store import FactoryStore
from model_factory.shell.systemd_units import (
    SERVICE_NAME, TIMER_NAME, install_systemd_units, render_systemd_units,
    uninstall_systemd_units, verify_systemd_units_syntax,
)


NOW = datetime(2026, 12, 28, 12, tzinfo=UTC)
QUOTA = ColabQuotaSnapshot(NOW.isoformat(), 50.0, 0.0, 0)
LIVE = AutopilotConfig(mode=AutopilotMode.ARMED_LIVE, owner_approved_steps_1_2=True)
TASK = BacklogItem(
    backlog_id="train", priority="P1", track=ModelTrack.GATE2_152FZ, role=ModelRole.STUDENT,
    status=BacklogStatus.QUEUED, title_ru="Обучение", user_benefit_ru="Проверка качества",
    hypothesis_ru="Меньше ошибок", recommended_backend=ComputeBackend.COLAB_T4,
    estimated_cu=2.0, estimated_usd=0.1, estimated_minutes=45, prerequisites_ru=(),
    drop_reason_ru=None, return_trigger_ru="После проверки",
)
LOCAL = replace(TASK, backlog_id="local", recommended_backend=ComputeBackend.VINT_CPU,
                estimated_cu=0.0, estimated_usd=0.0, priority="P2", status=BacklogStatus.READY)
REPLY = {"outcome": "succeeded", "cycle_id": "cycle-1", "cu_spent": 1.8, "usd_spent": 0.09}


def decide(config=LIVE, state=AutopilotState(), quota=None, *, items=(TASK,), now=NOW, release=False):
    active_quota = replace(QUOTA, captured_at_utc=now.isoformat()) if quota is None else quota
    return evaluate_autopilot_tick(config, state, active_quota, backlog_items=items, now_utc=now,
                                   has_unconfirmed_release=release)


def spend(hours=1, cu=1.0, usd=0.05, *, outcome="succeeded", window="day", now=NOW):
    return AutopilotSpendEntry((now - timedelta(hours=hours)).isoformat(), window,
                               cu, usd, "past-cycle", outcome)


class TestAdmission(unittest.TestCase):
    def test_live_requires_explicit_boolean_approval_in_constructor_and_json(self):
        self.assertEqual(AutopilotConfig.from_dict({}).mode, AutopilotMode.DISARMED)
        self.assertEqual(AutopilotConfig.from_dict(json.loads(json.dumps(LIVE.to_dict()))), LIVE)
        for value in (False, 1, None, "true"):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                AutopilotConfig(mode=AutopilotMode.ARMED_LIVE, owner_approved_steps_1_2=value)
            with self.assertRaises(ValidationError):
                AutopilotConfig.from_dict({"mode": "ARMED_LIVE", "owner_approved_steps_1_2": value})
        with self.assertRaises(ValidationError):
            AutopilotConfig.from_dict({"mode": "ARMED_LIVE"})

    def test_bad_configuration_and_corrupt_state_fail_closed(self):
        for key, value in (
            ("mode", "LIVE"), ("unknown", 1), ("day_start_hour_utc", -1),
            ("day_end_hour_utc", 24), ("day_end_hour_utc", 6), ("night_cu_cap", True),
            ("daily_cu_cap", float("nan")), ("day_usd_cap", float("inf")), ("min_reserve_cu", -1),
            ("max_consecutive_failures", 0), ("cooldown_minutes_after_cycle", -1),
            ("cooldown_minutes_after_failure", 1.5), ("timer_interval_minutes", 4),
            ("allow_colab_in_day", 0), ("allow_colab_in_night", "false"),
        ):
            with self.subTest(key=key), self.assertRaises(ValidationError):
                AutopilotConfig.from_dict({key: value})
        for data in ({"spend_history": [{}]}, {"last_failure_at_utc": "yesterday"},
                     {"consecutive_failures": -1}, {"circuit_breaker_tripped": 0},
                     {"last_tick_status": "other"}, {"spend_history": [dict(spend().to_dict(), cu_spent=-1)]}):
            with self.subTest(data=data), self.assertRaises(ValidationError):
                AutopilotState.from_dict(data)

    def test_priority_of_all_early_gates(self):
        tripped = AutopilotState(circuit_breaker_tripped=True)
        cooling = AutopilotState(last_failure_at_utc=NOW.isoformat())
        busy = replace(QUOTA, active_assignments=1, balance_cu=0.0)
        checks = (
            (decide(AutopilotConfig(), tripped, busy, release=True), AutopilotStatus.DISARMED),
            (decide(LIVE, tripped, busy, release=True), AutopilotStatus.TRIPPED_CIRCUIT_BREAKER),
            (decide(LIVE, cooling, busy, release=True), AutopilotStatus.BLOCKED_UNCONFIRMED_RELEASE),
            (decide(LIVE, cooling, busy), AutopilotStatus.BLOCKED_ACTIVE_VM),
            (decide(quota=replace(QUOTA, active_session_names=("active",))), AutopilotStatus.BLOCKED_ACTIVE_VM),
            (decide(LIVE, cooling, replace(QUOTA, balance_cu=25)), AutopilotStatus.BLOCKED_LOW_RESERVE),
            (decide(state=cooling, items=()), AutopilotStatus.PAUSED_COOLDOWN),
            (decide(items=()), AutopilotStatus.IDLE_NO_TASKS),
        )
        for decision, status in checks:
            with self.subTest(status=status):
                self.assertEqual(decision.status, status)
                self.assertFalse(decision.should_run)
                self.assertIsNone(decision.selected_backlog_id)
                self.assertNotIn("\u2014", decision.reason_ru)

    def test_window_boundaries_and_wraparound(self):
        wrapped = replace(LIVE, day_start_hour_utc=22, day_end_hour_utc=6)
        for hour in range(24):
            now = NOW.replace(hour=hour)
            self.assertEqual(classify_utc_window(now, LIVE), "day" if 6 <= hour < 22 else "night")
            self.assertEqual(classify_utc_window(now, wrapped), "night" if 6 <= hour < 22 else "day")
        with self.assertRaises(ValidationError):
            classify_utc_window(NOW.replace(tzinfo=None), LIVE)

    def test_night_includes_previous_date_but_not_previous_night(self):
        now = NOW.replace(hour=2)
        entries = (
            spend(4, 1, 0.1, window="night", now=now),  # exactly 22:00 yesterday
            spend(21, 2, 0.2, window="night", now=now),
            spend(6, 1, 0.1, now=now, outcome="failed"),
            spend(0, 1, 0.1, window="night", now=now, outcome="aborted"),
            spend(1, 99, 99, window="night", now=now, outcome="dry_run"),
            spend(24, 99, 99, window="night", now=now),
            spend(-1, 99, 99, window="night", now=now),
        )
        self.assertEqual(compute_rolling_spend(entries, now, LIVE), {
            "daily_cu_used": 5.0, "daily_usd_used": 0.5, "window_cu_used": 2.0, "window_usd_used": 0.2,
        })
        self.assertEqual(compute_rolling_spend(entries, now, replace(LIVE, day_start_hour_utc=22,
                         day_end_hour_utc=6))["window_cu_used"], 0)

    def test_each_cap_is_independent_and_exact_equality_fits(self):
        for hour, window in ((12, "day"), (23, "night")):
            now = NOW.replace(hour=hour)
            state = AutopilotState(spend_history=(spend(1, 1.0, 0.2, window=window, now=now),))
            config = replace(LIVE, **{f"{window}_cu_cap": 3, f"{window}_usd_cap": 0.30})
            self.assertTrue(decide(config, state, now=now).should_run)
            for key, value in ((f"{window}_cu_cap", 2.99), (f"{window}_usd_cap", 0.299)):
                with self.subTest(key=key):
                    decision = decide(replace(config, **{key: value}), state, now=now)
                    self.assertEqual(decision.status, AutopilotStatus.PAUSED_BUDGET)
                    self.assertFalse(decision.should_run)
        state = AutopilotState(spend_history=(spend(10, 8, 0.50, window="night"),))
        self.assertTrue(decide(state=state).should_run)
        for config in (replace(LIVE, daily_cu_cap=9.99), replace(LIVE, daily_usd_cap=0.59)):
            self.assertEqual(decide(config, state).status, AutopilotStatus.PAUSED_BUDGET)
        expensive = replace(TASK, estimated_cu=5.0, estimated_usd=0.4)
        self.assertFalse(decide(items=[expensive]).should_run)
        self.assertTrue(decide(items=[expensive], now=NOW.replace(hour=1)).should_run)

    def test_best_eligible_item_with_colab_policy_and_reserve(self):
        urgent = replace(TASK, priority="P0", backlog_id="urgent", estimated_cu=3)
        items = [LOCAL, TASK, urgent]
        self.assertEqual(decide(items=items).selected_backlog_id, "urgent")
        self.assertEqual(decide(replace(LIVE, day_cu_cap=2), items=items).selected_backlog_id, "train")
        self.assertEqual(decide(quota=replace(QUOTA, balance_cu=27), items=items).selected_backlog_id, "train")
        self.assertEqual(decide(quota=replace(QUOTA, balance_cu=26.99)).status, AutopilotStatus.BLOCKED_LOW_RESERVE)
        self.assertEqual(decide(quota=replace(QUOTA, balance_cu=0), items=items).selected_backlog_id, "local")
        for hour, key in ((8, "allow_colab_in_day"), (2, "allow_colab_in_night")):
            config = replace(LIVE, **{key: False})
            self.assertEqual(decide(config, items=items, now=NOW.replace(hour=hour)).selected_backlog_id, "local")
            self.assertEqual(decide(config, now=NOW.replace(hour=hour)).status, AutopilotStatus.IDLE_NO_TASKS)
        excluded = [replace(TASK, status=s) for s in (BacklogStatus.DONE, BacklogStatus.DROPPED,
                                                      BacklogStatus.IN_PROGRESS_EXTERNAL)]
        self.assertEqual(decide(items=excluded + [replace(TASK, priority="ARCHIVED")]).status,
                         AutopilotStatus.IDLE_NO_TASKS)

    def test_cooldowns_end_at_exact_minute(self):
        for field, minutes in (("last_failure_at_utc", 120), ("last_cycle_finished_at_utc", 30)):
            state = AutopilotState(**{field: NOW.isoformat()})
            end = NOW + timedelta(minutes=minutes)
            self.assertEqual(decide(state=state, now=end - timedelta(microseconds=1)).status,
                             AutopilotStatus.PAUSED_COOLDOWN)
            self.assertTrue(decide(state=state, now=end).should_run)

    def test_live_outcomes_prune_history_and_success_resets_failure_count(self):
        state = AutopilotState(spend_history=(spend(49), spend(48)))
        for index, (outcome, count) in enumerate((("failed", 1), ("aborted", 1), ("succeeded", 0))):
            config = replace(LIVE, cooldown_minutes_after_failure=0, cooldown_minutes_after_cycle=0)
            state = apply_tick_outcome(state, config, decision=decide(config, state), outcome=outcome,
                                       cycle_id=str(index), cu_spent=0.1, usd_spent=0.01, now_utc=NOW)
            self.assertEqual(state.consecutive_failures, count)
        self.assertEqual(state.spend_history[0], spend(48))
        self.assertEqual(len(state.spend_history), 4)
        self.assertEqual(state.total_live_cycles, 3)
        self.assertEqual(AutopilotState.from_dict(json.loads(json.dumps(state.to_dict()))), state)


class TempCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)


class TestDaemon(TempCase):
    def setUp(self):
        super().setUp()
        self.store = FactoryStore(self.root / "store.db", allowed_write_roots=[self.root])
        self.store.initialize()
        self.store.upsert_backlog_item(TASK)
        self.directory = self.root / "autopilot"
        self.daemon = self.reopen()
        self.probe = Mock(return_value=QUOTA)
        self.execute = Mock(return_value=REPLY)

    def reopen(self):
        return AutopilotDaemon(self.directory, allowed_write_roots=[self.root])

    def tick(self, **kwargs):
        return self.daemon.run_tick(store=self.store, quota_probe_fn=self.probe,
                                    cycle_executor_fn=self.execute, now_utc=NOW, **kwargs)

    def test_disarmed_dry_forced_dry_live_and_durable_journal(self):
        self.assertEqual(self.tick()["status"], "DISARMED")
        self.probe.assert_not_called()
        self.execute.assert_not_called()
        with self.assertRaises(ValidationError):
            self.daemon.arm(AutopilotMode.ARMED_LIVE)
        self.daemon.arm(AutopilotMode.ARMED_DRY_RUN, day_cu_cap=3)
        self.assertEqual(self.tick()["outcome"], "dry_run")
        self.execute.assert_called_once_with(backlog_id="train", dry_run=True)
        self.daemon.arm(AutopilotMode.ARMED_LIVE, owner_approved_steps_1_2=True)
        forced = self.tick(force_dry_run=True)
        self.assertTrue(forced["decision"]["effective_dry_run"])
        self.execute.assert_called_with(backlog_id="train", dry_run=True)
        self.assertEqual(self.daemon.load_state().spend_history, ())
        self.assertEqual(self.tick()["outcome"], "succeeded")
        self.execute.assert_called_with(backlog_id="train", dry_run=False)
        self.assertEqual(self.tick()["status"], "PAUSED_COOLDOWN")
        self.assertEqual(self.execute.call_count, 3)
        reopened = self.reopen()
        state = reopened.load_state()
        self.assertEqual((state.total_ticks, state.total_live_cycles, state.total_dry_run_ticks), (5, 1, 2))
        self.assertEqual(state.spend_history[0].cu_spent, 1.8)
        self.assertEqual(state.spend_history[0].usd_spent, 0.09)
        self.assertEqual(reopened.load_config().day_cu_cap, 3)
        rows = [json.loads(row) for row in (self.directory / "ticks.jsonl").read_text().splitlines()]
        self.assertEqual(len(rows), 5)
        self.assertEqual(reopened.recent_ticks(2), rows[:-3:-1])
        self.assertEqual(reopened.recent_ticks(0), [])
        snapshot = reopened.get_snapshot(QUOTA, has_unconfirmed_release=False, backlog_items=[TASK], now_utc=NOW)
        self.assertEqual(snapshot["decision"]["daily_cu_used"], 1.8)
        self.assertEqual(snapshot["state"], state.to_dict())
        self.assertEqual(stat.S_IMODE(self.directory.stat().st_mode), 0o700)
        for name in ("state.json", "config.json", "ticks.jsonl", "tick.lock"):
            self.assertEqual(stat.S_IMODE((self.directory / name).stat().st_mode), 0o600)
        self.assertFalse(reopened.disarm().owner_approved_steps_1_2)
        self.assertEqual(reopened.load_config().mode, AutopilotMode.DISARMED)

    def test_overlap_does_not_probe_execute_or_mutate_state(self):
        self.daemon.save_config(LIVE)
        with (self.directory / "tick.lock").open("a") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertTrue(self.tick()["skipped_overlap"])
        self.probe.assert_not_called()
        self.execute.assert_not_called()
        self.assertEqual(self.daemon.load_state(), AutopilotState())
        self.assertEqual(self.daemon.recent_ticks(), [])
        self.assertFalse(self.tick()["skipped_overlap"])
        self.execute.assert_called_once()

    def test_arm_never_reuses_an_earlier_approval(self):
        self.daemon.save_config(LIVE)
        for invalid in (None, False, 1, "true"):
            with self.subTest(value=invalid), self.assertRaises(ValidationError):
                self.daemon.arm(AutopilotMode.ARMED_LIVE, owner_approved_steps_1_2=invalid)
        with self.assertRaises(ValidationError):
            self.daemon.arm(None, owner_approved_steps_1_2=True)
        self.assertEqual(self.daemon.load_config(), LIVE)

    def test_loss_of_accounting_state_never_reopens_budget(self):
        self.daemon.save_config(LIVE)
        self.tick()
        (self.directory / "state.json").unlink()
        with self.assertRaises(ValidationError):
            self.tick()
        self.execute.assert_called_once()

    def test_store_unconfirmed_release_preempts_probe(self):
        self.daemon.save_config(LIVE)
        record = ColabRunRecord("run", TASK.backlog_id, None, "job", "test-session", ComputeBackend.COLAB_T4,
                                ColabRunState.RELEASE_UNCONFIRMED, NOW.isoformat())
        self.store.upsert_colab_run(record)
        self.assertEqual(self.tick()["status"], "BLOCKED_UNCONFIRMED_RELEASE")
        self.probe.assert_not_called()
        self.execute.assert_not_called()
        self.store.upsert_colab_run(replace(record, state=ColabRunState.RELEASED))
        self.probe.return_value = replace(QUOTA, active_assignments=1)
        self.assertEqual(self.tick()["status"], "BLOCKED_ACTIVE_VM")
        self.execute.assert_not_called()

    def test_two_known_failures_trip_until_explicit_reset(self):
        config = replace(LIVE, cooldown_minutes_after_cycle=0, cooldown_minutes_after_failure=0)
        self.daemon.save_config(config)
        self.execute.side_effect = [dict(REPLY, outcome="failed", cycle_id=f"fail-{i}", cu_spent=0.2,
                                         usd_spent=0.01) for i in range(2)] + [REPLY]
        self.assertFalse(self.tick()["state"]["circuit_breaker_tripped"])
        self.assertTrue(self.tick()["state"]["circuit_breaker_tripped"])
        self.assertEqual(self.tick()["decision"]["status"], "TRIPPED_CIRCUIT_BREAKER")
        self.assertEqual(self.execute.call_count, 2)
        self.assertEqual(self.daemon.reset_circuit_breaker().consecutive_failures, 0)
        self.assertEqual(self.tick()["outcome"], "succeeded")
        self.assertEqual(self.daemon.load_state().total_live_cycles, 3)

    def test_interrupted_live_cycle_cannot_be_replayed_on_restart(self):
        self.daemon.save_config(LIVE)
        self.execute.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.tick()
        self.daemon = self.reopen()
        self.assertEqual(self.daemon.load_state().last_tick_status, AutopilotStatus.RUNNING)
        self.assertEqual(self.tick()["status"], "TRIPPED_CIRCUIT_BREAKER")
        self.execute.assert_called_once()
        self.assertEqual(self.daemon.load_state().spend_history[-1].cu_spent, TASK.estimated_cu)

    def test_unknown_executor_result_is_quarantined_without_exception_text(self):
        self.daemon.save_config(LIVE)
        self.execute.side_effect = TypeError("sensitive upstream detail")
        result = self.tick()
        self.assertEqual(result["status"], "TRIPPED_CIRCUIT_BREAKER")
        self.assertNotIn("sensitive upstream detail", json.dumps(result))
        self.execute.assert_called_once()
        self.assertEqual(result["usd_spent"], TASK.estimated_usd)

    def test_reject_unapproved_paths_symlinks_and_corrupted_inputs_before_execution(self):
        with self.assertRaises(PrivacyViolationError):
            AutopilotDaemon(self.root / "outside", allowed_write_roots=[self.directory])
        self.daemon.save_config(LIVE)
        path = self.directory / "state.json"
        path.unlink()
        path.symlink_to(self.root / "store.db")
        with self.assertRaises(PrivacyViolationError):
            self.tick()
        path.unlink()
        for document in ("{", "{}", '{"total_ticks":1,"total_ticks":0}', '{"reasoning_content":"bad"}'):
            path.write_text(document)
            with self.assertRaises((ValidationError, PrivacyViolationError)):
                self.tick()
        self.execute.assert_not_called()

    def test_atomic_replace_failure_preserves_previous_configuration(self):
        self.daemon.save_config(LIVE)
        with patch("os.replace", side_effect=OSError("simulated write failure")), self.assertRaises(OSError):
            self.daemon.disarm()
        self.assertEqual(self.daemon.load_config(), LIVE)
        self.assertFalse(list(self.directory.glob("*.tmp")))


class TestUserUnits(TempCase):
    def setUp(self):
        super().setUp()
        self.directory = self.root / "units"
        self.options = {"factory_script": self.root / "factory.py", "repo_root": self.root,
                        "data_dir": self.root / "data"}
        self.service, self.timer = render_systemd_units(**self.options)

    def install(self):
        return install_systemd_units(self.directory, service_text=self.service, timer_text=self.timer,
                                     allowed_write_roots=[self.root])

    def test_hardening_interval_and_inhibitor(self):
        service, timer = render_systemd_units(**self.options, interval_minutes=17,
                                             inhibit_bin=Path("/usr/bin/vintctl-rs"), wall_timeout_s=300)
        for line in ("Type=oneshot", "Slice=vintcheck.slice", "Nice=15", "IOSchedulingClass=best-effort",
                     "IOSchedulingPriority=7", "MemoryHigh=384M", "MemoryMax=512M", "MemorySwapMax=0",
                     "CPUQuota=100%", "TasksMax=128", "TimeoutStartSec=300", "NoNewPrivileges=yes",
                     "PrivateTmp=yes", "UMask=0077"):
            self.assertIn(line, service.splitlines())
        self.assertIn(f"ExecStart=/usr/bin/vintctl-rs inhibit --name {SERVICE_NAME} --class batch --ttl 300 -- "
                      f"/usr/bin/python3.13 -OB {self.root}/factory.py --repo-root {self.root} "
                      f"--data-dir {self.root}/data autopilot tick --probe-colab\n", service)
        for line in ("OnActiveSec=17min", "OnUnitInactiveSec=17min", "RandomizedDelaySec=60",
                     "FixedRandomDelay=true", "AccuracySec=1s", "Persistent=false", f"Unit={SERVICE_NAME}"):
            self.assertIn(line, timer.splitlines())

    def test_reject_unit_argument_injection(self):
        for field in ("factory_script", "data_dir", "repo_root", "python_bin", "inhibit_bin"):
            for path in ("relative", "/tmp/%h", "/tmp/$var", "/bad \tpath", "/a\nExecStart=/other",
                         "/bad\rpath", "/tmp/../outside", "/tmp/a\\b", "/tmp/quote'", "/tmp/\x00"):
                with self.subTest(field=field, path=path), self.assertRaises(ValidationError):
                    render_systemd_units(**{**self.options, field: Path(path)})
        for bad in ({"slice_name": "x\nExecStart=/bin/true.slice"}, {"slice_name": "%i.slice"},
                    {"interval_minutes": 4}, {"wall_timeout_s": True}):
            with self.assertRaises(ValidationError):
                render_systemd_units(**self.options, **bad)

    def test_install_digests_and_idempotent_uninstall_without_manager_calls(self):
        with patch("subprocess.run") as run:
            digests = self.install()
            for name, content in ((SERVICE_NAME, self.service), (TIMER_NAME, self.timer)):
                path = self.directory / name
                self.assertEqual(path.read_text(), content)
                self.assertEqual(digests[name], hashlib.sha256(path.read_bytes()).hexdigest())
            for expected in (True, False):
                self.assertEqual(uninstall_systemd_units(self.directory, allowed_write_roots=[self.root]),
                                 {SERVICE_NAME: expected, TIMER_NAME: expected})
            run.assert_not_called()
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_containment_and_symlink_checked_before_either_unit_write(self):
        with self.assertRaises(PrivacyViolationError):
            uninstall_systemd_units(self.root, allowed_write_roots=[self.directory])
        self.directory.mkdir()
        (self.directory / TIMER_NAME).symlink_to(self.root / "other")
        with self.assertRaises(PrivacyViolationError):
            self.install()
        self.assertFalse((self.directory / SERVICE_NAME).exists())

    @unittest.skipUnless(shutil.which("systemd-analyze"), "systemd-analyze unavailable")
    def test_real_systemd_analyze_user_verify(self):
        self.install()
        result = verify_systemd_units_syntax(self.directory / SERVICE_NAME, self.directory / TIMER_NAME)
        self.assertTrue(result["available"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["returncode"], 0)

    def test_cli_autopilot_lifecycle_timer_and_snapshot_integration(self):
        factory_script = Path(__file__).resolve().parents[1] / "factory.py"
        data_dir = self.root / "cli_state"
        unit_dir = self.root / "systemd_user"
        data_dir.mkdir()
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))

        def run_cli(*cli_args: str, expected_rc: int = 0) -> dict:
            proc = subprocess.run(
                [sys.executable, "-OB", str(factory_script), "--data-dir", str(data_dir), *cli_args],
                capture_output=True, text=True, env=env, timeout=25,
            )
            self.assertEqual(proc.returncode, expected_rc, proc.stderr or proc.stdout)
            return json.loads(proc.stdout) if proc.returncode == 0 else json.loads(proc.stderr or proc.stdout)

        run_cli("seed")
        st = run_cli("autopilot", "status")
        self.assertEqual(st["config"]["mode"], "DISARMED")
        self.assertEqual(st["decision"]["status"], "DISARMED")

        # Live arm without --owner-approved-steps-1-2 must fail closed.
        run_cli("autopilot", "arm", "--mode", "live", expected_rc=2)

        # Dry-run arm + tick must succeed without spending CU or USD.
        armed = run_cli("autopilot", "arm", "--mode", "dry_run")
        self.assertEqual(armed["config"]["mode"], "ARMED_DRY_RUN")
        tick = run_cli("autopilot", "tick", "--dry-run")
        self.assertFalse(tick["skipped_overlap"])
        self.assertEqual(tick["cu_spent"], 0.0)
        self.assertEqual(tick["usd_spent"], 0.0)

        # Disarm + install/verify/uninstall systemd user units in isolated temp dir.
        dis = run_cli("autopilot", "disarm")
        self.assertEqual(dis["config"]["mode"], "DISARMED")
        inst = run_cli("autopilot", "install-timer", "--unit-dir", str(unit_dir))
        self.assertEqual(inst["status"], "installed_disabled")
        self.assertIn(SERVICE_NAME, inst["digests"])
        self.assertIn(TIMER_NAME, inst["digests"])
        if shutil.which("systemd-analyze"):
            self.assertTrue(inst["verify"]["ok"], inst["verify"])
        uninst = run_cli("autopilot", "uninstall-timer", "--unit-dir", str(unit_dir))
        self.assertTrue(uninst["removed"][SERVICE_NAME])
        self.assertTrue(uninst["removed"][TIMER_NAME])

        # Static snapshot includes cycles + autopilot + preserves short-duration formatting helper.
        snap_path = data_dir / "snap.html"
        snap = run_cli("snapshot", "--output", str(snap_path))
        self.assertGreater(snap["bytes"], 20000)
        app_js = (Path(__file__).resolve().parents[1] / "src/model_factory/web/app.js").read_text(encoding="utf-8")
        self.assertIn("function formatTrainingDurationPill", app_js)

    def test_p1_disk_sentinel_stale_quota_unavailable_quota_and_timer_rollback(self):
        # P1-3: Stale quota snapshot (>30 min old) must be refused for ARMED_LIVE admission.
        stale_quota = ColabQuotaSnapshot("2020-01-01T00:00:00Z", 50.0, 0.0, 0, source="colab_cli")
        stale_decision = evaluate_autopilot_tick(
            LIVE, AutopilotState(), stale_quota, has_unconfirmed_release=False, backlog_items=(TASK,), now_utc=NOW,
        )
        self.assertFalse(stale_decision.should_run)
        self.assertEqual(stale_decision.reason_code, "QUOTA_STALE")

        # P1-2: Unavailable quota snapshot fails closed without raising ValidationError.
        unavail_quota = ColabQuotaSnapshot(NOW.isoformat(), 0.0, 0.0, 0, source="unavailable")
        unavail_decision = evaluate_autopilot_tick(
            LIVE, AutopilotState(), unavail_quota, has_unconfirmed_release=False, backlog_items=(TASK,), now_utc=NOW,
        )
        self.assertFalse(unavail_decision.should_run)
        self.assertEqual(unavail_decision.reason_code, "QUOTA_UNAVAILABLE")

        # P1-1: Disk Colab release sentinel (via has_unconfirmed_release_fn) blocks run_tick even when SQLite is clean.
        daemon = AutopilotDaemon(self.root / "ap_disk", allowed_write_roots=[self.root])
        store = FactoryStore(self.root / "ap_disk_store.db", allowed_write_roots=[self.root])
        store.initialize()
        store.seed_atomic([], [TASK])
        daemon.save_config(LIVE)
        probe = Mock(return_value=QUOTA)
        execute = Mock(return_value=REPLY)
        blocked = daemon.run_tick(
            store=store, quota_probe_fn=probe, cycle_executor_fn=execute,
            has_unconfirmed_release_fn=lambda: True, now_utc=NOW,
        )
        self.assertEqual(blocked["status"], "BLOCKED_UNCONFIRMED_RELEASE")
        probe.assert_not_called()
        execute.assert_not_called()

        # P1-2 & P2-1 & P2-2 via CLI: fresh DB without cached quota + custom interval + failed unit rollback.
        factory_script = Path(__file__).resolve().parents[1] / "factory.py"
        data_dir = self.root / "cli_p1p2"
        unit_dir = self.root / "systemd_p1p2"
        data_dir.mkdir()
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))

        def run_cli(*cli_args: str, expected_rc: int = 0) -> dict:
            proc = subprocess.run(
                [sys.executable, "-OB", str(factory_script), "--data-dir", str(data_dir), *cli_args],
                capture_output=True, text=True, env=env, timeout=25,
            )
            self.assertEqual(proc.returncode, expected_rc, proc.stderr or proc.stdout)
            return json.loads(proc.stdout) if proc.returncode == 0 else json.loads(proc.stderr or proc.stdout)

        run_cli("seed")
        # Without live_recipe.json, arm --mode live MUST refuse fail-closed (exit 2) and keep DISARMED!
        run_cli("autopilot", "arm", "--mode", "live", "--owner-approved-steps-1-2", expected_rc=2)
        st_unconf = run_cli("autopilot", "status")
        self.assertEqual(st_unconf["config"]["mode"], "DISARMED")
        self.assertFalse(st_unconf["live_executor_configured"])

        # Even if config.json is pre-populated as ARMED_LIVE without live_recipe.json, tick refuses without incrementing total_live_cycles!
        ap_daemon = AutopilotDaemon(data_dir / "autopilot", allowed_write_roots=[data_dir])
        ap_daemon.arm(AutopilotMode.ARMED_LIVE, owner_approved_steps_1_2=True)
        tick_unconf = run_cli("autopilot", "tick", expected_rc=2)
        self.assertEqual(tick_unconf["decision"]["reason_code"], "LIVE_RECIPE_UNCONFIGURED")
        self.assertEqual(tick_unconf["state"]["total_live_cycles"], 0)
        run_cli("autopilot", "disarm")

        # Configure a valid live_recipe.json pointing to disposable command hooks -> live arm & status work cleanly on fresh DB!
        hooks_dir = data_dir / "hooks"
        hooks_dir.mkdir(parents=True, exist_ok=True)
        dummy_hook = hooks_dir / "noop.py"
        dummy_hook.write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
        recipe_path = data_dir / "autopilot" / "live_recipe.json"
        recipe_path.write_text(
            json.dumps({
                "recipe_id": "rec-test",
                "source_experiment_id": "exp-wave5-test1-globaltail-v7c",
                "train_mode": "command",
                "train_command": [sys.executable, "-OB", str(dummy_hook)],
                "eval_command": [sys.executable, "-OB", str(dummy_hook)],
                "max_usd_per_cycle": 0.25,
                "max_cu_per_cycle": 2.0,
                "wall_budget_s": 300,
            }),
            encoding="utf-8",
        )
        run_cli("autopilot", "arm", "--mode", "live", "--owner-approved-steps-1-2")
        st = run_cli("autopilot", "status")
        self.assertEqual(st["config"]["mode"], "ARMED_LIVE")
        self.assertTrue(st["live_executor_configured"])
        self.assertEqual(st["decision"]["reason_code"], "QUOTA_UNAVAILABLE")
        self.assertFalse(st["decision"]["should_run"])
        run_cli("snapshot", "--output", str(data_dir / "fresh_armed.html"))

        # Disk sentinel blocks CLI tick even if SQLite has no unconfirmed release.
        colab_dir = data_dir / "colab"
        colab_dir.mkdir(parents=True, exist_ok=True)
        (colab_dir / "unconfirmed_release.json").write_text('{"entries":{"job-1":{"job_uuid":"job-1"}}}', encoding="utf-8")
        tick_blocked = run_cli("autopilot", "tick")
        self.assertEqual(tick_blocked["status"], "BLOCKED_UNCONFIRMED_RELEASE")

        # P2-2: install-timer syncs interval_minutes into config.json.
        inst = run_cli("autopilot", "install-timer", "--unit-dir", str(unit_dir), "--interval-minutes", "17")
        self.assertEqual(inst["interval_minutes"], 17)
        st_after = run_cli("autopilot", "status")
        self.assertEqual(st_after["config"]["timer_interval_minutes"], 17)

        # P2-1: Failed systemd-analyze verification rolls back unit files and exits 2.
        if shutil.which("systemd-analyze"):
            bad_unit_dir = self.root / "systemd_bad"
            bad_out = run_cli(
                "autopilot", "install-timer",
                "--unit-dir", str(bad_unit_dir),
                "--inhibit-bin", "",
                "--python-bin", "/nonexistent/python3.99",
                expected_rc=2,
            )
            self.assertEqual(bad_out["status"], "verification_failed_rolled_back")
            self.assertFalse((bad_unit_dir / SERVICE_NAME).exists())
            self.assertFalse((bad_unit_dir / TIMER_NAME).exists())

    def test_real_cli_live_autopilot_tick_positive_control_once_and_no_duplicate(self):
        factory_script = Path(__file__).resolve().parents[1] / "factory.py"
        data_dir = self.root / "cli_live_pos"
        hooks_dir = data_dir / "hooks"
        hooks_dir.mkdir(parents=True)
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))

        # Fake colab CLI returning 100.00 CU and 0 active assignments.
        fake_colab = hooks_dir / "fake_colab.py"
        fake_colab.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "if 'usage' in sys.argv:\n"
            "    print('Current balance: 100.00 compute units\\nUsage rate: 0.00/hr\\nActive assignments: 0')\n"
            "elif 'sessions' in sys.argv:\n"
            "    print('[colab] No active sessions found on server.')\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        fake_colab.chmod(0o755)

        calls_log = data_dir / "hook_calls.jsonl"
        synth_hook = hooks_dir / "synth_hook.py"
        synth_hook.write_text(
            "import argparse, hashlib, json\n"
            "from pathlib import Path\n"
            "p = argparse.ArgumentParser()\n"
            "p.add_argument('--spec-json'); p.add_argument('--synth-dir'); p.add_argument('--max-usd'); p.add_argument('--out-json')\n"
            "a = p.parse_args()\n"
            f"with open({str(calls_log)!r}, 'a', encoding='utf-8') as f: f.write('synth\\n')\n"
            "row = {'stratum_id': 's1', 'private_text': 'Пациент из корпуса 4 получил код J06.9',\n"
            "       'clean_text': 'Публичный справочник МКБ-10 J06.9 без ФИО.',\n"
            "       'counterfactual_text': 'Справочная запись по тарифу и коду J06.9 без ПДн.'}\n"
            "raw = (json.dumps(row, ensure_ascii=False) + '\\n').encode('utf-8')\n"
            "out_jsonl = Path(a.synth_dir) / 'triplets.jsonl'\n"
            "out_jsonl.write_bytes(raw)\n"
            "Path(a.out_json).write_text(json.dumps({\n"
            "    'status': 'completed', 'synth_jsonl_path': 'triplets.jsonl', 'accepted_triplets': 1,\n"
            "    'rejected_triplets': 0, 'calls': 1, 'actual_usd_spent': 0.0012,\n"
            "    'output_jsonl_sha256': hashlib.sha256(raw).hexdigest(),\n"
            "}), encoding='utf-8')\n",
            encoding="utf-8",
        )
        train_hook = hooks_dir / "train_hook.py"
        train_hook.write_text(
            "import argparse, hashlib, json\n"
            "from pathlib import Path\n"
            "p = argparse.ArgumentParser()\n"
            "p.add_argument('--cycle-id'); p.add_argument('--bundle-dir'); p.add_argument('--run-dir')\n"
            "p.add_argument('--artifacts-dir'); p.add_argument('--out-json')\n"
            "a = p.parse_args()\n"
            f"with open({str(calls_log)!r}, 'a', encoding='utf-8') as f: f.write('train\\n')\n"
            "model_bytes = b'real-onnx-fixture-bytes'\n"
            "(Path(a.artifacts_dir) / 'model.onnx').write_bytes(model_bytes)\n"
            "Path(a.out_json).write_text(json.dumps({\n"
            "    'status': 'completed', 'actual_cu_spent': 0.0, 'train_wall_secs': 4.2,\n"
            "    'model_sha256': hashlib.sha256(model_bytes).hexdigest(), 'hardware_label': 'vint_cpu',\n"
            "}), encoding='utf-8')\n",
            encoding="utf-8",
        )
        eval_hook = hooks_dir / "eval_hook.py"
        eval_hook.write_text(
            "import argparse, hashlib, json\n"
            "from pathlib import Path\n"
            "from dataclasses import replace\n"
            "from model_factory.domain.types import EvalSnapshot, ExportProof, ModelRole, SuiteMetric\n"
            "p = argparse.ArgumentParser()\n"
            "p.add_argument('--cycle-id'); p.add_argument('--artifacts-dir'); p.add_argument('--out-json')\n"
            "a = p.parse_args()\n"
            f"with open({str(calls_log)!r}, 'a', encoding='utf-8') as f: f.write('eval\\n')\n"
            "suites = (\n"
            "    SuiteMetric('e2', leaks=0, leaks_total=91), SuiteMetric('bsl_sql', clean_fp=0, clean_total=37),\n"
            "    SuiteMetric('e3', leaks=4, leaks_total=340), SuiteMetric('e4_152', leaks=2, leaks_total=160),\n"
            "    SuiteMetric('e5', leaks=1, leaks_total=60, clean_fp=1, clean_total=59),\n"
            "    SuiteMetric('e6', leaks=1, leaks_total=60, clean_fp=1, clean_total=58),\n"
            "    SuiteMetric('e7', leaks=0, leaks_total=78, clean_fp=2, clean_total=78),\n"
            "    SuiteMetric('public4', clean_fp=3, clean_total=519, fast_exit_rate=0.90),\n"
            "    SuiteMetric('public88', clean_fp=2, clean_total=88),\n"
            "    SuiteMetric('diagonal', leaks=3, leaks_total=400, clean_fp=4, clean_total=400),\n"
            "    SuiteMetric('ood_cal', clean_fp=5, clean_total=580), SuiteMetric('ood_cal_pairs', leaks=1, leaks_total=108),\n"
            ")\n"
            "proof = ExportProof(\n"
            "    method='smoothquant_v7c_l05_l07', model_size_mib=184.5, matmul_int_count=46,\n"
            "    excluded_nodes=('/risk/Gemm', '/risk/Gemm_MatMul', '/bio/MatMul', '/encoder/layers.5/mlp/Wo/MatMul', '/encoder/layers.7/mlp/Wo/MatMul'),\n"
            "    excluded_nodes_quantized=0, per_channel=True, reduce_range=True, fp32_fold_max_diff=3.2e-5,\n"
            "    val_token_flips=14, val_tokens_total=48000, val_risk_rmse=0.0412, ort_1_32_parity_ok=True,\n"
            ")\n"
            "base_s = EvalSnapshot(snapshot_id='base-pos', role=ModelRole.STUDENT, vmhwm_mib=418.0, model_size_mib=184.5,\n"
            "    canary_recall_leaks=20, canary_fullspan_misses=9, canary_cascade_leaks=0, canary_clean_fp=4,\n"
            "    canary_clean_fast_exit_rate=0.89, refit_ood_cal_fp=6, fp32_canary_recall_leaks=19,\n"
            "    fp32_canary_fullspan_misses=8, fp32_canary_cascade_leaks=0, fp32_canary_clean_fast_exit_rate=0.90,\n"
            "    suites=suites, export_proof=proof)\n"
            "cand_s = replace(base_s, snapshot_id='cand-pos', baseline_id='base-pos')\n"
            "sha = hashlib.sha256((Path(a.artifacts_dir) / 'model.onnx').read_bytes()).hexdigest()\n"
            "Path(a.out_json).write_text(json.dumps({\n"
            "    'experiment_id': f'exp-{a.cycle_id}', 'candidate': cand_s.to_dict(),\n"
            "    'baseline': base_s.to_dict(), 'artifact_sha256': sha,\n"
            "}), encoding='utf-8')\n",
            encoding="utf-8",
        )

        def run_cli(*cli_args: str, expected_rc: int = 0) -> dict:
            proc = subprocess.run(
                [
                    sys.executable, "-OB", str(factory_script),
                    "--data-dir", str(data_dir),
                    "--colab-bin", str(fake_colab),
                    *cli_args,
                ],
                capture_output=True, text=True, env=env, timeout=30,
            )
            self.assertEqual(proc.returncode, expected_rc, proc.stderr or proc.stdout)
            return json.loads(proc.stdout) if proc.returncode == 0 else json.loads(proc.stderr or proc.stdout)

        run_cli("seed")
        # Seed a single clean P0 STUDENT task on VINT_CPU so the real closed loop completes deterministically.
        store = FactoryStore(data_dir / "factory.db", allowed_write_roots=[data_dir])
        store.initialize()
        p0_student = replace(
            next(item for item in store.list_backlog() if item.backlog_id == "bl-p0-student-globaltail-v7c-wave6"),
            backlog_id="bl-00-live-pos-student",
            priority="P0",
            status=BacklogStatus.READY,
            recommended_backend=ComputeBackend.VINT_CPU,
            estimated_cu=0.0,
            estimated_usd=0.05,
        )
        store.upsert_backlog_item(p0_student)

        (data_dir / "autopilot").mkdir(parents=True, exist_ok=True)
        (data_dir / "autopilot" / "live_recipe.json").write_text(
            json.dumps({
                "recipe_id": "rec-pos-1",
                "source_experiment_id": "exp-wave5-test1-globaltail-v7c",
                "train_mode": "command",
                "synth_command": [sys.executable, "-OB", str(synth_hook)],
                "train_command": [sys.executable, "-OB", str(train_hook)],
                "eval_command": [sys.executable, "-OB", str(eval_hook)],
                "max_usd_per_cycle": 0.25,
                "max_cu_per_cycle": 2.0,
                "wall_budget_s": 300,
                "backend_override": "vint_cpu",
            }),
            encoding="utf-8",
        )

        # Arm live -> first tick executes real ClosedLoopCycleRunner ONCE and records PROMOTE_CANDIDATE!
        run_cli("autopilot", "arm", "--mode", "live", "--owner-approved-steps-1-2")
        t1 = run_cli("autopilot", "tick")
        self.assertEqual(t1["outcome"], "succeeded")
        self.assertEqual(t1["state"]["total_live_cycles"], 1)
        self.assertAlmostEqual(t1["usd_spent"], 0.0012, places=6)
        self.assertEqual(t1["cu_spent"], 0.0)
        self.assertEqual(calls_log.read_text(encoding="utf-8").splitlines(), ["synth", "train", "eval"])
        cycles = run_cli("cycle-status")
        self.assertEqual(cycles["count"], 1)
        self.assertEqual(cycles["cycles"][0]["state"], "recorded")
        self.assertEqual(cycles["cycles"][0]["verdict"], "PROMOTE_CANDIDATE")

        # Immediate second tick MUST NOT duplicate execution (blocked by cooldown, counters unchanged).
        t2 = run_cli("autopilot", "tick")
        self.assertEqual(t2["outcome"], "skipped")
        self.assertEqual(t2["status"], "PAUSED_COOLDOWN")
        self.assertEqual(t2["state"]["total_live_cycles"], 1)
        self.assertEqual(calls_log.read_text(encoding="utf-8").splitlines(), ["synth", "train", "eval"])

        # Hardening regressions: reject control chars (TAB/ESC/DEL) and outside-root executable symlinks across all 3 hooks.
        from model_factory.shell.live_recipe import load_live_recipe

        outside_dir = self.root / "outside_exec"
        outside_dir.mkdir()
        outside_bin = outside_dir / "runner.sh"
        outside_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        outside_bin.chmod(0o755)
        symlink_exe = hooks_dir / "sneaky_exe"
        symlink_exe.symlink_to(outside_bin)

        base_recipe = json.loads((data_dir / "autopilot" / "live_recipe.json").read_text(encoding="utf-8"))
        for field in ("synth_command", "train_command", "eval_command"):
            bad_sym = dict(base_recipe)
            bad_sym[field] = [str(symlink_exe)]
            sym_path = data_dir / "autopilot" / f"bad_sym_{field}.json"
            sym_path.write_text(json.dumps(bad_sym), encoding="utf-8")
            with self.assertRaises(PrivacyViolationError):
                load_live_recipe(sym_path, allowed_read_roots=[data_dir])

            for ctrl_name, ctrl_ch in (("tab", "\t"), ("esc", "\x1b"), ("del", "\x7f")):
                bad_ctrl = dict(base_recipe)
                bad_ctrl[field] = [sys.executable, f"--flag{ctrl_ch}x"]
                ctrl_path = data_dir / "autopilot" / f"bad_{ctrl_name}_{field}.json"
                ctrl_path.write_text(json.dumps(bad_ctrl), encoding="utf-8")
                with self.assertRaises(ValidationError):
                    load_live_recipe(ctrl_path, allowed_read_roots=[data_dir])

    def test_zero_assert_statements_in_all_four_files(self):
        src = Path(__file__).resolve().parents[1] / "src" / "model_factory"
        for path in (src / "domain/autopilot.py", src / "shell/autopilot_daemon.py",
                     src / "shell/systemd_units.py", src / "shell/live_recipe.py", Path(__file__)):
            with self.subTest(path=path.name):
                tree = ast.parse(path.read_text(), filename=str(path))
                self.assertFalse(any(isinstance(node, ast.Assert) for node in ast.walk(tree)))


if __name__ == "__main__":
    unittest.main()
