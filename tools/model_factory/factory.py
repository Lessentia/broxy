#!/usr/bin/env python3
"""Broxy Model Factory CLI entrypoint (Pure Python 3.13 stdlib, zero AST assert).

Run with:
  python3 -OB tools/model_factory/factory.py <command> [options]
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
from typing import Any, Sequence


FACTORY_DIR = Path(__file__).resolve().parent
SRC_DIR = FACTORY_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from model_factory.domain.colab_policy import recommend_backend, validate_sha256_hex
from model_factory.domain.cycle_planner import plan_closed_loop_cycle
from model_factory.domain.cycle_spec import (
    build_default_nightly_policy,
    estimate_nightly_cycle_budget,
)
from model_factory.domain.privacy_guard import (
    assert_clean_payload,
    assert_clean_text,
    assert_path_allowed_for_read,
    assert_path_allowed_for_write,
    fsync_directory,
)
from model_factory.domain.types import (
    ColabQuotaPolicy,
    ColabQuotaSnapshot,
    ComputeBackend,
    EvalSnapshot,
    ModelRole,
    ModelTrack,
    PrivacyViolationError,
    ValidationError,
    ZeroCotDatasetSpec,
    require_mapping,
    require_str,
)
from model_factory.shell.colab_runner import ColabRunner
from model_factory.shell.cycle_runner import (
    ClosedLoopCycleRunner,
    ColabTrainAdapter,
    EvaluationBundle,
    ZeroCotSynthAdapter,
    list_cycle_records,
    load_cycle_record,
)
from model_factory.shell.seed_history import seed_store, sync_external_sources
from model_factory.shell.store import FactoryStore
from model_factory.shell.verifier import verify_and_write_report
from model_factory.shell.web_server import (
    ALLOWED_BIND_HOST,
    create_dashboard_server,
    render_static_snapshot_html,
)
from model_factory.shell.zerocot_synth import run_zerocot_synthesis


DEFAULT_COLAB_BIN = Path.home() / ".local" / "bin" / "colab"
DEFAULT_INHIBIT_BIN = Path.home() / ".local" / "bin" / "vintctl-rs"
DEFAULT_LEASE_PYTHON_BIN = (
    Path.home() / ".local" / "share" / "uv" / "tools" / "google-colab-cli" / "bin" / "python"
)
DEFAULT_LEASE_HELPER = FACTORY_DIR / "colab_lease_helper.py"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _default_repo_root() -> Path:
    return FACTORY_DIR.parents[1]


def _default_data_dir(repo_root: Path) -> Path:
    return repo_root / ".broxy" / "model-factory"


def _build_store(data_dir: Path) -> FactoryStore:
    store = FactoryStore(data_dir / "factory.db", allowed_write_roots=[data_dir])
    store.initialize()
    return store


def _build_colab_runner(
    *,
    data_dir: Path,
    repo_root: Path,
    colab_bin: Path,
    require_lease_helper: bool = True,
) -> ColabRunner:
    lease_py: Path | None = None
    lease_script: Path | None = None
    if DEFAULT_LEASE_PYTHON_BIN.exists() and DEFAULT_LEASE_HELPER.is_file():
        lease_py = DEFAULT_LEASE_PYTHON_BIN
        lease_script = DEFAULT_LEASE_HELPER
    return ColabRunner(
        colab_bin=colab_bin,
        state_dir=data_dir / "colab",
        policy=ColabQuotaPolicy(),
        allowed_read_roots=[data_dir, FACTORY_DIR, repo_root],
        allowed_write_roots=[data_dir],
        repo_root=repo_root,
        lease_python_bin=lease_py,
        lease_helper_script=lease_script,
        require_lease_helper=require_lease_helper,
    )


def _atomic_write_text_verified(target_path: Path, content: str, allowed_write_roots: Sequence[Path]) -> str:
    resolved = assert_path_allowed_for_write(target_path, allowed_write_roots)
    assert_clean_text(content, location=f"write:{resolved.name}")
    resolved.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = resolved.with_suffix(resolved.suffix + f".part.{os.getpid()}")
    raw = content.encode("utf-8")
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    os.replace(tmp_path, resolved)
    fsync_directory(resolved.parent)
    return hashlib.sha256(raw).hexdigest()


def _cmd_seed(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    data_dir = Path(args.data_dir).resolve()
    store = _build_store(data_dir)
    runner = _build_colab_runner(
        data_dir=data_dir,
        repo_root=repo_root,
        colab_bin=Path(args.colab_bin),
    )

    quota = None
    quota_note = "skipped"
    if args.probe_colab:
        quota = runner.probe_usage()
        quota_note = f"probed_live ({quota.balance_cu:.2f} CU, active={quota.active_assignments})"

    counts = seed_store(store, initial_quota=quota)
    sync_summary = sync_external_sources(store, repo_root, synced_at_utc=_utc_now_iso())

    out = {
        "db_path": str(data_dir / "factory.db"),
        "seeded": counts,
        "quota_status": quota_note,
        "quota": quota.to_dict() if quota is not None else None,
        "external_sync": sync_summary,
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).resolve()
    store = _build_store(data_dir)
    experiments = store.list_experiments()
    backlog = store.list_backlog()
    quota = store.get_latest_quota()
    policy = build_default_nightly_policy()
    forecast = estimate_nightly_cycle_budget(quota.balance_cu if quota is not None else 0.0, policy)
    unconfirmed = store.has_unconfirmed_release()
    payload = {
        "db_path": str(data_dir / "factory.db"),
        "experiments_count": len(experiments),
        "backlog_count": len(backlog),
        "latest_quota": quota.to_dict() if quota is not None else None,
        "nightly_policy": policy.to_dict(),
        "nightly_forecast": forecast,
        "unconfirmed_release": unconfirmed.to_dict() if unconfirmed is not None else None,
        "sync_status": store.list_sync_status(),
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def _cmd_sync(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    data_dir = Path(args.data_dir).resolve()
    store = _build_store(data_dir)
    result = sync_external_sources(store, repo_root, synced_at_utc=_utc_now_iso())
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def _cmd_colab_usage(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    data_dir = Path(args.data_dir).resolve()
    store = _build_store(data_dir)
    runner = _build_colab_runner(
        data_dir=data_dir,
        repo_root=repo_root,
        colab_bin=Path(args.colab_bin),
    )
    snap = runner.probe_usage()
    store.record_quota_snapshot(snap)
    print(json.dumps(snap.to_dict(), ensure_ascii=False, indent=2))
    return 0


def _cmd_plan_colab(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    data_dir = Path(args.data_dir).resolve()
    store = _build_store(data_dir)
    runner = _build_colab_runner(
        data_dir=data_dir,
        repo_root=repo_root,
        colab_bin=Path(args.colab_bin),
    )

    if args.backend == "auto":
        backend, reason = recommend_backend(
            ModelTrack(args.track),
            ModelRole(args.role),
            param_count_m=float(args.param_count_m),
            estimated_minutes=max(1, int(args.wall_budget_s) // 60),
            require_gpu=bool(args.require_gpu),
        )
    else:
        backend = ComputeBackend(args.backend)
        reason = "Вычислительный узел выбран явно через CLI."

    quota = runner.probe_usage() if args.probe_colab else store.get_latest_quota()
    if quota is None:
        raise ValidationError("No Colab quota snapshot in store; run `seed --probe-colab` or pass `--probe-colab`.")
    if args.probe_colab:
        store.record_quota_snapshot(quota)

    run_dir = data_dir / "runs" / args.unit_name
    bundle_dir: Path | None = Path(args.bundle_dir).resolve() if args.bundle_dir else None
    manifest_entries: dict[str, str] | None = None
    if args.manifest_json:
        manifest_path = Path(args.manifest_json).resolve()
        raw_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(raw_manifest, dict):
            raise ValidationError("manifest_json must contain a JSON object mapping rel_path -> sha256")
        manifest_entries = {str(k): str(v) for k, v in raw_manifest.items()}
    plan = runner.plan_detached_launch(
        unit_name=args.unit_name,
        run_dir=run_dir,
        backend=backend,
        wall_budget_s=int(args.wall_budget_s),
        factory_script=FACTORY_DIR / "factory.py",
        inhibit_bin=Path(args.inhibit_bin),
        quota=quota,
        dry_run=not bool(args.execute),
        bundle_dir=bundle_dir,
        manifest_entries=manifest_entries,
        remote_script_rel=args.remote_script,
        data_dir=data_dir,
    )
    plan["routing_reason_ru"] = reason
    print(json.dumps(plan, ensure_ascii=False, indent=2))
    return 0 if plan["preflight"]["allowed"] else 1


def _cmd_detached_colab_exec(args: argparse.Namespace) -> int:
    """Internal systemd-run target: verify launch.json ownership, execute managed run, record rc."""
    run_dir = Path(args.run_dir).resolve()
    launch_id = str(args.launch_id)
    launch_path = run_dir / "launch.json"
    if launch_path.is_symlink() or not launch_path.is_file():
        print("detached-exec refused: launch.json missing", file=sys.stderr)
        return 74
    try:
        meta = json.loads(launch_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        print("detached-exec refused: corrupt launch.json", file=sys.stderr)
        return 74
    if not isinstance(meta, dict) or meta.get("launch_id") != launch_id:
        print("detached-exec refused: launch_id ownership mismatch", file=sys.stderr)
        return 74

    repo_root = Path(args.repo_root).resolve()
    data_dir = Path(args.data_dir).resolve()
    store = _build_store(data_dir)
    runner = _build_colab_runner(
        data_dir=data_dir,
        repo_root=repo_root,
        colab_bin=Path(args.colab_bin),
    )
    remote_script_rel = str(meta.get("remote_script_rel", "job.py"))
    manifest_entries = meta.get("manifest_entries", {})
    record = runner.execute_managed_run(
        run_dir,
        remote_script_rel=remote_script_rel,
        manifest_entries=manifest_entries,
        dry_run=False,
    )
    store.upsert_colab_run(record)
    rc = 0 if record.state.value == "completed" else 1
    _atomic_write_text_verified(run_dir / "colab_detached.rc", f"{rc}\n", [data_dir])
    return rc


def _cmd_colab_recover(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    data_dir = Path(args.data_dir).resolve()
    store = _build_store(data_dir)
    runner = _build_colab_runner(
        data_dir=data_dir,
        repo_root=repo_root,
        colab_bin=Path(args.colab_bin),
    )
    updated = runner.reconcile_unconfirmed_run(Path(args.run_dir).resolve())
    store.upsert_colab_run(updated)
    print(json.dumps(updated.to_dict(), ensure_ascii=False, indent=2))
    return 0 if updated.state.value == "released" else 1


def _cmd_eval(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    data_dir = Path(args.data_dir).resolve()
    bundle_path = Path(args.bundle_json).resolve()
    output_dir = Path(args.output_dir).resolve()
    report, report_path, spec_path = verify_and_write_report(
        bundle_path,
        output_dir,
        allowed_read_roots=[data_dir, FACTORY_DIR, repo_root, bundle_path.parent],
        allowed_write_roots=[data_dir, output_dir],
        now_utc=_utc_now_iso(),
        hard_zerocot_cap_usd=float(args.hard_zerocot_cap_usd),
        repo_root=repo_root,
    )
    out = {
        "verdict": report.verdict.value,
        "primary_cause": report.primary_cause.value,
        "contributing_causes": [c.value for c in report.contributing_causes],
        "report_path": str(report_path),
        "zerocot_spec_path": str(spec_path) if spec_path is not None else None,
        "report": report.to_dict(),
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def _cmd_snapshot(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).resolve()
    store = _build_store(data_dir)
    output_path = Path(args.output).resolve() if args.output else (data_dir / "dashboard_snapshot.html")
    html_text = render_static_snapshot_html(store)
    digest = _atomic_write_text_verified(output_path, html_text, [data_dir, output_path.parent])
    print(json.dumps({"snapshot_path": str(output_path), "sha256": digest, "bytes": len(html_text.encode("utf-8"))}, ensure_ascii=False, indent=2))
    return 0


def _cmd_zerocot_synth(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    data_dir = Path(args.data_dir).resolve()
    spec_path = assert_path_allowed_for_read(
        Path(args.spec_json).resolve(),
        [data_dir, FACTORY_DIR, repo_root, Path(args.spec_json).resolve().parent],
    )
    spec = ZeroCotDatasetSpec.from_dict(json.loads(spec_path.read_text(encoding="utf-8")))
    out_dir = Path(args.out_dir).resolve()
    dry_run = not bool(args.execute)
    receipt = run_zerocot_synthesis(
        spec,
        out_dir,
        max_budget_usd=float(args.max_usd),
        allowed_write_roots=[data_dir, out_dir],
        dry_run=dry_run,
    )
    print(json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2))
    return 0


def _cmd_cycle_status(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).resolve()
    cycles_dir = data_dir / "cycles"
    if args.cycle_id:
        record = load_cycle_record(cycles_dir / args.cycle_id)
        print(json.dumps(record.to_dict(), ensure_ascii=False, indent=2))
        return 0
    records = list_cycle_records(cycles_dir)
    out = {
        "cycles_dir": str(cycles_dir),
        "count": len(records),
        "cycles": [r.to_dict() for r in records[: int(args.limit)]],
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def _cmd_run_cycle(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    data_dir = Path(args.data_dir).resolve()
    store = _build_store(data_dir)
    runner = _build_colab_runner(
        data_dir=data_dir,
        repo_root=repo_root,
        colab_bin=Path(args.colab_bin),
    )

    backlog_map = {item.backlog_id: item for item in store.list_backlog()}
    if args.backlog_id not in backlog_map:
        raise ValidationError(f"Unknown backlog_id: {args.backlog_id}")
    backlog_item = backlog_map[args.backlog_id]

    source_exp = store.get_experiment(args.source_experiment_id)
    if source_exp is None:
        raise ValidationError(f"Unknown source_experiment_id: {args.source_experiment_id}")

    backend_override = None if args.backend == "auto" else ComputeBackend(args.backend)
    dry_run = not bool(args.execute)

    # Validate evaluation inputs upfront BEFORE any paid synthesis or Colab allocation.
    preloaded_eval_bundle: EvaluationBundle | None = None
    if args.eval_bundle_json:
        eval_path = assert_path_allowed_for_read(
            Path(args.eval_bundle_json).resolve(),
            [data_dir, FACTORY_DIR, repo_root, Path(args.eval_bundle_json).resolve().parent],
        )
        raw_eval = require_mapping(json.loads(eval_path.read_text(encoding="utf-8")), "eval_bundle")
        assert_clean_payload(raw_eval, location="eval_bundle")
        exp_id = require_str(raw_eval.get("experiment_id"), "experiment_id")
        cand_snap = EvalSnapshot.from_dict(raw_eval.get("candidate"))
        if cand_snap.role != backlog_item.role:
            raise ValidationError(
                f"Evaluation candidate role {cand_snap.role.value!r} does not match backlog role {backlog_item.role.value!r}"
            )
        if cand_snap.infra_error is not None:
            raise ValidationError("Evaluation candidate carries an infra_error")
        base_snap = EvalSnapshot.from_dict(raw_eval["baseline"]) if raw_eval.get("baseline") is not None else None
        raw_art = raw_eval.get("artifact_sha256")
        art_sha = validate_sha256_hex(raw_art) if raw_art is not None else None
        preloaded_eval_bundle = EvaluationBundle(
            experiment_id=exp_id,
            candidate=cand_snap,
            baseline=base_snap,
            artifact_sha256=art_sha,
        )
    elif not dry_run:
        raise ValidationError("Live --execute requires a pre-validated --eval-bundle-json")

    need_live_colab_probe = bool(args.probe_colab) or (
        not dry_run and backend_override is not ComputeBackend.VINT_CPU
    )
    if need_live_colab_probe:
        quota = runner.probe_usage()
        store.record_quota_snapshot(quota)
    else:
        quota = store.get_latest_quota()
        if quota is None:
            quota = ColabQuotaSnapshot(
                captured_at_utc=_utc_now_iso(),
                balance_cu=0.0,
                usage_rate_cu_hr=0.0,
                active_assignments=0,
                source="unavailable",
            )

    cycle_id = args.cycle_id or f"cycle-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    plan = plan_closed_loop_cycle(
        cycle_id=cycle_id,
        backlog_item=backlog_item,
        source_experiment=source_exp,
        quota=quota,
        policy=ColabQuotaPolicy(),
        has_unconfirmed_release=bool(store.has_unconfirmed_release() or runner.has_unconfirmed_release()),
        max_usd_budget=float(args.max_usd),
        max_cu_budget=float(args.max_cu),
        wall_budget_s=int(args.wall_budget_s),
        backend_override=backend_override,
        dry_run=dry_run,
        created_at_utc=_utc_now_iso(),
    )

    def _eval_from_file(plan_arg, source_arg, train_result, eval_dir):
        if preloaded_eval_bundle is None:
            raise ValidationError("Live evaluation requires --eval-bundle-json")
        return preloaded_eval_bundle

    def _local_dry_train(plan_arg, bundle_dir, manifest, run_dir):
        if plan_arg.backend is ComputeBackend.VINT_CPU:
            artifacts_dir = run_dir / "artifacts"
            artifacts_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            return {
                "artifacts_dir": artifacts_dir,
                "actual_cu_spent": 0.0,
                "status": "completed",
                "pilot_only": True,
                "hardware_label": "vint_cpu",
            }
        return ColabTrainAdapter(runner)(plan_arg, bundle_dir, manifest, run_dir)

    cycle_runner = ClosedLoopCycleRunner(
        store,
        data_dir / "cycles",
        allowed_write_roots=[data_dir],
        train_executor=_local_dry_train,
        eval_executor=_eval_from_file,
        synth_executor=ZeroCotSynthAdapter(),
        repo_root=repo_root,
    )
    record = cycle_runner.run_cycle(plan, backlog_item, source_exp)
    print(json.dumps(record.to_dict(), ensure_ascii=False, indent=2))
    if record.state.value == "recorded":
        return 0
    return 1


def _cmd_backup(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).resolve()
    store = _build_store(data_dir)
    backup_path = Path(args.backup_path).resolve()
    digest = store.backup_to(backup_path)
    print(json.dumps({"backup_path": str(backup_path), "sha256": digest}, ensure_ascii=False, indent=2))
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    data_dir = Path(args.data_dir).resolve()
    store = _build_store(data_dir)
    if args.auto_seed and (not store.list_experiments() or not store.list_backlog()):
        seed_store(store)
        sync_external_sources(store, repo_root, synced_at_utc=_utc_now_iso())

    runner = _build_colab_runner(
        data_dir=data_dir,
        repo_root=repo_root,
        colab_bin=Path(args.colab_bin),
    )

    def _refresh_colab():
        snap = runner.probe_usage()
        store.record_quota_snapshot(snap)
        return snap

    def _sync_sources():
        return sync_external_sources(store, repo_root, synced_at_utc=_utc_now_iso())

    server = create_dashboard_server(
        store,
        host=args.host,
        port=int(args.port),
        on_refresh_colab=_refresh_colab,
        on_sync_sources=_sync_sources,
    )
    print(f"Broxy Model Factory dashboard listening on {server.url} (loopback-only Zero-Trace)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    repo_default = _default_repo_root()
    data_default = _default_data_dir(repo_default)

    parser = argparse.ArgumentParser(
        prog="factory.py",
        description="Broxy Model Factory CLI (Colab scheduler, verification bench, registry, and Zero-Trace dashboard)",
        allow_abbrev=False,
    )
    parser.add_argument("--repo-root", default=str(repo_default), help="Worktree repository root")
    parser.add_argument("--data-dir", default=str(data_default), help="Factory state dir (.broxy/model-factory)")
    parser.add_argument("--colab-bin", default=str(DEFAULT_COLAB_BIN), help="Path to colab CLI binary")

    sub = parser.add_subparsers(dest="command", required=True)

    p_seed = sub.add_parser("seed", help="Initialize SQLite registry and seed verified Broxy experiment history")
    p_seed.add_argument("--probe-colab", action="store_true", help="Also run read-only colab --auth adc usage/sessions")
    p_seed.set_defaults(func=_cmd_seed)

    p_status = sub.add_parser("status", help="Show registry, Colab quota, and nightly budget forecast JSON")
    p_status.set_defaults(func=_cmd_status)

    p_sync = sub.add_parser("sync", help="Read-only sync of external ledger/wave6 summaries")
    p_sync.set_defaults(func=_cmd_sync)

    p_usage = sub.add_parser("colab-usage", help="Read-only probe of Colab CU balance and active assignments")
    p_usage.set_defaults(func=_cmd_colab_usage)

    p_plan = sub.add_parser("plan-colab", help="Plan (dry-run default) a detached systemd-run + inhibit Colab job", allow_abbrev=False)
    p_plan.add_argument("--unit-name", required=True, help="Transient systemd user unit name")
    p_plan.add_argument("--backend", default="auto", choices=["auto", "vint_cpu", "colab_t4", "colab_l4", "colab_a100"])
    p_plan.add_argument("--track", default=ModelTrack.GATE2_152FZ.value)
    p_plan.add_argument("--role", default=ModelRole.TEACHER.value)
    p_plan.add_argument("--param-count-m", type=float, default=150.0)
    p_plan.add_argument("--wall-budget-s", type=int, default=2400)
    p_plan.add_argument("--require-gpu", action="store_true")
    p_plan.add_argument("--probe-colab", action="store_true")
    p_plan.add_argument("--inhibit-bin", default=str(DEFAULT_INHIBIT_BIN))
    p_plan.add_argument("--bundle-dir", default=None, help="Approved upload bundle directory (required for --execute if not pre-prepared)")
    p_plan.add_argument("--manifest-json", default=None, help="JSON file mapping bundle relative paths to SHA-256 digests")
    p_plan.add_argument("--remote-script", default="job.py", help="Relative script path inside bundle_dir")
    p_plan.add_argument("--execute", action="store_true", help="Actually invoke systemd-run (default is dry-run)")
    p_plan.set_defaults(func=_cmd_plan_colab)

    p_det = sub.add_parser("_detached-colab-exec", help="Internal detached execution wrapper")
    p_det.add_argument("run_dir")
    p_det.add_argument("launch_id")
    p_det.set_defaults(func=_cmd_detached_colab_exec)

    p_rec = sub.add_parser("colab-recover", help="Reconcile a RELEASE_UNCONFIRMED Colab run")
    p_rec.add_argument("run_dir")
    p_rec.set_defaults(func=_cmd_colab_recover)

    p_eval = sub.add_parser("eval", help="Evaluate an offline candidate/baseline JSON bundle and interpret results")
    p_eval.add_argument("bundle_json")
    p_eval.add_argument("output_dir")
    p_eval.add_argument("--hard-zerocot-cap-usd", type=float, default=0.50)
    p_eval.set_defaults(func=_cmd_eval)

    p_snap = sub.add_parser("snapshot", help="Write self-contained Zero-Trace static HTML dashboard snapshot")
    p_snap.add_argument("--output", default=None)
    p_snap.set_defaults(func=_cmd_snapshot)

    p_zc = sub.add_parser("zerocot-synth", help="Run bounded Zero-CoT DeepSeek synthesis from a ZeroCotDatasetSpec JSON", allow_abbrev=False)
    p_zc.add_argument("--spec-json", required=True)
    p_zc.add_argument("--out-dir", required=True)
    p_zc.add_argument("--max-usd", type=float, default=0.25)
    p_zc.add_argument("--execute", action="store_true", help="Actually call DeepSeek API (default is dry-run)")
    p_zc.set_defaults(func=_cmd_zerocot_synth)

    p_cyc = sub.add_parser("run-cycle", help="Plan and execute one closed-loop Step 2 cycle (dry-run by default)", allow_abbrev=False)
    p_cyc.add_argument("--cycle-id", default=None)
    p_cyc.add_argument("--backlog-id", required=True)
    p_cyc.add_argument("--source-experiment-id", required=True)
    p_cyc.add_argument("--backend", default="auto", choices=["auto", "vint_cpu", "colab_t4", "colab_l4", "colab_a100"])
    p_cyc.add_argument("--max-usd", type=float, default=0.25)
    p_cyc.add_argument("--max-cu", type=float, default=4.0)
    p_cyc.add_argument("--wall-budget-s", type=int, default=1200)
    p_cyc.add_argument("--probe-colab", action="store_true")
    p_cyc.add_argument("--eval-bundle-json", default=None)
    p_cyc.add_argument("--execute", action="store_true", help="Execute live paid steps (default is dry-run)")
    p_cyc.set_defaults(func=_cmd_run_cycle)

    p_cst = sub.add_parser("cycle-status", help="Show recorded Step 2 closed-loop cycles")
    p_cst.add_argument("--cycle-id", default=None)
    p_cst.add_argument("--limit", type=int, default=20)
    p_cst.set_defaults(func=_cmd_cycle_status)

    p_bak = sub.add_parser("backup", help="Create crash-consistent SQLite backup")
    p_bak.add_argument("backup_path")
    p_bak.set_defaults(func=_cmd_backup)

    p_serve = sub.add_parser("serve", help="Run loopback-only (127.0.0.1) Zero-Trace owner dashboard")
    p_serve.add_argument("--host", default=ALLOWED_BIND_HOST)
    p_serve.add_argument("--port", type=int, default=8765)
    p_serve.add_argument("--auto-seed", action="store_true", default=True)
    p_serve.set_defaults(func=_cmd_serve)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        return int(args.func(args))
    except (ValidationError, PrivacyViolationError, RuntimeError, ValueError) as exc:
        print(json.dumps({"error": type(exc).__name__, "detail": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
