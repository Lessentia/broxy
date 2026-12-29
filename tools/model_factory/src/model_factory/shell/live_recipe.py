"""Fail-closed live recipe loader and ClosedLoopCycleRunner adapter for Step 3 autopilot ticks.

Pure Python 3.13 stdlib, zero AST ``assert`` statements.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
from typing import Any, Callable, Mapping, Sequence

from model_factory.domain.colab_policy import validate_sha256_hex
from model_factory.domain.cycle_planner import CyclePlan, CycleState, plan_closed_loop_cycle
from model_factory.domain.privacy_guard import (
    assert_clean_payload,
    assert_clean_text,
    assert_path_allowed_for_read,
    assert_path_allowed_for_write,
    is_forbidden_path,
)
from model_factory.domain.types import (
    ColabQuotaPolicy,
    ColabQuotaSnapshot,
    ComputeBackend,
    EvalSnapshot,
    PrivacyViolationError,
    ValidationError,
    ZeroCotDatasetSpec,
    optional_str,
    require_enum,
    require_float,
    require_int,
    require_mapping,
    require_str,
    require_str_tuple,
)
from model_factory.shell.colab_runner import ColabRunner
from model_factory.shell.cycle_runner import (
    ClosedLoopCycleRunner,
    ColabTrainAdapter,
    EvaluationBundle,
    ZeroCotSynthAdapter,
)
from model_factory.shell.store import FactoryStore


LIVE_RECIPE_FILENAME = "live_recipe.json"
_ALLOWED_TRAIN_MODES = frozenset({"command", "colab_runner"})
_SYSTEM_BIN_ROOTS: tuple[Path, ...] = (
    Path("/usr/bin"),
    Path("/bin"),
    Path("/usr/local/bin"),
)


def _is_under_root(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _validate_executable(exe: Path, name: str, *, allowed_read_roots: Sequence[Path]) -> None:
    if not exe.is_absolute():
        raise ValidationError(f"{name}[0] must be an absolute executable path")
    if ".." in exe.parts:
        raise ValidationError(f"{name}[0] must not contain parent traversal")
    if is_forbidden_path(exe):
        raise PrivacyViolationError(f"{name}[0] points to a protected path")
    if not exe.exists():
        raise ValidationError(f"{name}[0] executable not found: {exe}")
    resolved = exe.resolve(strict=True)
    if is_forbidden_path(resolved) or not resolved.is_file():
        raise PrivacyViolationError(f"{name}[0] resolved executable is invalid or protected")
    resolved_system = tuple(root.resolve(strict=False) for root in _SYSTEM_BIN_ROOTS if root.exists())
    if exe.is_symlink():
        # Only allow standard system-bin symlinks (e.g. /usr/bin/python3 -> /usr/bin/python3.13)
        # where both the symlink itself and its resolved target stay strictly inside system bin roots.
        in_sys = any(_is_under_root(exe, r) for r in _SYSTEM_BIN_ROOTS) and any(
            _is_under_root(resolved, r) for r in resolved_system
        )
        if not in_sys:
            raise PrivacyViolationError(f"{name}[0] symlink executable outside system bin roots rejected")
        return
    if any(_is_under_root(resolved, r) for r in resolved_system):
        return
    assert_path_allowed_for_read(exe, allowed_read_roots)


def _validate_command_argv(
    argv: tuple[str, ...],
    name: str,
    *,
    allowed_read_roots: Sequence[Path],
) -> tuple[str, ...]:
    if not argv:
        raise ValidationError(f"{name} must be a non-empty argv list")
    cleaned: list[str] = []
    for idx, token in enumerate(argv):
        text = require_str(token, f"{name}[{idx}]")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
            raise ValidationError(f"{name}[{idx}] contains control characters")
        assert_clean_text(text, location=f"{name}[{idx}]")
        cleaned.append(text)
    _validate_executable(Path(cleaned[0]), name, allowed_read_roots=allowed_read_roots)
    # Verify any absolute paths in argv[1:] stay inside allowed_read_roots and avoid protected paths.
    for idx, token in enumerate(cleaned[1:], start=1):
        if token.startswith("/"):
            candidate = Path(token)
            if is_forbidden_path(candidate):
                raise PrivacyViolationError(f"{name}[{idx}] references protected path")
            if candidate.exists() or candidate.is_symlink():
                assert_path_allowed_for_read(candidate, allowed_read_roots)
    return tuple(cleaned)


@dataclass(frozen=True)
class AutopilotLiveRecipe:
    """Explicit opt-in recipe required before ARMED_LIVE can execute real cycles."""

    recipe_id: str
    source_experiment_id: str
    train_mode: str
    eval_command: tuple[str, ...]
    train_command: tuple[str, ...] | None = None
    synth_command: tuple[str, ...] | None = None
    max_usd_per_cycle: float = 0.25
    max_cu_per_cycle: float = 4.0
    wall_budget_s: int = 1200
    backend_override: ComputeBackend | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "recipe_id": self.recipe_id,
            "source_experiment_id": self.source_experiment_id,
            "train_mode": self.train_mode,
            "eval_command": list(self.eval_command),
            "train_command": list(self.train_command) if self.train_command is not None else None,
            "synth_command": list(self.synth_command) if self.synth_command is not None else None,
            "max_usd_per_cycle": self.max_usd_per_cycle,
            "max_cu_per_cycle": self.max_cu_per_cycle,
            "wall_budget_s": self.wall_budget_s,
            "backend_override": self.backend_override.value if self.backend_override is not None else None,
        }

    @classmethod
    def from_dict(cls, data: Any) -> AutopilotLiveRecipe:
        obj = require_mapping(data, "AutopilotLiveRecipe")
        train_mode = require_str(obj.get("train_mode"), "train_mode")
        if train_mode not in _ALLOWED_TRAIN_MODES:
            raise ValidationError(f"Unsupported train_mode: {train_mode!r}")
        eval_cmd = require_str_tuple(obj.get("eval_command"), "eval_command")
        if not eval_cmd:
            raise ValidationError("eval_command must be non-empty")
        raw_train = obj.get("train_command")
        train_cmd = require_str_tuple(raw_train, "train_command") if raw_train is not None else None
        if train_mode == "command" and not train_cmd:
            raise ValidationError("train_command is required when train_mode == 'command'")
        raw_synth = obj.get("synth_command")
        synth_cmd = require_str_tuple(raw_synth, "synth_command") if raw_synth is not None else None
        raw_backend = optional_str(obj.get("backend_override"), "backend_override")
        backend = require_enum(ComputeBackend, raw_backend, "backend_override") if raw_backend is not None else None
        wall_budget_s = require_int(obj.get("wall_budget_s", 1200), "wall_budget_s", minimum=60)
        if wall_budget_s > 3600:
            raise ValidationError("wall_budget_s exceeds 3600s limit")
        return cls(
            recipe_id=require_str(obj.get("recipe_id"), "recipe_id"),
            source_experiment_id=require_str(obj.get("source_experiment_id"), "source_experiment_id"),
            train_mode=train_mode,
            eval_command=eval_cmd,
            train_command=train_cmd,
            synth_command=synth_cmd,
            max_usd_per_cycle=require_float(obj.get("max_usd_per_cycle", 0.25), "max_usd_per_cycle", minimum=0.0),
            max_cu_per_cycle=require_float(obj.get("max_cu_per_cycle", 4.0), "max_cu_per_cycle", minimum=0.0),
            wall_budget_s=wall_budget_s,
            backend_override=backend,
        )


def load_live_recipe(
    recipe_path: Path,
    *,
    allowed_read_roots: Sequence[Path],
) -> AutopilotLiveRecipe | None:
    """Load and validate an opt-in live_recipe.json. Returns None when absent."""
    if not recipe_path.exists() and not recipe_path.is_symlink():
        return None
    resolved = assert_path_allowed_for_read(recipe_path, allowed_read_roots)
    if not resolved.is_file():
        raise ValidationError("live_recipe path is not a regular file")
    try:
        raw = json.loads(resolved.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValidationError("Malformed live_recipe.json") from exc
    assert_clean_payload(raw, location="live_recipe")
    recipe = AutopilotLiveRecipe.from_dict(raw)
    _validate_command_argv(recipe.eval_command, "eval_command", allowed_read_roots=allowed_read_roots)
    if recipe.train_command is not None:
        _validate_command_argv(recipe.train_command, "train_command", allowed_read_roots=allowed_read_roots)
    if recipe.synth_command is not None:
        _validate_command_argv(recipe.synth_command, "synth_command", allowed_read_roots=allowed_read_roots)
    return recipe


def _run_hook_command(argv: Sequence[str], *, cwd: Path, timeout_s: int) -> None:
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": os.environ.get("HOME", ""),
        "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
        "LC_ALL": "C.UTF-8",
    }
    proc = subprocess.run(
        list(argv),
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout_s,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Live recipe hook exited with code {proc.returncode}")


def build_live_cycle_executor(
    *,
    recipe: AutopilotLiveRecipe,
    store: FactoryStore,
    colab_runner: ColabRunner,
    data_dir: Path,
    repo_root: Path,
    quota_provider: Callable[[], ColabQuotaSnapshot],
) -> Callable[..., dict[str, Any]]:
    """Build a fail-closed live cycle executor backed by ClosedLoopCycleRunner."""

    def _synth_hook(spec: ZeroCotDatasetSpec, synth_dir: Path, max_budget_usd: float, dry_run: bool) -> Mapping[str, Any]:
        if recipe.synth_command is None:
            return ZeroCotSynthAdapter()(spec, synth_dir, max_budget_usd, dry_run)
        spec_file = assert_path_allowed_for_write(synth_dir / "spec_input.json", [data_dir], repo_root=repo_root)
        out_meta = assert_path_allowed_for_write(synth_dir / "synth_result.json", [data_dir], repo_root=repo_root)
        spec_file.write_text(json.dumps(spec.to_dict(), ensure_ascii=False, sort_keys=True), encoding="utf-8")
        _run_hook_command(
            [
                *recipe.synth_command,
                "--spec-json", str(spec_file),
                "--synth-dir", str(synth_dir),
                "--max-usd", str(max_budget_usd),
                "--out-json", str(out_meta),
            ],
            cwd=repo_root,
            timeout_s=min(recipe.wall_budget_s, 600),
        )
        raw = require_mapping(json.loads(out_meta.read_text(encoding="utf-8")), "synth_result")
        assert_clean_payload(raw, location="synth_result")
        return raw

    def _train_hook(plan: CyclePlan, bundle_dir: Path, manifest: Mapping[str, str], run_dir: Path) -> Mapping[str, Any]:
        if recipe.train_mode == "colab_runner":
            return ColabTrainAdapter(colab_runner)(plan, bundle_dir, manifest, run_dir)
        if recipe.train_command is None:
            raise ValidationError("train_command missing for command train_mode")
        artifacts_dir = assert_path_allowed_for_write(run_dir / "artifacts", [data_dir], repo_root=repo_root)
        artifacts_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        out_meta = assert_path_allowed_for_write(run_dir / "train_result.json", [data_dir], repo_root=repo_root)
        _run_hook_command(
            [
                *recipe.train_command,
                "--cycle-id", plan.cycle_id,
                "--bundle-dir", str(bundle_dir),
                "--run-dir", str(run_dir),
                "--artifacts-dir", str(artifacts_dir),
                "--out-json", str(out_meta),
            ],
            cwd=repo_root,
            timeout_s=plan.wall_budget_s,
        )
        raw = require_mapping(json.loads(out_meta.read_text(encoding="utf-8")), "train_result")
        assert_clean_payload(raw, location="train_result")
        result = dict(raw)
        result["artifacts_dir"] = str(artifacts_dir)
        return result

    def _eval_hook(plan: CyclePlan, source_exp: Any, train_result: Mapping[str, Any], eval_dir: Path) -> EvaluationBundle:
        out_eval = assert_path_allowed_for_write(eval_dir / "eval_output.json", [data_dir], repo_root=repo_root)
        _run_hook_command(
            [
                *recipe.eval_command,
                "--cycle-id", plan.cycle_id,
                "--artifacts-dir", str(train_result["artifacts_dir"]),
                "--out-json", str(out_eval),
            ],
            cwd=repo_root,
            timeout_s=min(recipe.wall_budget_s, 600),
        )
        raw = require_mapping(json.loads(out_eval.read_text(encoding="utf-8")), "eval_output")
        assert_clean_payload(raw, location="eval_output")
        raw_art = raw.get("artifact_sha256")
        art_sha = validate_sha256_hex(raw_art) if raw_art is not None else None
        return EvaluationBundle(
            experiment_id=require_str(raw.get("experiment_id"), "experiment_id"),
            candidate=EvalSnapshot.from_dict(raw.get("candidate")),
            baseline=EvalSnapshot.from_dict(raw["baseline"]) if raw.get("baseline") is not None else None,
            artifact_sha256=art_sha,
        )

    def _execute(*, backlog_id: str | None, dry_run: bool) -> dict[str, Any]:
        if dry_run:
            return {"status": "dry_run", "backlog_id": backlog_id}
        if not backlog_id:
            raise ValidationError("backlog_id required for live autopilot cycle")
        backlog_map = {item.backlog_id: item for item in store.list_backlog()}
        if backlog_id not in backlog_map:
            raise ValidationError(f"Unknown backlog_id: {backlog_id}")
        backlog_item = backlog_map[backlog_id]
        source_exp = store.get_experiment(recipe.source_experiment_id)
        if source_exp is None:
            raise ValidationError(f"Unknown source_experiment_id: {recipe.source_experiment_id}")

        quota = quota_provider()
        now_utc = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
        suffix = hashlib.sha256(f"{backlog_id}:{stamp}".encode("utf-8")).hexdigest()[:6]
        cycle_id = f"auto-{stamp}-{suffix}"
        plan = plan_closed_loop_cycle(
            cycle_id=cycle_id,
            backlog_item=backlog_item,
            source_experiment=source_exp,
            quota=quota,
            policy=ColabQuotaPolicy(),
            has_unconfirmed_release=bool(store.has_unconfirmed_release() or colab_runner.has_unconfirmed_release()),
            max_usd_budget=recipe.max_usd_per_cycle,
            max_cu_budget=recipe.max_cu_per_cycle,
            wall_budget_s=recipe.wall_budget_s,
            backend_override=recipe.backend_override,
            dry_run=False,
            created_at_utc=now_utc,
        )
        runner = ClosedLoopCycleRunner(
            store,
            data_dir / "cycles",
            allowed_write_roots=[data_dir],
            train_executor=_train_hook,
            eval_executor=_eval_hook,
            synth_executor=_synth_hook,
            repo_root=repo_root,
        )
        record = runner.run_cycle(plan, backlog_item, source_exp)
        if record.state is CycleState.RECORDED:
            outcome = "succeeded"
        elif record.state is CycleState.ABORTED:
            outcome = "aborted"
        else:
            outcome = "failed"
        return {
            "outcome": outcome,
            "cycle_id": record.cycle_id,
            "cu_spent": record.actual_cu_spent,
            "usd_spent": record.actual_usd_spent,
            "produced_experiment_id": record.produced_experiment_id,
            "verdict": record.verdict.value if record.verdict is not None else None,
        }

    return _execute
