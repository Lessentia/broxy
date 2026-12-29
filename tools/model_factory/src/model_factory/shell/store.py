"""Crash-consistent Zero-Trace SQLite registry for Broxy Model Factory.

Enforces:
- Write-root containment via `privacy_guard.assert_path_allowed_for_write`.
- Directory permissions `0o700` and DB/export file permissions `0o600`.
- Per-connection `WAL`, `synchronous=FULL`, `foreign_keys=ON`, `busy_timeout=5000`.
- Single-writer serialization via `fcntl.flock` on `<db_dir>/store.lock` + `BEGIN IMMEDIATE`.
- Zero-Trace payload scan via `privacy_guard.assert_clean_payload` BEFORE touching SQLite.
- Atomic temp + fsync + `os.replace` + `fsync_directory` on JSON exports, backups, and restores.
- Zero `assert` statements.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
from typing import Any, Iterator, Sequence

from model_factory.domain.privacy_guard import (
    assert_clean_payload,
    assert_clean_text,
    assert_path_allowed_for_write,
    fsync_directory,
    is_forbidden_path,
)
from model_factory.domain.types import (
    BacklogItem,
    BacklogStatus,
    ColabQuotaSnapshot,
    ColabRunRecord,
    ColabRunState,
    ExperimentRecord,
    ModelTrack,
    NightlyBudgetPolicy,
    PrivacyViolationError,
    ValidationError,
    Verdict,
    require_bool,
    require_float,
    require_int,
    require_mapping,
    require_str,
)


SCHEMA_VERSION = "1"
_PRIORITY_RANK: dict[str, int] = {
    "P0": 0,
    "P1": 1,
    "P2": 2,
    "ARCHIVED": 3,
}
_REQUIRED_TABLES: frozenset[str] = frozenset(
    {
        "schema_meta",
        "experiments",
        "backlog_items",
        "colab_runs",
        "quota_snapshots",
        "sync_status",
    }
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ensure_private_dir(dir_path: Path) -> None:
    dir_path.mkdir(parents=True, exist_ok=True)
    resolved = dir_path.resolve(strict=False)
    if resolved not in (Path("/"), Path("/tmp"), Path("/dev/shm")):
        try:
            st = os.stat(resolved)
        except OSError:
            return
        if st.st_uid == os.getuid():
            os.chmod(resolved, 0o700)


def _chmod_private_file(file_path: Path) -> None:
    if file_path.exists() and not file_path.is_symlink():
        os.chmod(file_path, 0o600)


def _check_write_target(
    target: Path,
    allowed_write_roots: tuple[Path, ...] | None,
) -> Path:
    if allowed_write_roots is not None:
        return assert_path_allowed_for_write(target, allowed_write_roots)
    if is_forbidden_path(target):
        raise PrivacyViolationError("Write to forbidden protected path rejected")
    if target.is_symlink():
        raise PrivacyViolationError("Write through symlink rejected")
    resolved = target.resolve(strict=False)
    if is_forbidden_path(resolved):
        raise PrivacyViolationError("Resolved write path hits protected denylist")
    return resolved


def _apply_pragmas(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")


def _parse_nightly_policy(raw_json: str) -> NightlyBudgetPolicy:
    data = json.loads(raw_json)
    obj = require_mapping(data, "NightlyBudgetPolicy")
    return NightlyBudgetPolicy(
        enabled=require_bool(obj.get("enabled", False), "enabled"),
        requires_owner_approval=require_bool(
            obj.get("requires_owner_approval", True), "requires_owner_approval"
        ),
        step1_ready=require_bool(obj.get("step1_ready", True), "step1_ready"),
        step2_ready=require_bool(obj.get("step2_ready", False), "step2_ready"),
        step3_enabled=require_bool(obj.get("step3_enabled", False), "step3_enabled"),
        max_cu_per_day=require_float(obj.get("max_cu_per_day", 8.0), "max_cu_per_day", minimum=0.0),
        max_usd_per_day=require_float(obj.get("max_usd_per_day", 0.50), "max_usd_per_day", minimum=0.0),
        min_reserve_cu=require_float(obj.get("min_reserve_cu", 25.0), "min_reserve_cu", minimum=0.0),
        typical_cycle_t4_cu=require_float(
            obj.get("typical_cycle_t4_cu", 1.47), "typical_cycle_t4_cu", minimum=0.0
        ),
        typical_cycle_l4_cu=require_float(
            obj.get("typical_cycle_l4_cu", 3.62), "typical_cycle_l4_cu", minimum=0.0
        ),
        typical_cycle_usd=require_float(
            obj.get("typical_cycle_usd", 0.2074), "typical_cycle_usd", minimum=0.0
        ),
        typical_cycle_accepted_triplets=require_int(
            obj.get("typical_cycle_accepted_triplets", 2000),
            "typical_cycle_accepted_triplets",
            minimum=1,
        ),
    )


def _create_private_temp_path(parent_dir: Path, prefix: str, suffix: str) -> Path:
    fd, raw_name = tempfile.mkstemp(prefix=prefix, suffix=suffix, dir=str(parent_dir))
    try:
        os.chmod(raw_name, 0o600)
    finally:
        os.close(fd)
    return Path(raw_name)


def _fsync_file(path: Path) -> None:
    fd = os.open(str(path), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class FactoryStore:
    """Crash-consistent, single-writer, Zero-Trace SQLite registry."""

    def __init__(
        self,
        db_path: Path,
        *,
        allowed_write_roots: Sequence[Path] | None = None,
    ) -> None:
        raw_db = Path(db_path)
        self._allowed_write_roots: tuple[Path, ...] | None = (
            tuple(Path(root) for root in allowed_write_roots)
            if allowed_write_roots is not None
            else None
        )
        self.db_path: Path = _check_write_target(raw_db, self._allowed_write_roots)
        _ensure_private_dir(self.db_path.parent)
        self.lock_path: Path = self.db_path.parent / "store.lock"

    @contextmanager
    def _file_lock(self) -> Iterator[None]:
        _ensure_private_dir(self.db_path.parent)
        lock_fd = os.open(
            str(self.lock_path),
            os.O_CREAT | os.O_RDWR,
            0o600,
        )
        try:
            os.chmod(self.lock_path, 0o600)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)

    def _open_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=5.0,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        _apply_pragmas(conn)
        _chmod_private_file(self.db_path)
        return conn

    @contextmanager
    def _write_transaction(self) -> Iterator[sqlite3.Connection]:
        with self._file_lock():
            conn = self._open_connection()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                yield conn
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()
                _chmod_private_file(self.db_path)

    @contextmanager
    def _read_connection(self) -> Iterator[sqlite3.Connection]:
        conn = self._open_connection()
        try:
            yield conn
        finally:
            conn.close()

    def initialize(self) -> None:
        """Create schema tables, indexes, and default metadata inside a locked transaction."""
        default_policy_json = json.dumps(
            NightlyBudgetPolicy().to_dict(),
            ensure_ascii=False,
            sort_keys=True,
        )
        with self._write_transaction() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS experiments (
                    experiment_id TEXT PRIMARY KEY,
                    track TEXT NOT NULL,
                    role TEXT NOT NULL,
                    date_utc TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    primary_cause TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    updated_at_utc TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_experiments_track_verdict
                ON experiments (track, verdict, date_utc);
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS backlog_items (
                    backlog_id TEXT PRIMARY KEY,
                    priority TEXT NOT NULL,
                    priority_rank INTEGER NOT NULL,
                    track TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    updated_at_utc TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_backlog_track_status
                ON backlog_items (track, status, priority_rank);
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS colab_runs (
                    run_id TEXT PRIMARY KEY,
                    job_uuid TEXT NOT NULL,
                    backend TEXT NOT NULL,
                    state TEXT NOT NULL,
                    started_at_utc TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_colab_runs_state_started
                ON colab_runs (state, started_at_utc DESC);
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS quota_snapshots (
                    snapshot_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    captured_at_utc TEXT NOT NULL,
                    balance_cu REAL NOT NULL,
                    usage_rate_cu_hr REAL NOT NULL,
                    active_assignments INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_quota_captured
                ON quota_snapshots (captured_at_utc DESC, snapshot_id DESC);
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sync_status (
                    source_name TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    synced_at_utc TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                INSERT INTO schema_meta (key, value)
                VALUES ('schema_version', ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value;
                """,
                (SCHEMA_VERSION,),
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO schema_meta (key, value)
                VALUES ('nightly_policy_json', ?);
                """,
                (default_policy_json,),
            )

    def seed_atomic(
        self,
        experiments: Sequence[ExperimentRecord],
        backlog_items: Sequence[BacklogItem],
        *,
        initial_quota: ColabQuotaSnapshot | None = None,
    ) -> dict[str, int]:
        """Atomically upsert seeded experiments, backlog items, and optional quota in one transaction."""
        exp_rows: list[tuple[str, str, str, str, str, str, str, str]] = []
        now_utc = _utc_now_iso()
        for record in experiments:
            payload = record.to_dict()
            assert_clean_payload(payload, location=f"experiment:{record.experiment_id}")
            exp_rows.append(
                (
                    record.experiment_id,
                    record.track.value,
                    record.role.value,
                    record.date_utc,
                    record.verdict.value,
                    record.primary_cause.value,
                    json.dumps(payload, ensure_ascii=False, sort_keys=True),
                    now_utc,
                )
            )
        bl_rows: list[tuple[str, str, int, str, str, str, str]] = []
        for item in backlog_items:
            payload = item.to_dict()
            assert_clean_payload(payload, location=f"backlog:{item.backlog_id}")
            bl_rows.append(
                (
                    item.backlog_id,
                    item.priority,
                    _PRIORITY_RANK.get(item.priority, 99),
                    item.track.value,
                    item.status.value,
                    json.dumps(payload, ensure_ascii=False, sort_keys=True),
                    now_utc,
                )
            )
        quota_encoded: str | None = None
        if initial_quota is not None:
            q_payload = initial_quota.to_dict()
            assert_clean_payload(q_payload, location="quota_snapshot")
            quota_encoded = json.dumps(q_payload, ensure_ascii=False, sort_keys=True)

        with self._write_transaction() as conn:
            for exp_id, track, role, date_utc, verdict, primary_cause, encoded, updated_at in exp_rows:
                conn.execute(
                    """
                    INSERT INTO experiments (
                        experiment_id, track, role, date_utc, verdict,
                        primary_cause, payload_json, updated_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(experiment_id) DO UPDATE SET
                        track = excluded.track,
                        role = excluded.role,
                        date_utc = excluded.date_utc,
                        verdict = excluded.verdict,
                        primary_cause = excluded.primary_cause,
                        payload_json = excluded.payload_json,
                        updated_at_utc = excluded.updated_at_utc;
                    """,
                    (exp_id, track, role, date_utc, verdict, primary_cause, encoded, updated_at),
                )
            for bl_id, prio, rank, track, status, encoded, updated_at in bl_rows:
                conn.execute(
                    """
                    INSERT INTO backlog_items (
                        backlog_id, priority, priority_rank, track, status, payload_json, updated_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(backlog_id) DO UPDATE SET
                        priority = excluded.priority,
                        priority_rank = excluded.priority_rank,
                        track = excluded.track,
                        status = excluded.status,
                        payload_json = excluded.payload_json,
                        updated_at_utc = excluded.updated_at_utc;
                    """,
                    (bl_id, prio, rank, track, status, encoded, updated_at),
                )
            if initial_quota is not None and quota_encoded is not None:
                dup = conn.execute(
                    """
                    SELECT 1 FROM quota_snapshots
                    WHERE captured_at_utc = ? AND json_extract(payload_json, '$.source') = ?
                    LIMIT 1;
                    """,
                    (initial_quota.captured_at_utc, initial_quota.source),
                ).fetchone()
                if dup is None:
                    conn.execute(
                        """
                        INSERT INTO quota_snapshots (
                            captured_at_utc, balance_cu, usage_rate_cu_hr, active_assignments, payload_json
                        ) VALUES (?, ?, ?, ?, ?);
                        """,
                        (
                            initial_quota.captured_at_utc,
                            initial_quota.balance_cu,
                            initial_quota.usage_rate_cu_hr,
                            initial_quota.active_assignments,
                            quota_encoded,
                        ),
                    )
            exp_cnt = int(conn.execute("SELECT COUNT(*) FROM experiments;").fetchone()[0])
            bl_cnt = int(conn.execute("SELECT COUNT(*) FROM backlog_items;").fetchone()[0])
            q_cnt = int(conn.execute("SELECT COUNT(*) FROM quota_snapshots;").fetchone()[0])
        return {"experiments": exp_cnt, "backlog_items": bl_cnt, "quota_snapshots": q_cnt}

    def upsert_experiment(self, record: ExperimentRecord) -> None:
        """Validate Zero-Trace hygiene and upsert an ExperimentRecord."""
        payload = record.to_dict()
        assert_clean_payload(payload, location=f"experiment:{record.experiment_id}")
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        now_utc = _utc_now_iso()
        with self._write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO experiments (
                    experiment_id, track, role, date_utc, verdict,
                    primary_cause, payload_json, updated_at_utc
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(experiment_id) DO UPDATE SET
                    track = excluded.track,
                    role = excluded.role,
                    date_utc = excluded.date_utc,
                    verdict = excluded.verdict,
                    primary_cause = excluded.primary_cause,
                    payload_json = excluded.payload_json,
                    updated_at_utc = excluded.updated_at_utc;
                """,
                (
                    record.experiment_id,
                    record.track.value,
                    record.role.value,
                    record.date_utc,
                    record.verdict.value,
                    record.primary_cause.value,
                    encoded,
                    now_utc,
                ),
            )

    def list_experiments(
        self,
        *,
        track: ModelTrack | None = None,
        verdict: Verdict | None = None,
    ) -> list[ExperimentRecord]:
        """List stored experiments optionally filtered by track and verdict."""
        clauses: list[str] = []
        params: list[Any] = []
        if track is not None:
            clauses.append("track = ?")
            params.append(track.value)
        if verdict is not None:
            clauses.append("verdict = ?")
            params.append(verdict.value)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = (
            f"SELECT payload_json FROM experiments {where_sql} "
            "ORDER BY date_utc DESC, experiment_id ASC;"
        )
        with self._read_connection() as conn:
            rows = conn.execute(query, params).fetchall()
        return [ExperimentRecord.from_dict(json.loads(row["payload_json"])) for row in rows]

    def get_experiment(self, experiment_id: str) -> ExperimentRecord | None:
        """Fetch a single ExperimentRecord by ID."""
        exp_id = require_str(experiment_id, "experiment_id")
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT payload_json FROM experiments WHERE experiment_id = ?;",
                (exp_id,),
            ).fetchone()
        if row is None:
            return None
        return ExperimentRecord.from_dict(json.loads(row["payload_json"]))

    def upsert_backlog_item(self, item: BacklogItem) -> None:
        """Validate Zero-Trace hygiene and upsert a BacklogItem."""
        payload = item.to_dict()
        assert_clean_payload(payload, location=f"backlog:{item.backlog_id}")
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        rank = _PRIORITY_RANK.get(item.priority)
        if rank is None:
            raise ValidationError(f"Unsupported backlog priority: {item.priority!r}")
        now_utc = _utc_now_iso()
        with self._write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO backlog_items (
                    backlog_id, priority, priority_rank, track,
                    status, payload_json, updated_at_utc
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(backlog_id) DO UPDATE SET
                    priority = excluded.priority,
                    priority_rank = excluded.priority_rank,
                    track = excluded.track,
                    status = excluded.status,
                    payload_json = excluded.payload_json,
                    updated_at_utc = excluded.updated_at_utc;
                """,
                (
                    item.backlog_id,
                    item.priority,
                    rank,
                    item.track.value,
                    item.status.value,
                    encoded,
                    now_utc,
                ),
            )

    def list_backlog(
        self,
        *,
        track: ModelTrack | None = None,
        status: BacklogStatus | None = None,
    ) -> list[BacklogItem]:
        """List prioritized backlog items optionally filtered by track and status."""
        clauses: list[str] = []
        params: list[Any] = []
        if track is not None:
            clauses.append("track = ?")
            params.append(track.value)
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = (
            f"SELECT payload_json FROM backlog_items {where_sql} "
            "ORDER BY priority_rank ASC, backlog_id ASC;"
        )
        with self._read_connection() as conn:
            rows = conn.execute(query, params).fetchall()
        return [BacklogItem.from_dict(json.loads(row["payload_json"])) for row in rows]

    def upsert_colab_run(self, run: ColabRunRecord) -> None:
        """Validate Zero-Trace hygiene and upsert a ColabRunRecord."""
        payload = run.to_dict()
        assert_clean_payload(payload, location=f"colab_run:{run.run_id}")
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        with self._write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO colab_runs (
                    run_id, job_uuid, backend, state, started_at_utc, payload_json
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id) DO UPDATE SET
                    job_uuid = excluded.job_uuid,
                    backend = excluded.backend,
                    state = excluded.state,
                    started_at_utc = excluded.started_at_utc,
                    payload_json = excluded.payload_json;
                """,
                (
                    run.run_id,
                    run.job_uuid,
                    run.backend.value,
                    run.state.value,
                    run.started_at_utc,
                    encoded,
                ),
            )

    def list_colab_runs(self, *, limit: int = 50) -> list[ColabRunRecord]:
        """List recent Colab runs ordered newest-first."""
        safe_limit = require_int(limit, "limit", minimum=1)
        with self._read_connection() as conn:
            rows = conn.execute(
                """
                SELECT payload_json FROM colab_runs
                ORDER BY started_at_utc DESC, run_id DESC
                LIMIT ?;
                """,
                (safe_limit,),
            ).fetchall()
        return [ColabRunRecord.from_dict(json.loads(row["payload_json"])) for row in rows]

    def get_colab_run(self, run_id: str) -> ColabRunRecord | None:
        """Fetch a single ColabRunRecord by ID."""
        rid = require_str(run_id, "run_id")
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT payload_json FROM colab_runs WHERE run_id = ?;",
                (rid,),
            ).fetchone()
        if row is None:
            return None
        return ColabRunRecord.from_dict(json.loads(row["payload_json"]))

    def has_unconfirmed_release(self) -> ColabRunRecord | None:
        """Return the latest run stuck in RELEASE_UNCONFIRMED, if any."""
        with self._read_connection() as conn:
            row = conn.execute(
                """
                SELECT payload_json FROM colab_runs
                WHERE state = ?
                ORDER BY started_at_utc DESC, run_id DESC
                LIMIT 1;
                """,
                (ColabRunState.RELEASE_UNCONFIRMED.value,),
            ).fetchone()
        if row is None:
            return None
        return ColabRunRecord.from_dict(json.loads(row["payload_json"]))

    def record_quota_snapshot(self, snapshot: ColabQuotaSnapshot) -> None:
        """Validate Zero-Trace hygiene and insert a ColabQuotaSnapshot."""
        payload = snapshot.to_dict()
        assert_clean_payload(payload, location="quota_snapshot")
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        with self._write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO quota_snapshots (
                    captured_at_utc, balance_cu, usage_rate_cu_hr,
                    active_assignments, payload_json
                )
                VALUES (?, ?, ?, ?, ?);
                """,
                (
                    snapshot.captured_at_utc,
                    snapshot.balance_cu,
                    snapshot.usage_rate_cu_hr,
                    snapshot.active_assignments,
                    encoded,
                ),
            )

    def get_latest_quota(self) -> ColabQuotaSnapshot | None:
        """Return the most recent ColabQuotaSnapshot, or None if none exist."""
        with self._read_connection() as conn:
            row = conn.execute(
                """
                SELECT payload_json FROM quota_snapshots
                ORDER BY captured_at_utc DESC, snapshot_id DESC
                LIMIT 1;
                """
            ).fetchone()
        if row is None:
            return None
        return ColabQuotaSnapshot.from_dict(json.loads(row["payload_json"]))

    def list_quota_snapshots(self, *, limit: int = 50) -> list[ColabQuotaSnapshot]:
        """List recent ColabQuotaSnapshots ordered newest-first."""
        safe_limit = require_int(limit, "limit", minimum=1)
        with self._read_connection() as conn:
            rows = conn.execute(
                """
                SELECT payload_json FROM quota_snapshots
                ORDER BY captured_at_utc DESC, snapshot_id DESC
                LIMIT ?;
                """,
                (safe_limit,),
            ).fetchall()
        return [ColabQuotaSnapshot.from_dict(json.loads(row["payload_json"])) for row in rows]

    def record_sync_status(
        self,
        source_name: str,
        status: str,
        detail: str,
        synced_at_utc: str,
    ) -> None:
        """Validate Zero-Trace hygiene and upsert read-only external source sync status."""
        payload = {
            "source_name": require_str(source_name, "source_name"),
            "status": require_str(status, "status"),
            "detail": require_str(detail, "detail"),
            "synced_at_utc": require_str(synced_at_utc, "synced_at_utc"),
        }
        assert_clean_payload(payload, location=f"sync_status:{payload['source_name']}")
        with self._write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO sync_status (source_name, status, detail, synced_at_utc)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(source_name) DO UPDATE SET
                    status = excluded.status,
                    detail = excluded.detail,
                    synced_at_utc = excluded.synced_at_utc;
                """,
                (
                    payload["source_name"],
                    payload["status"],
                    payload["detail"],
                    payload["synced_at_utc"],
                ),
            )

    def list_sync_status(self) -> list[dict[str, str]]:
        """List all recorded external sync statuses sorted by source_name."""
        with self._read_connection() as conn:
            rows = conn.execute(
                """
                SELECT source_name, status, detail, synced_at_utc
                FROM sync_status
                ORDER BY source_name ASC;
                """
            ).fetchall()
        return [
            {
                "source_name": str(row["source_name"]),
                "status": str(row["status"]),
                "detail": str(row["detail"]),
                "synced_at_utc": str(row["synced_at_utc"]),
            }
            for row in rows
        ]

    def get_nightly_policy(self) -> NightlyBudgetPolicy:
        """Return the Step 3 opt-in nightly budget policy (disabled by default)."""
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT value FROM schema_meta WHERE key = 'nightly_policy_json';"
            ).fetchone()
        if row is None:
            return NightlyBudgetPolicy()
        return _parse_nightly_policy(str(row["value"]))

    def export_json_snapshot(self, output_path: Path) -> str:
        """Export a Zero-Trace verified JSON snapshot atomically and return its SHA-256 hex."""
        resolved_out = _check_write_target(Path(output_path), self._allowed_write_roots)
        snapshot: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "nightly_policy": self.get_nightly_policy().to_dict(),
            "experiments": [item.to_dict() for item in self.list_experiments()],
            "backlog_items": [item.to_dict() for item in self.list_backlog()],
            "colab_runs": [item.to_dict() for item in self.list_colab_runs(limit=1000)],
            "quota_snapshots": [item.to_dict() for item in self.list_quota_snapshots(limit=1000)],
            "sync_status": self.list_sync_status(),
        }
        assert_clean_payload(snapshot, location="export_json_snapshot")
        serialized = json.dumps(snapshot, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        assert_clean_text(serialized, location="export_json_snapshot_text")
        encoded = serialized.encode("utf-8")

        _ensure_private_dir(resolved_out.parent)
        tmp_path = _create_private_temp_path(resolved_out.parent, ".snapshot-", ".tmp")
        try:
            with open(tmp_path, "wb") as handle:
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, resolved_out)
            fsync_directory(resolved_out.parent)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink()
            raise
        return hashlib.sha256(encoded).hexdigest()

    def backup_to(self, backup_path: Path) -> str:
        """Create an atomic crash-consistent SQLite online backup and return its SHA-256 hex."""
        resolved_backup = _check_write_target(Path(backup_path), self._allowed_write_roots)
        _ensure_private_dir(resolved_backup.parent)
        tmp_path = _create_private_temp_path(resolved_backup.parent, ".backup-", ".sqlite3.tmp")
        try:
            with self._file_lock():
                src_conn = self._open_connection()
                try:
                    dst_conn = sqlite3.connect(str(tmp_path), timeout=5.0, isolation_level=None)
                    try:
                        src_conn.backup(dst_conn)
                    finally:
                        dst_conn.close()
                finally:
                    src_conn.close()
            _fsync_file(tmp_path)
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, resolved_backup)
            fsync_directory(resolved_backup.parent)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink()
            raise
        return hashlib.sha256(resolved_backup.read_bytes()).hexdigest()

    @classmethod
    def restore_from_backup(
        cls,
        backup_path: Path,
        target_db_path: Path,
        *,
        allowed_write_roots: Sequence[Path] | None = None,
    ) -> FactoryStore:
        """Verify and atomically restore a FactoryStore SQLite database from a backup file."""
        raw_backup = Path(backup_path)
        if is_forbidden_path(raw_backup):
            raise PrivacyViolationError("Backup path hits protected denylist")
        if raw_backup.is_symlink():
            raise PrivacyViolationError("Restore from symlink rejected")
        resolved_backup = raw_backup.resolve(strict=False)
        if is_forbidden_path(resolved_backup):
            raise PrivacyViolationError("Resolved backup path hits protected denylist")
        if not resolved_backup.is_file():
            raise ValidationError(f"Backup file does not exist: {resolved_backup}")

        allowed_tuple = (
            tuple(Path(root) for root in allowed_write_roots)
            if allowed_write_roots is not None
            else None
        )
        resolved_target = _check_write_target(Path(target_db_path), allowed_tuple)
        _ensure_private_dir(resolved_target.parent)

        check_conn = sqlite3.connect(
            f"file:{resolved_backup}?mode=ro",
            uri=True,
            timeout=5.0,
            isolation_level=None,
        )
        try:
            integrity = check_conn.execute("PRAGMA integrity_check;").fetchone()
            if integrity is None or str(integrity[0]).lower() != "ok":
                raise ValidationError("Backup failed SQLite integrity_check")
            tables = {
                str(row[0])
                for row in check_conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table';"
                ).fetchall()
            }
            missing_tables = sorted(_REQUIRED_TABLES - tables)
            if missing_tables:
                raise ValidationError(
                    f"Backup missing required tables: {', '.join(missing_tables)}"
                )
        finally:
            check_conn.close()

        lock_path = resolved_target.parent / "store.lock"
        tmp_path = _create_private_temp_path(resolved_target.parent, ".restore-", ".sqlite3.tmp")
        lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            os.chmod(lock_path, 0o600)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            try:
                src_conn = sqlite3.connect(
                    f"file:{resolved_backup}?mode=ro",
                    uri=True,
                    timeout=5.0,
                    isolation_level=None,
                )
                try:
                    dst_conn = sqlite3.connect(str(tmp_path), timeout=5.0, isolation_level=None)
                    try:
                        src_conn.backup(dst_conn)
                    finally:
                        dst_conn.close()
                finally:
                    src_conn.close()
                _fsync_file(tmp_path)
                os.chmod(tmp_path, 0o600)
                os.replace(tmp_path, resolved_target)
                for sidecar_suffix in ("-wal", "-shm"):
                    sidecar = Path(f"{resolved_target}{sidecar_suffix}")
                    if sidecar.exists() and not sidecar.is_symlink():
                        sidecar.unlink()
                fsync_directory(resolved_target.parent)
            finally:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink()
            raise
        finally:
            os.close(lock_fd)

        restored = cls(resolved_target, allowed_write_roots=allowed_write_roots)
        restored.initialize()
        return restored
