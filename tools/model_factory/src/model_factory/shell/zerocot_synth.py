"""Bounded, resumable Zero-CoT synthesis. Only sanitized triplets cross the disk boundary.

The output directory is one campaign. The exclusive directory lock covers replay,
reservation, transport and settlement. A durable .sent without a settlement consumes
the full reservation forever. A restart reconstructs the dataset from the journal.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, fields
from datetime import UTC, datetime
from decimal import Decimal
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Literal
import unicodedata
import urllib.request
import uuid

from model_factory.domain import privacy_guard as guard
from model_factory.domain.cycle_spec import DEFAULT_GREEN_LICENSES
from model_factory.domain.types import (
    PrivacyViolationError, ValidationError, ZeroCotDatasetSpec, ZeroCotStratumTarget,
    require_bool, require_dict, require_float, require_int, require_str, require_str_tuple,
)


NUSD_PER_USD = 1_000_000_000
MAX_TOKENS = 2500
_LICENSE = DEFAULT_GREEN_LICENSES[0]
_MODELS = ("deepseek-flash", "deepseek-chat")
_TEXT_KEYS = ("private_text", "clean_text", "counterfactual_text")
_ROOT = Path(__file__).resolve().parents[5]
_SCRIPT = _ROOT / "tools/gate2_lab/flash4/transport.sh"
_URL = "https://api.deepseek.com/chat/completions"
_MAX_RESPONSE = 262144
_HASH = re.compile("[0-9a-f]{64}")
_SYSTEM = (
    "Создай синтетические русскоязычные триплеты для детектора персональных данных. "
    "Используй вымышленные обозначения [ИМЯ], [АДРЕС], только синтетические данные. "
    "Не включай реальные данные, ключи, объяснения или рассуждения. "
    "Верни только JSON с массивом triplets длины batch_size. Каждый объект содержит "
    "stratum_id из запроса, private_text с условным идентификатором, clean_text без него "
    "и counterfactual_text с похожим неперсональным обозначением. Все три фразы различны."
)
type Transport = Callable[[dict[str, Any]], dict[str, Any]]
type Clock = Callable[[], datetime]
type Status = Literal["completed", "budget_capped", "partial", "dry_run", "failed"]


def is_peak_utc(now_utc: datetime) -> bool:
    """Wave 6C: Mon-Fri [01:00,04:00) and [06:00,10:00) UTC. 04:00-06:00 is off-peak."""
    if now_utc.utcoffset() is None:
        raise ValidationError("Expected a timezone-aware timestamp")
    ts = now_utc.astimezone(UTC)
    return ts.weekday() < 5 and (1 <= ts.hour < 4 or 6 <= ts.hour < 10)


def compute_call_cost_nusd(usage: Mapping[str, int], *, peak: bool) -> int:
    """Exact charge for the three DeepSeek billing counters."""
    hit = require_int(usage.get("prompt_cache_hit_tokens"), "hit", minimum=0)
    miss = require_int(usage.get("prompt_cache_miss_tokens"), "miss", minimum=0)
    out = require_int(usage.get("completion_tokens"), "completion", minimum=0)
    return (3 * hit + 150 * miss + 600 * out) * (2 if require_bool(peak, "peak") else 1)


def estimate_upper_bound_nusd(prompt_est_tokens: int, max_tokens: int = MAX_TOKENS) -> int:
    """Reserve peak cache misses and the entire output allowance, even on weekends."""
    prompt = require_int(prompt_est_tokens, "prompt_est_tokens", minimum=0)
    return 300 * prompt + 1200 * require_int(max_tokens, "max_tokens", minimum=1)


def _budget(usd: float) -> int:
    require_float(usd, "max_budget_usd", minimum=0.0)
    numerator, denominator = Decimal(str(usd)).as_integer_ratio()
    return numerator * NUSD_PER_USD // denominator


def _counts(raw: Any) -> dict[str, int]:
    return {require_str(k, "label"): require_int(v, "count", minimum=0)
            for k, v in require_dict(raw, "counts").items()}


@dataclass(frozen=True)
class ZeroCotSynthReceipt:
    spec_id: str
    status: Status
    dry_run: bool
    model: str
    calls_attempted: int
    calls_succeeded: int
    calls_failed: int
    accepted_triplets: int
    rejected_triplets: int
    rejected_counts: dict[str, int]
    committed_nusd: int
    actual_nusd: int
    actual_usd: float
    max_budget_usd: float
    reasoning_tokens_stored: int
    zero_real_pii: bool
    licenses: tuple[str, ...]
    output_jsonl_path: str
    output_jsonl_sha256: str
    spend_ledger_path: str
    started_at_utc: str
    finished_at_utc: str
    stratum_counts: dict[str, int]

    def __post_init__(self) -> None:
        if self.zero_real_pii is not True or require_int(self.reasoning_tokens_stored, "reasoning") != 0:
            raise PrivacyViolationError("Unsafe synthesis receipt")
        if self.status not in ("completed", "budget_capped", "partial", "dry_run", "failed"):
            raise ValidationError("Invalid synthesis status")
        if self.model not in _MODELS or self.licenses != (_LICENSE,):
            raise ValidationError("Unapproved model or license")
        for name in ("spec_id", "output_jsonl_path", "output_jsonl_sha256", "spend_ledger_path",
                     "started_at_utc", "finished_at_utc"):
            require_str(getattr(self, name), name)
        for name in ("calls_attempted", "calls_succeeded", "calls_failed", "accepted_triplets",
                     "rejected_triplets", "committed_nusd", "actual_nusd"):
            require_int(getattr(self, name), name, minimum=0)
        require_float(self.max_budget_usd, "max_budget_usd", minimum=0)
        require_float(self.actual_usd, "actual_usd", minimum=0)
        if (not _HASH.fullmatch(self.output_jsonl_sha256)
                or self.dry_run is not (self.status == "dry_run")
                or self.dry_run and (self.calls_attempted or self.committed_nusd)
                or self.calls_attempted != self.calls_succeeded + self.calls_failed
                or self.accepted_triplets != sum(_counts(self.stratum_counts).values())
                or self.rejected_triplets != sum(_counts(self.rejected_counts).values())
                or self.actual_nusd > self.committed_nusd
                or self.actual_usd != self.actual_nusd / NUSD_PER_USD):
            raise ValidationError("Inconsistent synthesis receipt")
        guard.assert_clean_payload(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self) | {"licenses": list(self.licenses)}

    @classmethod
    def from_dict(cls, data: Any) -> ZeroCotSynthReceipt:
        obj = require_dict(data, "ZeroCotSynthReceipt")
        if set(obj) != {field.name for field in fields(cls)}:
            raise ValidationError("Unexpected receipt schema")
        obj["licenses"] = require_str_tuple(obj["licenses"], "licenses")
        return cls(**obj)


def _json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _normalize(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def triplet_sha256(item: Mapping[str, str]) -> str:
    """Eval exclusion key: UTF-8 of the three normalized fields joined by newlines."""
    return _sha("\n".join(_normalize(item[key]) for key in _TEXT_KEYS).encode("utf-8"))


def _unsafe(text: str) -> bool:
    # Also cover unlabelled/compact IDs and single-character email local parts.
    normalized = unicodedata.normalize("NFKC", text)
    if guard.scan_text(text) or (text != normalized and guard.scan_text(normalized)):
        return True
    if re.search(r"reasoning_content|-----BEGIN [A-Z0-9 ]+-----|(?:api[_-]?key|password)\s*[:=]\s*\S+",
                 normalized, re.IGNORECASE):
        return True
    if re.search(r"@(?!(?:example\.(?:com|org|net)|synth\.invalid|local\.test)(?![\w-]|\.\w))",
                 normalized, re.IGNORECASE):
        return True
    for pattern in (r"(?<!\d)\d{10,12}(?!\d)", r"(?<!\d)\d(?:[\s.()\-]*\d){9,11}(?!\d)"):
        for match in re.finditer(pattern, normalized):
            digits = re.sub(r"\D", "", match[0])
            if guard.is_valid_ru_inn(digits):
                return True
            if len(digits) == 11 and (digits[0] in "78" or guard.is_valid_ru_snils(
                    digits[:3], digits[3:6], digits[6:9], digits[9:])):
                return True
    return False


def _payload(spec: ZeroCotDatasetSpec, target: ZeroCotStratumTarget, index: int) -> dict[str, Any]:
    user = _json({"stratum_id": target.stratum_id, "focus": target.prompt_focus_ru,
                  "batch_size": spec.batch_size, "batch_index": index}).decode()
    for value in (_SYSTEM, target.stratum_id, target.prompt_focus_ru, user):
        guard.assert_clean_text(value, location="prompt")
        if _unsafe(value):
            raise PrivacyViolationError("Unsafe outbound prompt")
    return {
        "model": spec.model, "thinking": {"type": "disabled"}, "batch_size": spec.batch_size,
        "max_tokens": MAX_TOKENS, "temperature": 0.7, "stream": False,
        "response_format": {"type": "json_object"},
        "messages": [{"role": "system", "content": _SYSTEM}, {"role": "user", "content": user}],
    }


class _Reasoning(ValueError):
    pass


def _check_reasoning(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key.casefold() == "reasoning_content" and item not in (None, ""):
                raise _Reasoning
            _check_reasoning(item)
    elif isinstance(value, list):
        for item in value:
            _check_reasoning(item)


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # Inspect before collapsing duplicate keys, including escaped JSON key names.
    result = {}
    for key, value in pairs:
        if key.casefold() == "reasoning_content" and value not in (None, ""):
            raise _Reasoning
        if key in result:
            raise ValidationError("Duplicate JSON key")
        result[key] = value
    return result


def _api_key(config: Path) -> str:
    env = config / "env"
    if env.is_file():
        match = re.search(r"""(?m)^\s*(?:export\s+)?DEEPSEEK_API_KEY\s*=\s*(['"]?)([\w.-]+)\1\s*$""",
                          env.read_text(encoding="utf-8"))
        if match:
            return match[2]
    key = (config / "api_key").read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"[\w.-]+", key, re.ASCII):
        raise ValidationError("Invalid DeepSeek configuration")
    return key


def load_deepseek_transport(transport_script: str | Path = _SCRIPT) -> Transport:
    """Select one transport. Never fall back after a possibly billable send."""
    home = Path.home()
    config = home / ".config/deepseek"
    script = Path(transport_script)
    use_script = script.is_file() and (config / "env").is_file()

    def send(body: dict[str, Any]) -> dict[str, Any]:
        try:
            guard.assert_clean_payload(body)
            # batch_size is a prompt instruction, not a chat-completions API parameter.
            data = _json({k: v for k, v in body.items() if k != "batch_size"})
            if use_script:
                child = subprocess.run(
                    ["bash", str(script)], input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    env={"HOME": str(home), "PATH": os.defpath}, timeout=165, check=True,
                )
                raw = child.stdout
            else:
                request = urllib.request.Request(_URL, data, {"Content-Type": "application/json"})
                request.add_unredirected_header("Authorization", "Bearer " + _api_key(config))
                with urllib.request.urlopen(request, timeout=155) as reply:
                    if reply.status != 200 or reply.geturl() != _URL:
                        raise ValidationError("Unexpected DeepSeek HTTP response")
                    raw = reply.read(_MAX_RESPONSE + 1)
            if len(raw) <= _MAX_RESPONSE:
                return require_dict(json.loads(raw, object_pairs_hook=_strict_object), "response")
        except _Reasoning:
            raise
        except Exception:
            # Neither exception text, response bytes nor a chained cause may escape.
            pass
        raise RuntimeError("DeepSeek transport failed")

    return send


def _parse(reply: dict[str, Any]) -> list[Any]:
    _check_reasoning(reply)
    if reply.get("error") is not None or reply.get("status_code", reply.get("status", 200)) != 200:
        raise ValidationError("HTTP error")
    choices = reply.get("choices")
    if not isinstance(choices, list) or len(choices) != 1:
        raise ValidationError("Expected a single choice")
    choice = require_dict(choices[0], "choice")
    message = require_dict(choice.get("message"), "message")
    if message.get("reasoning_content") not in (None, ""):
        raise _Reasoning
    content = require_str(message.get("content"), "content")
    if len(content) > _MAX_RESPONSE or choice.get("finish_reason", "stop") != "stop":
        raise ValidationError("Incomplete or oversized content")
    parsed = json.loads(content, object_pairs_hook=_strict_object)
    if not isinstance(parsed, dict) or set(parsed) != {"triplets"} or not isinstance(parsed["triplets"], list):
        raise ValidationError("Invalid triplet envelope")
    return parsed["triplets"]


def _reject(item: Any, stratum: str, seen: set[str], forbidden: set[str]) -> str | None:
    if not isinstance(item, dict) or set(item) != {*_TEXT_KEYS, "stratum_id"} or item["stratum_id"] != stratum:
        return "invalid_schema"
    if any(not isinstance(v, str) or not v.strip() or len(v) > 2048 for v in item.values()):
        return "invalid_text"
    if len({_normalize(value) for value in item.values()}) != 4:
        return "invalid_text"
    if any(_unsafe(v) or re.search(r"[\ud800-\udfff\x00]", v) for v in item.values()):
        return "privacy_violation"
    digest = triplet_sha256(item)
    if digest in forbidden:
        return "forbidden_hash"
    if digest in seen:
        return "duplicate"
    return None


def _charge(raw: Any, peak: bool, prompt_limit: int) -> tuple[int, bool]:
    """Only release a reservation against complete, consistent billing counters."""
    try:
        usage = require_dict(raw, "usage")
        cost = compute_call_cost_nusd(usage, peak=peak)
        prompt = require_int(usage.get("prompt_tokens"), "prompt_tokens", minimum=1)
        if (prompt == usage["prompt_cache_hit_tokens"] + usage["prompt_cache_miss_tokens"]
                and usage["completion_tokens"] > 0):
            return cost, prompt > prompt_limit or usage["completion_tokens"] > MAX_TOKENS
    except ValidationError:
        pass
    return 0, False


def _failure(marker: dict, error: str, actual: int = 0) -> dict:
    return marker | {
        "error": error, "committed_nusd": max(marker["reserved_nusd"], actual),
        "actual_nusd": actual, "rejected_counts": {error: 1}, "accepted": [],
    }


def _execute(
    transport: Transport, body: dict, marker: dict, peak: bool, remaining: int,
    seen: set[str], forbidden: set[str],
) -> dict:
    try:
        reply = transport(body)
    except _Reasoning:
        return _failure(marker, "reasoning_content_non_empty")
    except Exception:
        return _failure(marker, "transport_error")
    try:
        reply = require_dict(reply, "response")
        items = _parse(reply)
    except _Reasoning:
        return _failure(marker, "reasoning_content_non_empty")
    except (ValueError, TypeError, RecursionError, AttributeError):
        return _failure(marker, "invalid_response")

    actual, overrun = _charge(reply.get("usage"), peak, marker["prompt_est_tokens"])
    if overrun:
        return _failure(marker, "usage_exceeds_bound", actual)
    accepted = []
    rejected = Counter()
    for index, item in enumerate(items):
        if index >= body["batch_size"] or len(accepted) >= remaining:
            rejected["excess"] += len(items) - index
            break
        reason = _reject(item, marker["stratum_id"], seen, forbidden)
        if reason:
            rejected[reason] += 1
            continue
        digest = triplet_sha256(item)
        seen.add(digest)
        accepted.append(item | {"license": _LICENSE, "sha256": digest})
    return marker | {
        "error": None, "actual_nusd": actual, "committed_nusd": actual or marker["reserved_nusd"],
        "rejected_counts": dict(rejected), "accepted": accepted,
    }


def _line(record: dict) -> bytes:
    guard.assert_clean_payload(record)
    return _json(record) + b"\n"


class _Files:
    """Private campaign files. Each settlement references only durable, sanitized rows."""

    def __init__(self, output: Path, roots: Sequence[str | Path]):
        self.roots = tuple(roots)
        self.directory = self.allowed(output)
        self.calls = self.allowed(self.directory / "calls")
        self.ledger = self.allowed(self.directory / "spend_ledger.jsonl")
        self.output = self.allowed(self.directory / "triplets.jsonl")
        self.manifest = self.allowed(self.directory / "synth_manifest.json")
        guard.assert_clean_payload([str(self.output), str(self.ledger)])

    def allowed(self, path: Path) -> Path:
        return guard.assert_path_allowed_for_write(path, self.roots, repo_root=_ROOT)

    def mkdir(self, path: Path) -> None:
        if not path.exists():
            if not path.parent.exists():
                self.mkdir(self.allowed(path.parent))
            path.mkdir(mode=0o700, exist_ok=True)
            guard.fsync_directory(path.parent)
        if not path.is_dir() or path.stat().st_mode & 0o077:
            raise PrivacyViolationError("Synthesis requires a private directory")

    def read(self, path: Path) -> bytes:
        checked = guard.assert_path_allowed_for_read(path, [self.directory])
        if not checked.is_file() or checked.stat().st_nlink != 1:
            raise PrivacyViolationError("Invalid synthesis journal file")
        return checked.read_bytes()

    def create(self, path: Path, data: bytes | bytearray) -> None:
        fd = os.open(self.allowed(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        guard.fsync_directory(path.parent)

    def replace(self, path: Path, data: bytes | bytearray) -> None:
        tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
        self.create(tmp, data)
        try:
            os.replace(tmp, self.allowed(path))
            guard.fsync_directory(path.parent)
        finally:
            tmp.unlink(missing_ok=True)


def _settle(files: _Files, path: Path, journal: bytearray, result: dict) -> None:
    # Commit the small ledger last. A crash before that point leaves an orphan
    # reservation, never a discounted call with missing or unverified examples.
    record = result.copy()
    data = b"".join(_line(row) for row in record.pop("accepted"))
    record["accepted_sha256"] = _sha(data) if data else None
    if data:
        files.replace(path.with_suffix(".jsonl"), data)
    journal.extend(_line(record | {"record_sha256": _sha(_json(record))}))
    files.replace(files.ledger, journal)


def _replay(
    files: _Files, path: Path, line: bytes, marker: dict, seen: set[str], forbidden: set[str],
) -> dict:
    record = require_dict(json.loads(line, object_pairs_hook=_strict_object), "settlement")
    guard.assert_clean_payload(record)
    digest = record.pop("record_sha256", None)
    if digest != _sha(_json(record)) or any(record.get(k) != v for k, v in marker.items()):
        raise ValidationError("Ledger or request mismatch")
    actual = require_int(record.get("actual_nusd"), "actual_nusd", minimum=0)
    expected = max(actual, marker["reserved_nusd"]) if record["error"] else actual or marker["reserved_nusd"]
    if record.get("committed_nusd") != expected:
        raise ValidationError("Inconsistent settlement")
    record["accepted"] = []
    if record["accepted_sha256"] is None:
        return record
    data = files.read(path.with_suffix(".jsonl"))
    if _sha(data) != record["accepted_sha256"]:
        raise ValidationError("Accepted rows do not match the ledger")
    for raw in data.splitlines():
        row = json.loads(raw, object_pairs_hook=_strict_object)
        item = require_dict(row, "triplet")
        key = item.pop("sha256", None)
        if (item.pop("license", None) != _LICENSE
                or _reject(item, marker["stratum_id"], seen, forbidden) or triplet_sha256(item) != key):
            raise ValidationError("Invalid stored triplet")
        seen.add(key)
        record["accepted"].append(row)
    return record


def _reservation(body: dict, target: ZeroCotStratumTarget, spec_sha: str, index: int) -> dict:
    payload = _json(body)
    # Assume one token per UTF-8 byte plus a framing allowance. This is an
    # estimate, not a guarantee about DeepSeek's server-side tokenizer.
    prompt = len(payload) + 256
    return {
        "call_id": index, "stratum_id": target.stratum_id, "spec_sha256": spec_sha,
        "request_sha256": _sha(payload), "prompt_est_tokens": prompt,
        "reserved_nusd": estimate_upper_bound_nusd(prompt, body["max_tokens"]),
    }


def _validate_spec(spec: ZeroCotDatasetSpec) -> ZeroCotDatasetSpec:
    spec = ZeroCotDatasetSpec.from_dict(spec.to_dict())
    guard.assert_clean_payload(spec.to_dict())
    if spec.model not in _MODELS or _LICENSE not in spec.green_licenses:
        raise ValidationError("Unapproved model or license")
    if (len({t.stratum_id for t in spec.targets}) != len(spec.targets)
            or sum(t.batch_calls_b8 for t in spec.targets) != spec.total_calls_b8
            or sum(t.target_accepted_triplets for t in spec.targets) != spec.total_target_accepted_triplets):
        raise ValidationError("Inconsistent synthesis targets")
    # Validate every stratum before the first side effect, even for a zero budget.
    for target in spec.targets:
        if target.green_license_source != _LICENSE or len(target.stratum_id) > 2048:
            raise ValidationError("Invalid synthesis stratum")
        _payload(spec, target, 0)
    return spec


class ZeroCotSynthesizer:
    """Run one immutable synthesis plan. The caller can lower the spec's hard spending cap."""

    def __init__(
        self, spec: ZeroCotDatasetSpec, output_dir: str | Path, *, max_budget_usd: float,
        allowed_write_roots: Sequence[str | Path], dry_run: bool = False,
        transport_fn: Transport | None = None, forbidden_hashes: Iterable[str] = (),
        known_eval_hashes: Iterable[str] = (), now_fn: Clock | None = None,
    ):
        self.spec = _validate_spec(spec)
        self.cap = min(_budget(max_budget_usd), _budget(self.spec.hard_usd_cap))
        self.dry_run = require_bool(dry_run, "dry_run")
        self.transport = transport_fn
        self.clock = now_fn or (lambda: datetime.now(UTC))
        self.forbidden = {require_str(h, "exclusion hash").lower()
                          for hashes in (forbidden_hashes, known_eval_hashes) for h in hashes}
        if any(not _HASH.fullmatch(h) for h in self.forbidden):
            raise ValidationError("Expected SHA-256 exclusion hashes")
        self.files = _Files(Path(output_dir), allowed_write_roots)

    def _now(self) -> datetime:
        ts = self.clock()
        if not isinstance(ts, datetime) or ts.utcoffset() is None:
            raise ValidationError("Expected a timezone-aware timestamp")
        return ts.astimezone(UTC)

    def run(self) -> ZeroCotSynthReceipt:
        self.files.mkdir(self.files.directory)
        fd = os.open(self.files.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.files.mkdir(self.files.calls)
            return self._run_locked()
        finally:
            os.close(fd)

    def _run_locked(self) -> ZeroCotSynthReceipt:
        files = self.files
        started = self._now()
        lines = files.read(files.ledger).splitlines() if files.ledger.exists() else []
        marked = set(files.calls.glob("*.sent"))
        if len(lines) > len(marked) or len(marked) > self.spec.total_calls_b8:
            raise ValidationError("Missing or unexpected call markers")
        if self.dry_run and marked:
            raise ValidationError("Dry run requires a directory without paid calls")
        if not marked and files.output.exists() and files.output.stat().st_size:
            raise ValidationError("Output exists without a journal")

        fingerprint = _sha(_json(self.spec.to_dict()))
        journal = bytearray()
        accepted = []
        seen: set[str] = set()
        rejected = Counter()
        counts = Counter({target.stratum_id: 0 for target in self.spec.targets})
        committed = actual = failed = attempted = 0
        status: Status = "dry_run" if self.dry_run else "partial"
        stop = self.dry_run
        for target in self.spec.targets:
            if stop:
                break
            for _ in range(target.batch_calls_b8):
                remaining = target.target_accepted_triplets - counts[target.stratum_id]
                if remaining <= 0:
                    break
                body = _payload(self.spec, target, attempted)
                marker = _reservation(body, target, fingerprint, attempted)
                path = files.allowed(files.calls / f"call_{attempted:05d}.sent")
                if marked:
                    # A crash between O_EXCL and write can leave a zero-length inode.
                    if path not in marked or files.read(path) not in (b"", _line(marker)):
                        raise ValidationError("Incomplete or mismatched call marker")
                    marked.remove(path)
                    if attempted < len(lines):
                        result = _replay(files, path, lines[attempted], marker, seen, self.forbidden)
                        journal.extend(lines[attempted] + b"\n")
                    else:
                        result = _failure(marker, "unsettled_marker")
                else:
                    if committed + marker["reserved_nusd"] > self.cap:
                        status, stop = "budget_capped", True
                        break
                    if self.transport is None:
                        self.transport = load_deepseek_transport()
                    peak = is_peak_utc(self._now())
                    files.create(path, _line(marker))
                    result = _execute(self.transport, body, marker, peak, remaining, seen, self.forbidden)
                    if result["error"]:
                        stop = True

                if attempted >= len(lines):
                    _settle(files, path, journal, result)
                attempted += 1
                failed += int(result["error"] is not None)
                committed += result["committed_nusd"]
                actual += result["actual_nusd"]
                rejected.update(_counts(result["rejected_counts"]))
                accepted.extend(result["accepted"])
                counts[target.stratum_id] += len(result["accepted"])
                if result["error"] == "usage_exceeds_bound":
                    status, stop = "failed", True
                if stop:
                    break
        if marked:
            raise ValidationError("Unexpected trailing call markers")
        if status == "partial":
            if len(accepted) == self.spec.total_target_accepted_triplets:
                status = "completed"
            elif failed == attempted:
                status = "failed"

        if not journal:
            files.replace(files.ledger, b"")
        output = b"".join(_line(row) for row in accepted)
        files.replace(files.output, output)
        receipt = ZeroCotSynthReceipt(
            spec_id=self.spec.spec_id, status=status, dry_run=self.dry_run, model=self.spec.model,
            calls_attempted=attempted, calls_succeeded=attempted - failed, calls_failed=failed,
            accepted_triplets=len(accepted), rejected_triplets=sum(rejected.values()),
            rejected_counts=dict(rejected), committed_nusd=committed, actual_nusd=actual,
            actual_usd=actual / NUSD_PER_USD, max_budget_usd=self.cap / NUSD_PER_USD,
            reasoning_tokens_stored=0, zero_real_pii=True, licenses=(_LICENSE,),
            output_jsonl_path=str(files.output), output_jsonl_sha256=_sha(output),
            spend_ledger_path=str(files.ledger), started_at_utc=started.isoformat(),
            finished_at_utc=self._now().isoformat(), stratum_counts=dict(counts),
        )
        files.replace(files.manifest, _line(receipt.to_dict()))
        return receipt


def run_zerocot_synthesis(
    spec: ZeroCotDatasetSpec, output_dir: str | Path, *, max_budget_usd: float,
    allowed_write_roots: Sequence[str | Path], dry_run: bool = False,
    transport_fn: Transport | None = None, forbidden_hashes: Iterable[str] = (),
    now_fn: Clock | None = None, known_eval_hashes: Iterable[str] = (),
) -> ZeroCotSynthReceipt:
    return ZeroCotSynthesizer(
        spec, output_dir, max_budget_usd=max_budget_usd, allowed_write_roots=allowed_write_roots,
        dry_run=dry_run, transport_fn=transport_fn, forbidden_hashes=forbidden_hashes,
        known_eval_hashes=known_eval_hashes, now_fn=now_fn,
    ).run()
