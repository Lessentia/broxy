"""Zero-Trace privacy, secret, reasoning_content, and filesystem containment guard.

Pure boundary logic (no writes, no network, no assert statements). Enforces:
1. Filesystem-level path containment & denylist BEFORE opening files (hard barrier
   against `.broxy/ood-exam-v3/`, `ood_audit*`, live Broxy config, Bitwarden, gcloud, SSH).
2. Content-level Zero-Trace scanner blocking real-looking PII (checksum-validated INN/SNILS,
   passport numbers, phone numbers, email addresses), API keys/tokens, PEM private keys,
   Colab proxy tokens, and `"reasoning_content"` keys across DB writes, uploads, and HTTP responses.
3. Approved SHA-256 input manifest verification for upload bundles.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from model_factory.domain.types import PrivacyViolationError


FORBIDDEN_PATH_TOKENS: tuple[str, ...] = (
    "ood-exam-v3",
    "ood_exam_v3",
    "exam_ledger",
    "ood_audit",
    "gate2-candidate",
    ".config/broxy",
    ".config/bitwarden",
    ".config/gcloud",
    ".ssh",
    ".gnupg",
    "application_default_credentials.json",
    "colab-sessions.json",
    "sessions.json",
)

FORBIDDEN_WRITE_PREFIXES: tuple[str, ...] = (
    "crates",
    "tools/gate2_lab",
    "tools/bench_v2",
    "docs/engineering/knowledge/model-experiments-ledger.md",
    ".broxy/wave6-ml",
    ".broxy/gate2-candidate",
    ".broxy/ood-exam-v3",
)

_REASONING_KEY_RE = re.compile(
    r"""(?:["']reasoning_content["']\s*:|\breasoning_content\s*=)""",
    re.IGNORECASE,
)
_PEM_MARKER_RE = re.compile(r"-{5}BEGIN [A-Z0-9 ]*PRIVATE KEY-{5}")
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pem_private_key", _PEM_MARKER_RE),
    ("openai_or_deepseek_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}", re.IGNORECASE)),
    ("colab_proxy_token", re.compile(r'"proxy_token"\s*:\s*"[^"]{8,}"', re.IGNORECASE)),
    ("url_embedded_creds", re.compile(r"https?://[^/\s:@]+:[^/\s@]+@[^\s]+", re.IGNORECASE)),
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{2,}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_UUID_OR_SHA256_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?![A-Za-z0-9])"
)
_RU_PHONE_RE = re.compile(
    r"(?:(?<!\d)\+7|(?<![A-Za-z0-9])8)[\s\u00A0(-]{0,3}\d{3}[\s\u00A0)-]{0,3}\d{3}[\s\u00A0-]{0,2}\d{2}[\s\u00A0-]{0,2}\d{2}(?![A-Za-z0-9])"
)
_SNILS_RE = re.compile(
    r"(?<![A-Za-z0-9])(\d{3})[-\s\u00A0](\d{3})[-\s\u00A0](\d{3})[\s\u00A0-](\d{2})(?![A-Za-z0-9])"
)
_PASSPORT_RE = re.compile(
    r"(?:паспорт|серия|серии)\s*(?:рф)?\s*[:№#]?\s*\d{2}\s*\d{2}\s*(?:№\s*)?\d{6}\b",
    re.IGNORECASE,
)
_INN_LABELED_RE = re.compile(r"\b(?:инн|inn)\s*[:№#]?\s*(\d{10}|\d{12})\b", re.IGNORECASE)

_SAFE_SYNTHETIC_DOMAINS: tuple[str, ...] = (
    "@example.com",
    "@example.org",
    "@example.net",
    "@synth.invalid",
    "@local.test",
)


@dataclass(frozen=True)
class PrivacyFinding:
    code: str
    location: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "location": self.location, "detail": self.detail}


def is_valid_ru_inn(digits: str) -> bool:
    """Validate 10-digit or 12-digit Russian INN control digits."""
    if not digits.isdigit():
        return False
    nums = [int(ch) for ch in digits]
    if len(nums) == 10:
        weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
        ctrl = sum(w * n for w, n in zip(weights, nums[:9])) % 11 % 10
        return ctrl == nums[9]
    if len(nums) == 12:
        w11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        w12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        c11 = sum(w * n for w, n in zip(w11, nums[:10])) % 11 % 10
        c12 = sum(w * n for w, n in zip(w12, nums[:11])) % 11 % 10
        return c11 == nums[10] and c12 == nums[11]
    return False


def is_valid_ru_snils(d1: str, d2: str, d3: str, check: str) -> bool:
    """Validate Russian SNILS control number."""
    body = d1 + d2 + d3
    if not (body.isdigit() and check.isdigit() and len(body) == 9 and len(check) == 2):
        return False
    if int(body) <= 1001998:
        return False
    total = sum(int(ch) * (9 - idx) for idx, ch in enumerate(body))
    if total < 100:
        expected = total
    elif total in (100, 101):
        expected = 0
    else:
        expected = total % 101
        if expected == 100:
            expected = 0
    return expected == int(check)


def is_forbidden_path(path: str | Path) -> bool:
    """Check both lexical and resolved path segments against the hard denylist."""
    candidates = [str(path)]
    try:
        candidates.append(str(Path(path).resolve(strict=False)))
    except OSError:
        return True
    for raw in candidates:
        normalized = raw.replace("\\", "/").lower()
        for token in FORBIDDEN_PATH_TOKENS:
            if token in normalized:
                return True
    return False


def assert_path_allowed_for_read(
    path: str | Path,
    allowed_roots: Sequence[str | Path],
) -> Path:
    """Enforce filesystem containment and hard denylist BEFORE opening a file for reading."""
    raw_path = Path(path)
    if is_forbidden_path(raw_path):
        raise PrivacyViolationError("Access to protected blind-exam or credential path is forbidden")
    if raw_path.is_symlink():
        raise PrivacyViolationError("Symlink read rejected by containment policy")
    try:
        resolved = raw_path.resolve(strict=False)
    except OSError as exc:
        raise PrivacyViolationError("Unable to resolve path safely") from exc
    if is_forbidden_path(resolved):
        raise PrivacyViolationError("Resolved path hits protected denylist")
    for root in allowed_roots:
        try:
            root_resolved = Path(root).resolve(strict=False)
        except OSError:
            continue
        if resolved == root_resolved or resolved.is_relative_to(root_resolved):
            return resolved
    raise PrivacyViolationError("Path lies outside approved read-only containment roots")


def assert_path_allowed_for_write(
    path: str | Path,
    allowed_write_roots: Sequence[str | Path],
    *,
    repo_root: str | Path | None = None,
) -> Path:
    """Enforce strict write zone containment before creating or modifying any file."""
    raw_path = Path(path)
    if is_forbidden_path(raw_path):
        raise PrivacyViolationError("Write to forbidden protected path rejected")
    if raw_path.is_symlink():
        raise PrivacyViolationError("Write through symlink rejected")
    resolved = raw_path.resolve(strict=False)
    if is_forbidden_path(resolved):
        raise PrivacyViolationError("Resolved write path hits protected denylist")
    if repo_root is not None:
        repo_res = Path(repo_root).resolve(strict=False)
        if resolved.is_relative_to(repo_res):
            rel = resolved.relative_to(repo_res).as_posix().lower()
            for prefix in FORBIDDEN_WRITE_PREFIXES:
                if rel == prefix or rel.startswith(prefix + "/"):
                    raise PrivacyViolationError(f"Write outside exclusive zone rejected: {prefix}")
    for root in allowed_write_roots:
        root_res = Path(root).resolve(strict=False)
        if resolved == root_res or resolved.is_relative_to(root_res):
            return resolved
    raise PrivacyViolationError("Write target lies outside approved writable roots")


def scan_text(text: str, *, location: str = "text") -> tuple[PrivacyFinding, ...]:
    """Scan text for Zero-Trace violations (secrets, reasoning_content, real-looking PII)."""
    findings: list[PrivacyFinding] = []
    if _REASONING_KEY_RE.search(text):
        findings.append(
            PrivacyFinding(
                code="reasoning_content_detected",
                location=location,
                detail="Found prohibited reasoning_content marker",
            )
        )
    for code, pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            findings.append(
                PrivacyFinding(
                    code=code,
                    location=location,
                    detail="Matched secret or credential pattern",
                )
            )
    for match in _EMAIL_RE.finditer(text):
        email = match.group(0).lower()
        if not any(email.endswith(dom) for dom in _SAFE_SYNTHETIC_DOMAINS):
            findings.append(
                PrivacyFinding(
                    code="real_email_pattern",
                    location=location,
                    detail="Detected non-synthetic email address",
                )
            )
            break
    text_without_hex_ids = _UUID_OR_SHA256_RE.sub(" <hex_id> ", text)
    if _RU_PHONE_RE.search(text_without_hex_ids):
        findings.append(
            PrivacyFinding(
                code="ru_phone_pattern",
                location=location,
                detail="Detected Russian phone number pattern",
            )
        )
    for match in _SNILS_RE.finditer(text_without_hex_ids):
        if is_valid_ru_snils(match.group(1), match.group(2), match.group(3), match.group(4)):
            findings.append(
                PrivacyFinding(
                    code="valid_snils_pattern",
                    location=location,
                    detail="Detected checksum-valid SNILS number",
                )
            )
            break
    if _PASSPORT_RE.search(text):
        findings.append(
            PrivacyFinding(
                code="ru_passport_pattern",
                location=location,
                detail="Detected Russian passport series/number pattern",
            )
        )
    for match in _INN_LABELED_RE.finditer(text):
        if is_valid_ru_inn(match.group(1)):
            findings.append(
                PrivacyFinding(
                    code="valid_inn_pattern",
                    location=location,
                    detail="Detected checksum-valid labeled INN",
                )
            )
            break
    return tuple(findings)


def scan_payload(payload: Any, *, location: str = "root") -> tuple[PrivacyFinding, ...]:
    """Recursively scan JSON-like payloads (keys and string values) for Zero-Trace violations."""
    findings: list[PrivacyFinding] = []

    def _walk(node: Any, path: str) -> None:
        if isinstance(node, str):
            findings.extend(scan_text(node, location=path))
        elif isinstance(node, Mapping):
            for key, value in node.items():
                key_str = str(key)
                if key_str.lower() == "reasoning_content" or key_str.lower() == "proxy_token":
                    findings.append(
                        PrivacyFinding(
                            code="prohibited_field_name",
                            location=f"{path}.{key_str}",
                            detail=f"Prohibited field name: {key_str}",
                        )
                    )
                findings.extend(scan_text(key_str, location=f"{path}.<key>"))
                _walk(value, f"{path}.{key_str}")
        elif isinstance(node, (list, tuple)):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")

    _walk(payload, location)
    return tuple(findings)


def assert_clean_text(text: str, *, location: str = "text") -> None:
    findings = scan_text(text, location=location)
    if findings:
        codes = ", ".join(sorted({f.code for f in findings}))
        raise PrivacyViolationError(f"Zero-Trace violation at {location}: {codes}")


def assert_clean_payload(payload: Any, *, location: str = "payload") -> None:
    findings = scan_payload(payload, location=location)
    if findings:
        codes = ", ".join(sorted({f.code for f in findings}))
        raise PrivacyViolationError(f"Zero-Trace payload violation at {location}: {codes}")


def verify_approved_bundle_manifest(
    bundle_dir: str | Path,
    manifest_entries: Mapping[str, str],
    allowed_roots: Sequence[str | Path],
    *,
    max_text_scan_bytes: int = 2_097_152,
) -> dict[str, str]:
    """Verify every staged upload file is inside allowed roots, matches approved SHA-256, and passes Zero-Trace scan.

    Returns a verified map of relative_path -> sha256 hex digest.
    """
    bundle_root = assert_path_allowed_for_read(bundle_dir, allowed_roots)
    if not bundle_root.is_dir():
        raise PrivacyViolationError("Bundle directory does not exist")
    if not manifest_entries:
        raise PrivacyViolationError("Upload bundle requires a non-empty approved SHA-256 manifest")

    verified: dict[str, str] = {}
    for rel_name, expected_sha in sorted(manifest_entries.items()):
        if not isinstance(rel_name, str) or not rel_name or rel_name.startswith("/") or ".." in Path(rel_name).parts:
            raise PrivacyViolationError(f"Invalid manifest relative path: {rel_name!r}")
        if not isinstance(expected_sha, str) or len(expected_sha) != 64:
            raise PrivacyViolationError(f"Invalid SHA-256 digest for {rel_name!r}")
        target = bundle_root / rel_name
        resolved = assert_path_allowed_for_read(target, [bundle_root])
        if not resolved.is_file():
            raise PrivacyViolationError(f"Manifest file missing or not regular file: {rel_name}")
        raw_bytes = resolved.read_bytes()
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        if actual_sha != expected_sha.lower():
            raise PrivacyViolationError(f"Manifest SHA-256 mismatch for {rel_name}")
        if len(raw_bytes) <= max_text_scan_bytes:
            try:
                decoded = raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                decoded = None
            if decoded is not None:
                assert_clean_text(decoded, location=f"bundle:{rel_name}")
        verified[rel_name] = actual_sha
    return verified


def fsync_directory(dir_path: str | Path) -> None:
    """Fsync a parent directory after atomic rename for XFS/ext4 crash consistency."""
    fd = os.open(str(dir_path), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
