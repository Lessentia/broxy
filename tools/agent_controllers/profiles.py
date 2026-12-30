"""Pure, fail-closed block renderer for Broxy Vint agent controller profiles.

Inserts or upgrades one static snippet from a sibling Markdown file (`agents.md` or
`skill.md`) between existing `<!-- broxy-vint:begin -->` and
`<!-- broxy-vint:end -->` markers while preserving all other rules inside
the block and every byte outside the block.

No file writes, no subprocess execution, no $HOME traversal, and no input data
in raised error messages.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
import re


BEGIN_MARKER: bytes = b"<!-- broxy-vint:begin -->"
END_MARKER: bytes = b"<!-- broxy-vint:end -->"
SUPPORTED_KINDS: tuple[str, str] = ("agents", "skill")

_SNIPPET_FILES: dict[str, str] = {
    "agents": "agents.md",
    "skill": "skill.md",
}
_PACKAGE_DIR: Path = Path(__file__).resolve().parent

# Exact bodies from d5574803e206. Never normalize, translate or match by prefix.
_PREVIOUS_SNIPPETS = {
    "agents": '- Используй `feedback` без `act`. Если цель известна и контроллер сам её не передаёт, ставь `~/.local/bin/broxy-vint act EVENT` перед аргументами. Выбирай `start` для нового действия, `check` для плановой проверки, `read[:REASON]` для дочитывания, `repeat[:REASON]` для повтора. Примеры `act check -- git status --short` и `act read:missing_detail log slice "<ref>" 1..20`. Причина необязательна, коды `missing_detail|capture_gap|reference_unavailable|filter_failure|child_failure|wrong_request|changed_input|planned|other|unknown`. Иначе используй обычный вызов. Не угадывай цель по команде или коду выхода. При включённом сборе (по умолчанию) без автоучёта шага только его владелец один раз после проверки итога вызывает `broxy-vint feedback step --case CODE`. Выбери `first_pass` при успехе с плановыми проверками, `recovered` при успехе после исправления, вынужденного повтора или дочитывания, `unresolved` для нерешённого, `abandoned` для прерванного, `unknown` при неполных данных. При потере подтверждения не повторяй.'.encode("utf-8"),
    "skill": 'Use `feedback` without `act`. If you know the intent and no controller supplies it, use `~/.local/bin/broxy-vint act EVENT` before arguments. Choose `start` for new work, `check` for planned verification, `read[:REASON]` for more detail or `repeat[:REASON]` for a retry. Examples include `act check -- git status --short` and `act read:missing_detail log slice "<ref>" 1..20`. Omit the reason or choose `missing_detail|capture_gap|reference_unavailable|filter_failure|child_failure|wrong_request|changed_input|planned|other|unknown`. Otherwise use the normal call. Never guess from command or exit code. When collection is enabled (default) and no adapter closes the step, only its owner submits `broxy-vint feedback step --case CODE` once after assessing the result. Use `first_pass` for success including planned checks, `recovered` for success after a fix, forced retry or forced reread, `unresolved` for unsolved work, `abandoned` for stopped work or `unknown` for incomplete history. Never resend after a lost acknowledgement.'.encode("utf-8"),
}

_MALFORMED_MARKER_LINE_PATTERNS: tuple[re.Pattern[bytes], ...] = (
    re.compile(rb"<!--[^\n]*broxy-vint\s*:", re.IGNORECASE),
    re.compile(rb"broxy-vint\s*:\s*(?:begin|end)(?=$|[^a-z0-9_-])", re.IGNORECASE),
)
_ANY_MARKER_COMMENT_RE: re.Pattern[bytes] = re.compile(
    rb"<!--\s*broxy-vint\s*:",
    re.IGNORECASE,
)

_CONFLICT_LINE_PATTERNS: tuple[re.Pattern[bytes], ...] = (
    re.compile(
        rb"(?:^|[^a-z0-9_-])broxy(?:-vint)?\s+act(?=$|[^a-z0-9_-])",
        re.IGNORECASE,
    ),
    re.compile(
        rb"(?:^|[^a-z0-9_-])act\s+(?:event|start|check|read(?::|\[:)|repeat(?::|\[:))",
        re.IGNORECASE,
    ),
    re.compile(
        rb"(?:^|[^a-z0-9_-])feedback\s+step(?=$|[^a-z0-9_-])",
        re.IGNORECASE,
    ),
    re.compile(
        rb"(?:^|[^a-z0-9_-])feedback\s+--case(?:=|\s+)[a-z_]+\s+step(?=$|[^a-z0-9_-])",
        re.IGNORECASE,
    ),
    re.compile(
        rb"--case(?:=|\s+)(?:first_pass|recovered|unresolved|abandoned)(?=$|[^a-z0-9_-])",
        re.IGNORECASE,
    ),
    re.compile(
        rb"\bBROXY_EFFICIENCY_(?:ACTION|PURPOSE|REASON|SWITCH)\b",
        re.IGNORECASE,
    ),
    re.compile(
        rb"(?:^|[^a-z0-9_-])(?:read|repeat)(?:\[:reason\]|:(?:missing_detail|capture_gap|"
        rb"reference_unavailable|filter_failure|child_failure|wrong_request|"
        rb"changed_input|planned|other|unknown))(?=$|[^a-z0-9_-])",
        re.IGNORECASE,
    ),
    re.compile(rb"\bfirst_pass\|recovered\b", re.IGNORECASE),
    re.compile(rb"\bmissing_detail\|capture_gap\b", re.IGNORECASE),
)


class ProfileRenderError(ValueError):
    """Raised on invalid input, malformed markers, or conflicting block content."""


def _split_lines_strict(data: bytes) -> list[tuple[int, int, bytes, bytes]]:
    """Split raw bytes strictly on LF, returning (start, end, body, eol)."""
    lines: list[tuple[int, int, bytes, bytes]] = []
    pos = 0
    total = len(data)
    while pos < total:
        nl = data.find(b"\n", pos)
        if nl == -1:
            lines.append((pos, total, data[pos:total], b""))
            break
        end = nl + 1
        if nl > pos and data[nl - 1] == 0x0D:
            lines.append((pos, end, data[pos : nl - 1], b"\r\n"))
        else:
            lines.append((pos, end, data[pos:nl], b"\n"))
        pos = end
    return lines


@lru_cache(maxsize=len(_SNIPPET_FILES))
def _load_snippet(kind: str) -> bytes:
    """Read and validate the single-line static snippet for `kind`."""
    filename = _SNIPPET_FILES[kind]
    try:
        raw = (_PACKAGE_DIR / filename).read_bytes()
    except OSError:
        raise ProfileRenderError("invalid snippet template") from None
    if raw.endswith(b"\r\n"):
        body = raw[:-2]
    elif raw.endswith(b"\n"):
        body = raw[:-1]
    else:
        body = raw
    if not body or b"\n" in body or b"\r" in body:
        raise ProfileRenderError("invalid snippet template")
    if BEGIN_MARKER in body or END_MARKER in body:
        raise ProfileRenderError("invalid snippet template")
    try:
        body.decode("utf-8")
    except UnicodeDecodeError:
        raise ProfileRenderError("invalid snippet template") from None
    return body


def _locate_block(original: bytes) -> tuple[int, int, bytes]:
    """Return `(inner_start, inner_end, begin_eol)` or raise on any marker defect."""
    lines = _split_lines_strict(original)
    begin_indices: list[int] = []
    end_indices: list[int] = []

    for idx, (_start, _end, body, _eol) in enumerate(lines):
        if body == BEGIN_MARKER:
            begin_indices.append(idx)
            continue
        if body == END_MARKER:
            end_indices.append(idx)
            continue
        if BEGIN_MARKER in body or END_MARKER in body:
            raise ProfileRenderError("invalid or malformed broxy-vint markers")
        for pattern in _MALFORMED_MARKER_LINE_PATTERNS:
            if pattern.search(body) is not None:
                raise ProfileRenderError("invalid or malformed broxy-vint markers")

    total_marker_comments = len(_ANY_MARKER_COMMENT_RE.findall(original))
    if total_marker_comments != len(begin_indices) + len(end_indices):
        raise ProfileRenderError("invalid or malformed broxy-vint markers")

    if len(begin_indices) > 1 or len(end_indices) > 1:
        raise ProfileRenderError("duplicate broxy-vint markers")
    if len(begin_indices) == 0 or len(end_indices) == 0:
        raise ProfileRenderError("missing broxy-vint markers")

    begin_idx = begin_indices[0]
    end_idx = end_indices[0]
    if end_idx < begin_idx:
        raise ProfileRenderError("reversed broxy-vint markers")

    _begin_start, inner_start, _begin_body, begin_eol = lines[begin_idx]
    inner_end, _end_end, _end_body, _end_eol = lines[end_idx]
    if not begin_eol:
        raise ProfileRenderError("invalid or malformed broxy-vint markers")
    return inner_start, inner_end, begin_eol


def _line_has_conflict(line: bytes, other_snippet: bytes) -> bool:
    """Return True if a non-exact block line conflicts with the managed item."""
    if line == other_snippet:
        return True
    for pattern in _CONFLICT_LINE_PATTERNS:
        if pattern.search(line) is not None:
            return True
    return False


def render(original: bytes, kind: str) -> bytes:
    """Insert the `kind` snippet or replace its exact predecessor in place.

    Preserves the managed line ending and every other byte.
    Re-applying to already rendered bytes returns `original` unchanged.
    """
    if not isinstance(original, bytes):
        raise ProfileRenderError("original must be bytes")
    if type(kind) is not str or kind not in _SNIPPET_FILES:
        raise ProfileRenderError("kind must be 'agents' or 'skill'")

    expected_snippet = _load_snippet(kind)
    other_kind = "skill" if kind == "agents" else "agents"
    other_snippet = _load_snippet(other_kind)

    inner_start, inner_end, begin_eol = _locate_block(original)
    inner = original[inner_start:inner_end]
    managed: tuple[int, bytes] | None = None
    for start, _end, line, _eol in _split_lines_strict(inner):
        if line in (expected_snippet, _PREVIOUS_SNIPPETS[kind]):
            if managed is not None:
                raise ProfileRenderError("duplicate broxy-vint fragment inside block")
            managed = (inner_start + start, line)
        elif line == _PREVIOUS_SNIPPETS[other_kind] or _line_has_conflict(line, other_snippet):
            raise ProfileRenderError("conflicting broxy-vint fragment inside block")

    if managed is None:
        return original[:inner_end] + expected_snippet + begin_eol + original[inner_end:]
    start, line = managed
    if line == expected_snippet:
        return original
    return original[:start] + expected_snippet + original[start + len(line):]


__all__ = [
    "BEGIN_MARKER",
    "END_MARKER",
    "SUPPORTED_KINDS",
    "ProfileRenderError",
    "render",
]
