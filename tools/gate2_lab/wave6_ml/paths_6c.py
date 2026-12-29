"""Locate Wave 6C inputs without changing the checkout used for code and fixtures."""
from __future__ import annotations

import os
from pathlib import Path

WORKTREE_ROOT = Path(__file__).resolve().parents[3]


def check_not_blind_audit(path: Path) -> None:
    name = str(path).lower()
    if "ood_audit" in name or "ood-exam-v3" in name:
        raise RuntimeError(f"FORBIDDEN BLIND AUDIT PATH: {path}")


def data_root(override: str | None) -> Path:
    """The input root contains .broxy/. Never resolve it relative to the caller's cwd."""
    root = WORKTREE_ROOT if override is None else Path(override)
    if not root.is_absolute():
        raise ValueError("BROXY_DATA_ROOT must be an absolute directory")
    check_not_blind_audit(root)
    return root


BROXY_DATA_ROOT = data_root(os.environ.get("BROXY_DATA_ROOT"))
