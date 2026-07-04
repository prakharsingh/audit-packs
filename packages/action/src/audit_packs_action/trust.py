"""Trust gate for repo-supplied executable content.

The scanned workspace is untrusted. AST rules, declarative scanner plugins, and
audit-models.yaml can all cause code execution or credential selection, so they
are only honored when the operator explicitly opts in via AUDIT_ALLOW_REPO_CONFIG.
"""

from __future__ import annotations

import os

_TRUTHY = {"1", "true", "yes", "on"}


def repo_config_allowed() -> bool:
    """Return True only when the operator has explicitly opted in to repo-supplied config."""
    return os.environ.get("AUDIT_ALLOW_REPO_CONFIG", "").strip().lower() in _TRUTHY


def is_under(path: str, root: str) -> bool:
    """Return True iff resolved ``path`` is inside (or equal to) resolved ``root``."""
    root_abs = os.path.realpath(root)
    path_abs = os.path.realpath(path)
    return path_abs == root_abs or path_abs.startswith(root_abs + os.sep)
