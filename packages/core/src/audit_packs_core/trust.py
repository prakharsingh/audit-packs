"""Trust gate for repo-supplied executable content.

The scanned workspace is untrusted. AST rules, declarative scanner plugins, and
audit-models.yaml can all cause code execution or credential selection, so they
are only honored when the operator explicitly opts in via AUDIT_ALLOW_REPO_CONFIG.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

_TRUTHY = {"1", "true", "yes", "on"}


def repo_config_allowed() -> bool:
    """Return True only when the operator has explicitly opted in to repo-supplied config."""
    return os.environ.get("AUDIT_ALLOW_REPO_CONFIG", "").strip().lower() in _TRUTHY


def is_under(path: str, root: str) -> bool:
    """Return True iff resolved ``path`` is inside (or equal to) resolved ``root``.

    Security note: uses realpath so symlinks are resolved. A symlink inside the
    workspace that points OUTSIDE it resolves to an external path — callers must
    treat such entries as untrusted (repo-supplied) regardless of their resolved
    location. Use ``is_workspace_entry`` to detect this case.
    """
    root_abs = os.path.realpath(root)
    path_abs = os.path.realpath(path)
    return path_abs == root_abs or path_abs.startswith(root_abs + os.sep)


def is_workspace_entry(path: str, workspace: str) -> bool:
    """Return True if ``path`` (before symlink resolution) is inside ``workspace``.

    Unlike ``is_under``, this checks the PRE-realpath location. A repo-supplied
    symlink that points outside the workspace is still a workspace entry (its
    source is inside the repo) and must be treated as untrusted.

    Security note: both operands are normalised with ``abspath`` (no symlink
    resolution) so that a workspace path with a symlinked ancestor (e.g. macOS
    ``/tmp`` → ``/private/tmp``) still correctly classifies its own children as
    workspace entries. See ``is_under`` for the resolved-symlink variant.
    """
    ws_abs = os.path.abspath(workspace)
    pre_abs = os.path.abspath(path)
    return pre_abs == ws_abs or pre_abs.startswith(ws_abs + os.sep)


SURFACES = frozenset({"ast_rules", "scanner_plugins", "model_config"})


@dataclass(frozen=True)
class TrustDecision:
    surface: str
    path: str
    allowed: bool
    reason: str


@dataclass
class TrustPolicy:
    """Single authority for repo-config trust decisions. Records every check.

    ``workspace`` is the compliance scope (may be a monorepo subdirectory).
    ``repo_root`` is the broader repository checkout root; defaults to
    ``workspace``.  Any file inside ``repo_root`` is considered repo-supplied
    and therefore untrusted — the opt-in flag is required even when the file
    sits outside the narrowed ``workspace``.  Files outside ``repo_root`` (e.g.
    an absolute path the operator installed on their machine) are trusted
    without the opt-in.
    """

    workspace: str
    repo_root: str | None = None
    decisions: list[TrustDecision] = field(default_factory=list)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "_root_abs",
            os.path.abspath(self.repo_root)
            if self.repo_root is not None
            else os.path.abspath(self.workspace),
        )

    def _effective_root(self) -> str:
        return self._root_abs  # type: ignore[attr-defined]

    def check(self, surface: str, path: str) -> TrustDecision:
        if surface not in SURFACES:
            decision = TrustDecision(
                surface, path, False, f"unknown surface {surface!r} — fail closed"
            )
        elif not is_workspace_entry(path, self._effective_root()):
            decision = TrustDecision(
                surface, path, True, "outside repo root — operator-supplied"
            )
        elif repo_config_allowed():
            decision = TrustDecision(
                surface,
                path,
                True,
                "repo-supplied, AUDIT_ALLOW_REPO_CONFIG opt-in set",
            )
        else:
            decision = TrustDecision(
                surface,
                path,
                False,
                "repo-supplied and AUDIT_ALLOW_REPO_CONFIG not set — pass --allow-repo-config to enable",
            )
        self.decisions.append(decision)
        return decision
