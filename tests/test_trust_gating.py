"""Tests for repo-config trust gating of AST rules and scanner plugin dirs."""

import os


def test_ast_rules_inside_workspace_blocked_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv("AUDIT_ALLOW_REPO_CONFIG", raising=False)
    ws = str(tmp_path)
    os.makedirs(os.path.join(ws, "ast-rules"))
    from audit_packs_action.cli import _resolve_ast_rules_dir

    resolved = _resolve_ast_rules_dir("ast-rules", ws)
    assert resolved is None  # blocked: repo-supplied rules under untrusted workspace


def test_ast_rules_allowed_with_optin(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_ALLOW_REPO_CONFIG", "true")
    ws = str(tmp_path)
    rules = os.path.join(ws, "ast-rules")
    os.makedirs(rules)
    from audit_packs_action.cli import _resolve_ast_rules_dir

    assert _resolve_ast_rules_dir("ast-rules", ws) == rules


def test_ast_rules_outside_workspace_always_allowed(tmp_path):
    ws = str(tmp_path / "ws")
    trusted = str(tmp_path / "trusted-rules")
    os.makedirs(ws)
    os.makedirs(trusted)
    from audit_packs_action.cli import _resolve_ast_rules_dir

    # absolute path outside the scanned workspace is operator-supplied → always trusted
    assert _resolve_ast_rules_dir(trusted, ws) == trusted


def test_ast_rules_nonexistent_dir_returns_none(tmp_path):
    """A rules dir that doesn't exist on disk is silently skipped."""
    from audit_packs_action.cli import _resolve_ast_rules_dir

    assert _resolve_ast_rules_dir("does-not-exist", str(tmp_path)) is None


def test_workspace_scanners_blocked_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv("AUDIT_ALLOW_REPO_CONFIG", raising=False)
    ws = str(tmp_path)
    os.makedirs(os.path.join(ws, "scanners"))
    from audit_packs_action.cli import _resolve_scanners_dir

    assert _resolve_scanners_dir(None, ws) is None


def test_workspace_scanners_allowed_with_optin(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_ALLOW_REPO_CONFIG", "true")
    ws = str(tmp_path)
    d = os.path.join(ws, "scanners")
    os.makedirs(d)
    from audit_packs_action.cli import _resolve_scanners_dir

    assert _resolve_scanners_dir(None, ws) == d


def test_explicit_scanners_dir_outside_workspace_allowed(tmp_path):
    ws = str(tmp_path / "ws")
    external = str(tmp_path / "external-scanners")
    os.makedirs(ws)
    os.makedirs(external)
    from audit_packs_action.cli import _resolve_scanners_dir

    assert _resolve_scanners_dir(external, ws) == external
