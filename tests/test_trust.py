import os
from audit_packs_action.trust import repo_config_allowed, is_under, is_workspace_entry


def test_gate_defaults_off(monkeypatch):
    monkeypatch.delenv("AUDIT_ALLOW_REPO_CONFIG", raising=False)
    assert repo_config_allowed() is False


def test_gate_truthy(monkeypatch):
    for v in ("1", "true", "TRUE", "yes", "on"):
        monkeypatch.setenv("AUDIT_ALLOW_REPO_CONFIG", v)
        assert repo_config_allowed() is True


def test_gate_falsy(monkeypatch):
    for v in ("0", "false", "no", "", "off"):
        monkeypatch.setenv("AUDIT_ALLOW_REPO_CONFIG", v)
        assert repo_config_allowed() is False


def test_is_under(tmp_path):
    root = str(tmp_path)
    assert is_under(os.path.join(root, "a", "b"), root) is True
    assert is_under("/etc/passwd", root) is False
    assert is_under(os.path.join(root, "..", "escape"), root) is False


def test_is_workspace_entry_regular_path(tmp_path):
    ws = str(tmp_path)
    os.makedirs(os.path.join(ws, "rules"))
    assert is_workspace_entry(os.path.join(ws, "rules"), ws) is True
    assert is_workspace_entry("/etc/passwd", ws) is False


def test_is_workspace_entry_symlink_escaping_workspace(tmp_path):
    """A symlink INSIDE the workspace that points OUTSIDE must be treated as workspace-supplied."""
    ws = tmp_path / "workspace"
    outside = tmp_path / "outside"
    ws.mkdir()
    outside.mkdir()
    link = ws / "escaped-rules"
    link.symlink_to(outside)

    # is_under sees realpath → outside → False (would classify as trusted)
    assert is_under(str(link), str(ws)) is False  # realpath escapes workspace
    # is_workspace_entry sees pre-realpath location → inside workspace → True (correctly untrusted)
    assert is_workspace_entry(str(link), str(ws)) is True
