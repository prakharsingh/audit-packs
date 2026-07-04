import os
from audit_packs_action.trust import repo_config_allowed, is_under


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
