from audit_packs_core.trust import TrustPolicy, TrustDecision


def test_workspace_path_denied_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv("AUDIT_ALLOW_REPO_CONFIG", raising=False)
    rules = tmp_path / "ast-rules"
    rules.mkdir()
    policy = TrustPolicy(str(tmp_path))
    decision = policy.check("ast_rules", str(rules))
    assert decision.allowed is False
    assert "AUDIT_ALLOW_REPO_CONFIG" in decision.reason


def test_workspace_path_allowed_with_optin(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_ALLOW_REPO_CONFIG", "true")
    rules = tmp_path / "ast-rules"
    rules.mkdir()
    policy = TrustPolicy(str(tmp_path))
    assert policy.check("ast_rules", str(rules)).allowed is True


def test_external_path_always_allowed(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    external = tmp_path / "elsewhere"
    external.mkdir()
    policy = TrustPolicy(str(workspace))
    decision = policy.check("scanner_plugins", str(external))
    assert decision.allowed is True
    assert "outside workspace" in decision.reason


def test_symlink_into_workspace_is_still_workspace_entry(tmp_path, monkeypatch):
    # A repo-supplied symlink pointing outside the workspace must stay untrusted.
    monkeypatch.delenv("AUDIT_ALLOW_REPO_CONFIG", raising=False)
    workspace = tmp_path / "ws"
    workspace.mkdir()
    target = tmp_path / "evil"
    target.mkdir()
    link = workspace / "ast-rules"
    link.symlink_to(target)
    policy = TrustPolicy(str(workspace))
    assert policy.check("ast_rules", str(link)).allowed is False


def test_unknown_surface_fails_closed(tmp_path):
    policy = TrustPolicy(str(tmp_path))
    decision = policy.check("nonsense_surface", str(tmp_path / "x"))
    assert decision.allowed is False
    assert "unknown surface" in decision.reason


def test_all_decisions_recorded(tmp_path, monkeypatch):
    monkeypatch.delenv("AUDIT_ALLOW_REPO_CONFIG", raising=False)
    inside = tmp_path / "scanners"
    inside.mkdir()
    policy = TrustPolicy(str(tmp_path))
    policy.check("scanner_plugins", str(inside))
    policy.check("model_config", str(tmp_path / "audit-models.yaml"))
    assert len(policy.decisions) == 2
    assert all(isinstance(d, TrustDecision) for d in policy.decisions)


def test_action_package_reexports_core():
    # Back-compat: existing imports keep working.
    from audit_packs_action.trust import (
        repo_config_allowed,
        is_under,
        is_workspace_entry,
    )

    assert all(callable(f) for f in [repo_config_allowed, is_under, is_workspace_entry])
