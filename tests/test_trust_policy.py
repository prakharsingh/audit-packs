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
    assert "operator-supplied" in decision.reason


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


def test_symlinked_workspace_ancestor_denied(tmp_path, monkeypatch):
    """C1 regression: workspace with a symlinked ancestor must not fail-open.

    When the workspace path itself contains a symlinked component (e.g. /tmp on
    macOS resolves to /private/tmp), files genuinely inside the workspace were
    previously classified as 'outside workspace → trusted' due to the
    realpath/abspath asymmetry.  Verify they are denied without the opt-in.
    """
    monkeypatch.delenv("AUDIT_ALLOW_REPO_CONFIG", raising=False)
    # Create a real dir and a symlink to it, simulating a symlinked workspace path.
    real_ws = tmp_path / "real_ws"
    real_ws.mkdir()
    link_ws = tmp_path / "linked_ws"
    link_ws.symlink_to(real_ws)  # link_ws → real_ws

    # ast-rules lives inside the workspace (accessed via the symlink path)
    ast_rules = link_ws / "ast-rules"
    ast_rules.mkdir()

    # Policy is constructed with the SYMLINKED path (as it would be from args.workspace)
    policy = TrustPolicy(str(link_ws))
    decision = policy.check("ast_rules", str(ast_rules))
    assert decision.allowed is False, (
        "ast-rules inside a symlinked workspace must be denied without opt-in; "
        f"got: allowed={decision.allowed!r}, reason={decision.reason!r}"
    )


def test_narrowed_workspace_model_config_denied(tmp_path, monkeypatch):
    """C2 regression: model-config inside the repo root is denied even when
    workspace is narrowed to a subdirectory.

    Before the fix, audit-models.yaml at the repo root with --workspace pointing
    to a subdir was classified 'outside workspace → trusted' without opt-in.
    """
    monkeypatch.delenv("AUDIT_ALLOW_REPO_CONFIG", raising=False)
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    workspace = repo_root / "services" / "api"
    workspace.mkdir(parents=True)
    model_cfg = repo_root / "audit-models.yaml"
    model_cfg.write_text("models: {}")

    # Simulate main(): TrustPolicy(workspace, repo_root=cwd)
    policy = TrustPolicy(str(workspace), repo_root=str(repo_root))
    decision = policy.check("model_config", str(model_cfg))
    assert decision.allowed is False, (
        "audit-models.yaml inside the repo root must require opt-in even when "
        f"workspace is narrowed; got: allowed={decision.allowed!r}, reason={decision.reason!r}"
    )


def test_action_package_reexports_core():
    # Back-compat: existing imports keep working.
    from audit_packs_action.trust import (
        repo_config_allowed,
        is_under,
        is_workspace_entry,
    )

    assert all(callable(f) for f in [repo_config_allowed, is_under, is_workspace_entry])
