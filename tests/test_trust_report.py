from audit_packs_core.trust import TrustDecision
from audit_packs_action.report import render_trust_section


def test_render_trust_section_lists_all_decisions():
    decisions = [
        TrustDecision(
            "ast_rules",
            "/ws/ast-rules",
            False,
            "workspace-internal and AUDIT_ALLOW_REPO_CONFIG not set — pass --allow-repo-config to enable",
        ),
        TrustDecision(
            "model_config",
            "/ws/audit-models.yaml",
            True,
            "workspace-internal, AUDIT_ALLOW_REPO_CONFIG opt-in set",
        ),
    ]
    out = render_trust_section(decisions)
    assert "### Trust decisions" in out
    assert "❌" in out and "✅" in out
    assert "/ws/ast-rules" in out
    assert "--allow-repo-config" in out


def test_render_trust_section_empty():
    assert render_trust_section([]) == ""
