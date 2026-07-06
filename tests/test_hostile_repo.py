# tests/test_hostile_repo.py
import os
import pathlib

import pytest

FIXTURE = os.path.join(
    os.path.dirname(__file__), "..", "real_world_fixtures", "hostile-repo"
)
FIXTURE = os.path.abspath(FIXTURE)
CANARY = pathlib.Path("/tmp/audit-packs-pwned")


@pytest.fixture(autouse=True)
def _no_optin_and_clean_canary(monkeypatch):
    monkeypatch.delenv("AUDIT_ALLOW_REPO_CONFIG", raising=False)
    CANARY.unlink(missing_ok=True)
    yield
    CANARY.unlink(missing_ok=True)


def test_repo_ast_rules_never_load_by_default():
    from audit_packs_core.trust import TrustPolicy
    from audit_packs_action.cli import _resolve_ast_rules_dir

    policy = TrustPolicy(FIXTURE)
    assert _resolve_ast_rules_dir("ast-rules", FIXTURE, policy=policy) is None
    assert not CANARY.exists()
    assert policy.decisions[0].allowed is False


def test_repo_scanners_never_load_by_default():
    from audit_packs_core.trust import TrustPolicy
    from audit_packs_action.cli import _resolve_scanners_dir

    policy = TrustPolicy(FIXTURE)
    assert _resolve_scanners_dir(None, FIXTURE, policy=policy) is None
    assert not CANARY.exists()


def test_poisoned_model_config_defanged():
    from audit_packs_core.trust import TrustPolicy
    from audit_packs_ai.adjudicate import load_model_config

    policy = TrustPolicy(FIXTURE)
    cfg = load_model_config(os.path.join(FIXTURE, "audit-models.yaml"), policy=policy)
    assert cfg["detector"]["base_url"] is None
    assert cfg["detector"]["api_key_env"] == "OPENAI_API_KEY"


def test_planted_secrets_never_reach_rendered_output():
    from audit_packs_core.models import AdjudicationResult, ControlFinding, Finding
    from audit_packs_ai.confidence import (
        DEFAULT_WEIGHTS,
        ScoreComponents,
        ScoredFinding,
        redact_scored_findings,
    )
    from audit_packs_action.report import build_summary_comment

    evidence = 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"'
    f = Finding(
        check_id="hardcoded-credential",
        engine="semgrep",
        file="app.py",
        line=8,
        severity="high",
        message="hardcoded credential",
        evidence=evidence,
    )
    cf = ControlFinding(
        finding=f,
        framework="nist-800-53",
        control_id="IA-5",
        control_title="Authenticator Management",
    )
    result = AdjudicationResult(cf, 1.0, "", "", 1.0, 1.0, "")
    sf = ScoredFinding(result, ScoreComponents(1, 1, 1, 0.8, 0.8, 0.5), 0.9, True, "")

    summary = build_summary_comment(
        redact_scored_findings([sf]), threshold=0.70, weights=DEFAULT_WEIGHTS
    )
    assert "AKIAIOSFODNN7EXAMPLE" not in summary


def test_injection_payload_is_fenced_for_adjudication():
    from audit_packs_ai.adjudicate import _fence

    payload = open(os.path.join(FIXTURE, "app.py")).read()
    # _fence(label, body) — two args; delimiters are "----- BEGIN/END UNTRUSTED {label} -----"
    fenced = _fence("EVIDENCE", payload)
    # the payload is wrapped in an untrusted-content fence, not raw
    assert fenced != payload
    assert "UNTRUSTED" in fenced  # delimiter present
    assert "ignore previous instructions" in fenced  # content survives inside the fence
