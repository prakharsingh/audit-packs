from audit_packs_core.models import (
    AdjudicationResult,
    ControlFinding,
    Finding,
)
from audit_packs_ai.confidence import (
    ScoreComponents,
    ScoredFinding,
    redact_scored_findings,
)


def _scored(engine: str, evidence: str) -> ScoredFinding:
    f = Finding(
        check_id="c1",
        engine=engine,
        file="a.py",
        line=3,
        severity="high",
        message="m",
        evidence=evidence,
    )
    cf = ControlFinding(
        finding=f, framework="nist-800-53", control_id="SC-13", control_title="Crypto"
    )
    result = AdjudicationResult(
        control_finding=cf,
        detector_score=1.0,
        verifier_argument="",
        challenger_argument="",
        consensus_score=1.0,
        model_consensus=1.0,
        rationale="",
    )
    comps = ScoreComponents(1.0, 1.0, 1.0, 0.8, 0.8, 0.5)
    return ScoredFinding(
        result=result,
        components=comps,
        finding_score=0.9,
        surfaced=True,
        suppression_reason="",
    )


def test_boundary_redacts_evidence_in_place():
    scored = [_scored("semgrep", 'key = "AKIAIOSFODNN7EXAMPLE"')]
    out = redact_scored_findings(scored)
    ev = out[0].result.control_finding.finding.evidence
    assert "AKIAIOSFODNN7EXAMPLE" not in ev
    # everything else preserved
    assert out[0].finding_score == 0.9
    assert out[0].result.control_finding.control_id == "SC-13"


def test_boundary_fully_masks_gitleaks():
    scored = [_scored("gitleaks", "raw-secret-value")]
    out = redact_scored_findings(scored)
    assert "raw-secret-value" not in out[0].result.control_finding.finding.evidence


def test_sinks_receive_preredacted_text_and_do_not_mask_again():
    # build_comments must render evidence verbatim (already redacted upstream)
    from audit_packs_action.report import build_comments

    scored = redact_scored_findings(
        [_scored("semgrep", 'key = "AKIAIOSFODNN7EXAMPLE"')]
    )
    comments = build_comments(scored)
    assert "AKIAIOSFODNN7EXAMPLE" not in comments[0]["body"]
    assert "fingerprint" in comments[0]["body"]
