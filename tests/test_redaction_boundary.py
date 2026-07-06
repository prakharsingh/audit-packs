import pathlib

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

PACKS = str(pathlib.Path(__file__).parent.parent / "packs")


def _scored(
    engine: str, evidence: str, message: str = "m", rationale: str = ""
) -> ScoredFinding:
    f = Finding(
        check_id="c1",
        engine=engine,
        file="a.py",
        line=3,
        severity="high",
        message=message,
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
        rationale=rationale,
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
    # build_summary_comment must render evidence verbatim (already redacted
    # upstream) — the sink never sees or re-masks the raw secret.
    from audit_packs_action.report import build_summary_comment
    from audit_packs_ai.confidence import DEFAULT_WEIGHTS

    scored = redact_scored_findings(
        [_scored("semgrep", 'key = "AKIAIOSFODNN7EXAMPLE"')]
    )
    summary = build_summary_comment(scored, threshold=0.70, weights=DEFAULT_WEIGHTS)
    assert "AKIAIOSFODNN7EXAMPLE" not in summary
    assert "fingerprint" in summary


def test_boundary_redacts_message_containing_secret():
    """C3: finding.message is also redacted — scanners echo secrets in message."""
    secret = "AKIAIOSFODNN7EXAMPLE"
    scored = [_scored("semgrep", evidence="clean", message=f"Hardcoded key {secret}")]
    out = redact_scored_findings(scored)
    msg = out[0].result.control_finding.finding.message
    assert secret not in msg, f"Secret leaked through message field: {msg!r}"


def test_boundary_redacts_rationale_containing_secret():
    """C3: result.rationale is redacted — the LLM generates it from raw evidence."""
    secret = "AKIAIOSFODNN7EXAMPLE"
    scored = [
        _scored(
            "semgrep",
            evidence="clean",
            rationale=f"The AWS key {secret} is hardcoded at line 5",
        )
    ]
    out = redact_scored_findings(scored)
    rationale = out[0].result.rationale
    assert secret not in rationale, (
        f"Secret leaked through rationale field: {rationale!r}"
    )


def test_compute_coverage_redacts_findings_evidence():
    """Critical regression test: ControlStatus.findings must contain redacted
    Finding objects so OSCAL and other sinks that read cf.finding.evidence
    never receive raw secrets — even on the adjudication-OFF path."""
    from audit_packs_mapping.coverage import compute_coverage

    raw_secret = "AKIAIOSFODNN7EXAMPLE"
    f = Finding(
        check_id="CKV_AWS_19",
        engine="semgrep",
        file="main.tf",
        line=5,
        severity="high",
        message="hardcoded credential",
        evidence=raw_secret,
    )
    cf = ControlFinding(f, "nist-800-53", "SC-13", "Cryptographic Protection")
    statuses = compute_coverage([cf], PACKS, ["nist-800-53"])
    sc13 = next(s for s in statuses if s.control_id == "SC-13")

    # The OSCAL sink reads cf.finding.evidence from cs.findings — it must be
    # redacted, not the raw AWS key.
    for cs_finding in sc13.findings:
        assert raw_secret not in cs_finding.finding.evidence, (
            "Raw secret leaked into ControlStatus.findings — OSCAL would emit it"
        )
    # The parallel evidence tuple must also be clean (belt-and-suspenders).
    for ev in sc13.evidence:
        assert raw_secret not in ev
