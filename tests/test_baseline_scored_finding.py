"""Tests for ScoredFinding baseline fields."""

from audit_packs_core.models import (
    AdjudicationResult,
    ControlFinding,
    Finding,
)
from audit_packs_ai.confidence import (
    ScoreComponents,
    ScoredFinding,
    apply_confidence_gate,
    DEFAULT_WEIGHTS,
)
from audit_packs_core.models import AdjudicationMode


def _create_scored_finding(
    baselined=None,
    baseline_reason=None,
):
    """Helper to create a ScoredFinding with optional baseline fields."""
    f = Finding(
        check_id="CKV_AWS_19",
        engine="checkov",
        file="main.tf",
        line=11,
        severity="high",
        message="S3 bucket encryption disabled",
        evidence="encrypted = false",
    )
    cf = ControlFinding(
        finding=f,
        framework="gdpr",
        control_id="Art-32-a",
        control_title="Pseudonymisation and Encryption",
    )
    result = AdjudicationResult(
        control_finding=cf,
        detector_score=0.87,
        verifier_argument="Data stored without encryption",
        challenger_argument="This could be a test bucket",
        consensus_score=0.87,
        model_consensus=0.87,
        rationale="Storing data at rest without encryption violates GDPR Art. 32(a).",
    )
    comps = ScoreComponents(
        rule_confidence=0.9,
        evidence_confidence=0.8,
        model_consensus=0.87,
        historical_precision=0.78,
        control_severity=0.8,
        flow_confidence=0.9,
    )

    # Build kwargs dict, only adding baseline fields if provided
    kwargs = {
        "result": result,
        "components": comps,
        "finding_score": 0.8,
        "surfaced": True,
        "suppression_reason": "",
    }
    if baselined is not None:
        kwargs["baselined"] = baselined
    if baseline_reason is not None:
        kwargs["baseline_reason"] = baseline_reason

    return ScoredFinding(**kwargs)


def test_scored_finding_defaults_baselined_false():
    """ScoredFinding constructed without new fields defaults to baselined=False, baseline_reason=''"""
    sf = _create_scored_finding()
    assert sf.baselined is False
    assert sf.baseline_reason == ""


def test_scored_finding_with_baseline_fields():
    """ScoredFinding with baselined=True and baseline_reason stores and exposes both fields correctly"""
    sf = _create_scored_finding(
        baselined=True,
        baseline_reason="matched fingerprint abc123",
    )
    assert sf.baselined is True
    assert sf.baseline_reason == "matched fingerprint abc123"


def test_scored_finding_partial_baseline_fields():
    """ScoredFinding can be created with just baselined without baseline_reason"""
    sf = _create_scored_finding(baselined=True)
    assert sf.baselined is True
    assert sf.baseline_reason == ""


def test_apply_confidence_gate_produces_baselined_false_default():
    """Existing construction of ScoredFinding in apply_confidence_gate produces baselined=False as default"""
    f = Finding(
        check_id="CKV_AWS_19",
        engine="checkov",
        file="main.tf",
        line=11,
        severity="high",
        message="S3 bucket encryption disabled",
        evidence="encrypted = false",
    )
    cf = ControlFinding(
        finding=f,
        framework="gdpr",
        control_id="Art-32-a",
        control_title="Pseudonymisation and Encryption",
    )
    result = AdjudicationResult(
        control_finding=cf,
        detector_score=0.87,
        verifier_argument="",
        challenger_argument="",
        consensus_score=0.87,
        model_consensus=0.87,
        rationale="",
    )
    comps = ScoreComponents(
        rule_confidence=0.9,
        evidence_confidence=0.8,
        model_consensus=0.87,
        historical_precision=0.78,
        control_severity=0.8,
        flow_confidence=0.9,
    )

    # Use apply_confidence_gate to create scored findings
    scored = apply_confidence_gate(
        [(result, comps)],
        threshold=0.70,
        mode=AdjudicationMode.ENFORCE,
        weights=DEFAULT_WEIGHTS,
    )

    assert len(scored) == 1
    sf = scored[0]
    # These fields should be the defaults since apply_confidence_gate doesn't set them
    assert sf.baselined is False
    assert sf.baseline_reason == ""
