"""Tests for baseline suppression wired into the severity gate (Task 3).

Covers:
1. Baselined finding excused from gate (diff path via ScoredFinding.baselined)
2. Unmatched finding still gates
3. Safety valve: baselined finding at/above baseline-gate-severity still gates
4. Safety valve lets lower severity through
5. No baseline → gate behaves as before (no suppression)
"""

from dataclasses import replace


from audit_packs_core.models import (
    AdjudicationResult,
    ControlFinding,
    Finding,
)
from audit_packs_core.baseline import (
    Baseline,
    BaselineEntry,
    fingerprint,
)
from audit_packs_ai.confidence import (
    ScoreComponents,
    ScoredFinding,
)
from audit_packs_action.cli import _exceeds_gate_severity
from audit_packs_action.report import gate_failed


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _finding(
    *,
    engine: str = "checkov",
    check_id: str = "CKV_AWS_19",
    file: str = "main.tf",
    line: int = 10,
    severity: str = "high",
    message: str = "S3 not encrypted",
    evidence: str = "encrypted = false",
) -> Finding:
    return Finding(
        check_id=check_id,
        engine=engine,
        file=file,
        line=line,
        severity=severity,
        message=message,
        evidence=evidence,
    )


def _cf(finding: Finding, control: str = "SC-28") -> ControlFinding:
    return ControlFinding(
        finding=finding,
        framework="nist-800-53",
        control_id=control,
        control_title="Protection of Information at Rest",
    )


def _baseline_from_findings(*findings: Finding) -> Baseline:
    """Build a Baseline containing one BaselineEntry per Finding."""
    entries = []
    for f in findings:
        fp = fingerprint(f)
        method = "primary" if f.evidence and f.evidence.strip() else "fallback"
        entries.append(
            BaselineEntry(
                fingerprint=fp,
                engine=f.engine,
                check_id=f.check_id,
                file=f.file,
                line=f.line,
                severity=f.severity,
                message=f.message,
                fingerprint_method=method,
            )
        )
    return Baseline(schema_version="1", entries=entries)


def _adjudication_result(cf: ControlFinding) -> AdjudicationResult:
    return AdjudicationResult(
        control_finding=cf,
        detector_score=0.9,
        verifier_argument="",
        challenger_argument="",
        consensus_score=0.9,
        model_consensus=0.9,
        rationale="",
    )


def _scored(
    cf: ControlFinding,
    surfaced: bool = True,
    baselined: bool = False,
    baseline_reason: str = "",
) -> ScoredFinding:
    comps = ScoreComponents(
        rule_confidence=0.9,
        evidence_confidence=0.8,
        model_consensus=0.9,
        historical_precision=0.8,
        control_severity=0.8,
        flow_confidence=0.9,
    )
    result = _adjudication_result(cf)
    return ScoredFinding(
        result=result,
        components=comps,
        finding_score=0.85,
        surfaced=surfaced,
        suppression_reason="",
        baselined=baselined,
        baseline_reason=baseline_reason,
    )


# ---------------------------------------------------------------------------
# _exceeds_gate_severity
# ---------------------------------------------------------------------------


def test_exceeds_gate_severity_empty_always_false():
    """Empty baseline_gate_severity excuses all severities (returns False)."""
    assert _exceeds_gate_severity("critical", "") is False
    assert _exceeds_gate_severity("high", "") is False
    assert _exceeds_gate_severity("medium", "") is False
    assert _exceeds_gate_severity("low", "") is False


def test_exceeds_gate_severity_at_threshold():
    """Finding at exactly the safety valve threshold still gates."""
    assert _exceeds_gate_severity("critical", "critical") is True
    assert _exceeds_gate_severity("high", "high") is True


def test_exceeds_gate_severity_above_threshold():
    """Finding above the safety valve threshold still gates."""
    assert _exceeds_gate_severity("critical", "high") is True


def test_exceeds_gate_severity_below_threshold():
    """Finding below the safety valve threshold is excused."""
    assert _exceeds_gate_severity("high", "critical") is False
    assert _exceeds_gate_severity("medium", "high") is False
    assert _exceeds_gate_severity("low", "medium") is False


# ---------------------------------------------------------------------------
# Scenario 1: Baselined finding excused from gate (diff path)
# ---------------------------------------------------------------------------


def test_diff_path_baselined_finding_excused():
    """A finding in the baseline is excused from the severity gate (diff path)."""
    f = _finding(severity="high")
    cf = _cf(f)
    baseline = _baseline_from_findings(f)
    baseline_fps = frozenset(e.fingerprint for e in baseline.entries)

    # Simulate the marking done in cli.py diff path
    sf = _scored(cf, surfaced=True)
    fp = fingerprint(f)
    if fp in baseline_fps:
        sf = replace(
            sf,
            baselined=True,
            baseline_reason=f"matched baseline fingerprint {fp[:12]}",
        )

    assert sf.baselined is True
    assert sf.baseline_reason.startswith("matched baseline fingerprint")

    # Simulate surfaced_cfs filter (no safety valve → exclude all baselined)
    baseline_gate_severity = ""
    surfaced_cfs = [
        s.result.control_finding
        for s in [sf]
        if s.surfaced
        and (
            not s.baselined
            or _exceeds_gate_severity(
                s.result.control_finding.finding.severity, baseline_gate_severity
            )
        )
    ]

    # Gate should not trip because the baselined finding was excluded
    assert gate_failed(surfaced_cfs, "high") is False


# ---------------------------------------------------------------------------
# Scenario 2: Unmatched finding still gates
# ---------------------------------------------------------------------------


def test_diff_path_unmatched_finding_still_gates():
    """A finding NOT in the baseline still triggers the severity gate."""
    f = _finding(severity="high")
    cf = _cf(f)
    # Empty baseline — finding is not baselined
    baseline = Baseline(schema_version="1", entries=[])
    baseline_fps = frozenset(e.fingerprint for e in baseline.entries)

    sf = _scored(cf, surfaced=True)
    fp = fingerprint(f)
    if fp in baseline_fps:
        sf = replace(
            sf,
            baselined=True,
            baseline_reason=f"matched baseline fingerprint {fp[:12]}",
        )

    assert sf.baselined is False

    baseline_gate_severity = ""
    surfaced_cfs = [
        s.result.control_finding
        for s in [sf]
        if s.surfaced
        and (
            not s.baselined
            or _exceeds_gate_severity(
                s.result.control_finding.finding.severity, baseline_gate_severity
            )
        )
    ]

    # Gate should trip for high severity with fail_on=high
    assert gate_failed(surfaced_cfs, "high") is True


# ---------------------------------------------------------------------------
# Scenario 3: Safety valve — baselined finding at/above threshold still gates
# ---------------------------------------------------------------------------


def test_safety_valve_critical_finding_still_gates():
    """Baselined critical finding still gates when baseline_gate_severity=critical."""
    f = _finding(severity="critical")
    cf = _cf(f)
    baseline = _baseline_from_findings(f)
    baseline_fps = frozenset(e.fingerprint for e in baseline.entries)

    sf = _scored(cf, surfaced=True)
    fp = fingerprint(f)
    if fp in baseline_fps:
        sf = replace(
            sf,
            baselined=True,
            baseline_reason=f"matched baseline fingerprint {fp[:12]}",
        )

    # Safety valve at critical — critical should still gate
    baseline_gate_severity = "critical"
    surfaced_cfs = [
        s.result.control_finding
        for s in [sf]
        if s.surfaced
        and (
            not s.baselined
            or _exceeds_gate_severity(
                s.result.control_finding.finding.severity, baseline_gate_severity
            )
        )
    ]

    assert gate_failed(surfaced_cfs, "high") is True


# ---------------------------------------------------------------------------
# Scenario 4: Safety valve lets lower severity through (excused)
# ---------------------------------------------------------------------------


def test_safety_valve_high_excused_when_gate_is_critical():
    """Baselined high-severity finding is excused when baseline_gate_severity=critical."""
    f = _finding(severity="high")
    cf = _cf(f)
    baseline = _baseline_from_findings(f)
    baseline_fps = frozenset(e.fingerprint for e in baseline.entries)

    sf = _scored(cf, surfaced=True)
    fp = fingerprint(f)
    if fp in baseline_fps:
        sf = replace(
            sf,
            baselined=True,
            baseline_reason=f"matched baseline fingerprint {fp[:12]}",
        )

    # Safety valve at critical — high is below that, so it should be excused
    baseline_gate_severity = "critical"
    surfaced_cfs = [
        s.result.control_finding
        for s in [sf]
        if s.surfaced
        and (
            not s.baselined
            or _exceeds_gate_severity(
                s.result.control_finding.finding.severity, baseline_gate_severity
            )
        )
    ]

    assert gate_failed(surfaced_cfs, "high") is False


# ---------------------------------------------------------------------------
# Scenario 5: No baseline → gate unchanged
# ---------------------------------------------------------------------------


def test_no_baseline_gate_unchanged():
    """When baseline is None, gated_cfs equals all_cfs and gate behaves as before."""
    f = _finding(severity="high")
    cf = _cf(f)

    baseline = None

    all_cfs = [cf]
    if baseline is not None:
        from audit_packs_core.baseline import fingerprint as _fp

        baseline_fps = frozenset(e.fingerprint for e in baseline.entries)
        gated_cfs = [
            c
            for c in all_cfs
            if _fp(c.finding) not in baseline_fps
            or _exceeds_gate_severity(c.finding.severity, "")
        ]
    else:
        gated_cfs = all_cfs

    assert gated_cfs is all_cfs  # same object — no filtering applied
    assert gate_failed(gated_cfs, "high") is True


# ---------------------------------------------------------------------------
# Full path: baseline suppression (ControlFinding list, not ScoredFinding)
# ---------------------------------------------------------------------------


def test_full_path_baselined_finding_excused():
    """Full path: a finding matching the baseline is excluded from gated_cfs."""
    f = _finding(severity="high")
    cf = _cf(f)
    baseline = _baseline_from_findings(f)

    all_cfs = [cf]
    from audit_packs_core.baseline import fingerprint as _fp

    baseline_fps = frozenset(e.fingerprint for e in baseline.entries)
    baseline_gate_severity = ""
    gated_cfs = [
        c
        for c in all_cfs
        if _fp(c.finding) not in baseline_fps
        or _exceeds_gate_severity(c.finding.severity, baseline_gate_severity)
    ]

    assert gated_cfs == []
    assert gate_failed(gated_cfs, "high") is False


def test_full_path_unmatched_still_gates():
    """Full path: a finding NOT in the baseline still reaches the gate."""
    f_baseline = _finding(check_id="CKV_AWS_1", evidence="other evidence")
    f_new = _finding(check_id="CKV_AWS_2", evidence="different evidence")
    cf_new = _cf(f_new)
    baseline = _baseline_from_findings(f_baseline)

    all_cfs = [cf_new]
    from audit_packs_core.baseline import fingerprint as _fp

    baseline_fps = frozenset(e.fingerprint for e in baseline.entries)
    baseline_gate_severity = ""
    gated_cfs = [
        c
        for c in all_cfs
        if _fp(c.finding) not in baseline_fps
        or _exceeds_gate_severity(c.finding.severity, baseline_gate_severity)
    ]

    assert gated_cfs == [cf_new]
    assert gate_failed(gated_cfs, "high") is True


def test_full_path_safety_valve_critical_in_baseline_still_gates():
    """Full path safety valve: critical finding in baseline gates when gate-severity=critical."""
    f = _finding(severity="critical")
    cf = _cf(f)
    baseline = _baseline_from_findings(f)

    all_cfs = [cf]
    from audit_packs_core.baseline import fingerprint as _fp

    baseline_fps = frozenset(e.fingerprint for e in baseline.entries)
    baseline_gate_severity = "critical"
    gated_cfs = [
        c
        for c in all_cfs
        if _fp(c.finding) not in baseline_fps
        or _exceeds_gate_severity(c.finding.severity, baseline_gate_severity)
    ]

    assert gated_cfs == [cf]
    assert gate_failed(gated_cfs, "high") is True
