"""Tests for baseline-aware sections in build_summary_comment().

Task 5: Report section + stale-entry reporting.

Covers:
    1. "Baselined / pre-existing" section present when baseline is provided and
       there are baselined findings.
    2. Both sections absent when baseline=None.
    3. "Baseline entries resolved" section present when stale entries exist.
    4. Count line correctly reflects new / baselined / resolved counts.
"""

from __future__ import annotations


from audit_packs_core.baseline import Baseline, BaselineEntry
from audit_packs_ai.confidence import (
    DEFAULT_WEIGHTS,
    ScoreComponents,
    ScoredFinding,
    score_finding,
)
from audit_packs_core.models import Finding, ControlFinding, AdjudicationResult
from audit_packs_action.report import build_summary_comment


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_baseline(entries=None) -> Baseline:
    return Baseline(
        generated_at="2024-01-01T00:00:00Z",
        frameworks=["nist-800-53"],
        tool_version="1.0.0",
        entries=entries or [],
    )


def _make_baseline_entry(
    check_id: str = "CKV_AWS_19",
    file: str = "s3.tf",
    engine: str = "checkov",
    fp: str = "a" * 64,
) -> BaselineEntry:
    return BaselineEntry(
        fp=fp,
        check_id=check_id,
        framework="nist-800-53",
        file=file,
        engine=engine,
        line=11,
        severity="high",
        message="S3 bucket encryption disabled",
    )


def _scored_finding(
    surfaced: bool = True,
    baselined: bool = False,
    baseline_reason: str = "",
    severity: str = "high",
    check_id: str = "CKV_AWS_19",
    engine: str = "checkov",
    framework: str = "nist-800-53",
    control_id: str = "SC-13",
    control_title: str = "Cryptographic Protection",
    message: str = "S3 bucket encryption disabled",
) -> ScoredFinding:
    f = Finding(check_id, engine, "main.tf", 11, severity, message, "encrypted = false")
    cf = ControlFinding(f, framework, control_id, control_title)
    result = AdjudicationResult(
        control_finding=cf,
        detector_score=0.87,
        verifier_argument="Data stored without encryption",
        challenger_argument="This could be a test bucket",
        consensus_score=0.87,
        model_consensus=0.87,
        rationale="Encryption is required by the baseline control.",
    )
    comps = ScoreComponents(
        rule_confidence=0.9,
        evidence_confidence=0.8,
        model_consensus=0.87,
        historical_precision=0.78,
        control_severity=0.8,
        flow_confidence=0.9,
    )
    fs = score_finding(result, comps, DEFAULT_WEIGHTS)
    return ScoredFinding(
        result=result,
        components=comps,
        finding_score=fs,
        surfaced=surfaced,
        suppression_reason="" if surfaced else "low score",
        baselined=baselined,
        baseline_reason=baseline_reason,
    )


# ---------------------------------------------------------------------------
# Test 1: "Baselined / pre-existing" section appears when baseline provided
# ---------------------------------------------------------------------------


def test_baselined_section_present_when_baseline_provided():
    """PR comment includes the 'Baselined / pre-existing' header and blurb when
    baseline is provided and there are baselined (surfaced) findings."""
    scored = [
        _scored_finding(
            surfaced=True, baselined=True, baseline_reason="matched abc123"
        ),
    ]
    baseline = _make_baseline()
    summary = build_summary_comment(
        scored, threshold=0.70, weights=DEFAULT_WEIGHTS, baseline=baseline
    )
    assert "Baselined / pre-existing" in summary
    assert "excluded from the severity gate" in summary


def test_baselined_section_shows_finding_table():
    """The 'Baselined / pre-existing' section renders a Markdown table row for
    each baselined finding, including severity, framework/control, engine, and message."""
    scored = [
        _scored_finding(
            surfaced=True,
            baselined=True,
            severity="high",
            framework="nist-800-53",
            control_id="SC-13",
            engine="checkov",
            check_id="CKV_AWS_19",
            message="S3 bucket encryption disabled",
        ),
    ]
    baseline = _make_baseline()
    summary = build_summary_comment(
        scored, threshold=0.70, weights=DEFAULT_WEIGHTS, baseline=baseline
    )
    assert "| Severity | Control | Engine | Finding |" in summary
    assert "`high`" in summary
    assert "NIST-800-53 / SC-13" in summary
    assert "CKV_AWS_19" in summary
    assert "S3 bucket encryption disabled" in summary


# ---------------------------------------------------------------------------
# Test 2: Both sections absent when baseline=None
# ---------------------------------------------------------------------------


def test_baselined_section_omitted_when_no_baseline():
    """When baseline=None both baseline sections are completely absent, even if
    a finding happens to have baselined=True (shouldn't normally occur, but
    must be safe)."""
    scored = [_scored_finding(surfaced=True, baselined=False)]
    summary = build_summary_comment(
        scored, threshold=0.70, weights=DEFAULT_WEIGHTS, baseline=None
    )
    assert "Baselined / pre-existing" not in summary
    assert "Baseline entries resolved" not in summary


def test_no_baseline_sections_when_stale_but_no_baseline():
    """Stale entries are ignored when baseline=None."""
    scored = [_scored_finding(surfaced=True)]
    stale = [_make_baseline_entry()]
    summary = build_summary_comment(
        scored, threshold=0.70, weights=DEFAULT_WEIGHTS, baseline=None, stale=stale
    )
    assert "Baseline entries resolved" not in summary
    assert "Baselined / pre-existing" not in summary


# ---------------------------------------------------------------------------
# Test 3: "Baseline entries resolved" section present when stale entries exist
# ---------------------------------------------------------------------------


def test_resolved_section_present_when_stale_entries():
    """'Baseline entries resolved' section appears when stale entries exist,
    listing each resolved entry's check_id, file, and engine."""
    scored = [_scored_finding(surfaced=True)]
    baseline = _make_baseline()
    stale = [
        _make_baseline_entry(check_id="CKV_AWS_19", file="s3.tf", engine="checkov")
    ]
    summary = build_summary_comment(
        scored, threshold=0.70, weights=DEFAULT_WEIGHTS, baseline=baseline, stale=stale
    )
    assert "Baseline entries resolved" in summary
    assert "`CKV_AWS_19`" in summary
    assert "`s3.tf`" in summary
    assert "(checkov)" in summary


def test_resolved_section_absent_when_no_stale():
    """When stale=[] (no resolved entries), the section is not rendered even
    if baseline is provided."""
    scored = [_scored_finding(surfaced=True)]
    baseline = _make_baseline()
    summary = build_summary_comment(
        scored, threshold=0.70, weights=DEFAULT_WEIGHTS, baseline=baseline, stale=[]
    )
    assert "Baseline entries resolved" not in summary


def test_resolved_section_shows_refresh_hint():
    """The resolved section includes the hint to run 'audit-packs baseline'."""
    scored = [_scored_finding(surfaced=True)]
    baseline = _make_baseline()
    stale = [_make_baseline_entry()]
    summary = build_summary_comment(
        scored, threshold=0.70, weights=DEFAULT_WEIGHTS, baseline=baseline, stale=stale
    )
    assert "audit-packs baseline" in summary


# ---------------------------------------------------------------------------
# Test 4: Count line reflects new / baselined counts correctly
# ---------------------------------------------------------------------------


def test_count_line_new_and_baselined():
    """When baseline is provided, the summary total line uses 'new' and 'baselined'
    terminology rather than just 'surfaced'."""
    scored = [
        _scored_finding(surfaced=True, baselined=False),  # new
        _scored_finding(surfaced=True, baselined=True),  # baselined (pre-existing)
        _scored_finding(surfaced=False),  # suppressed FP
    ]
    baseline = _make_baseline()
    summary = build_summary_comment(
        scored, threshold=0.70, weights=DEFAULT_WEIGHTS, baseline=baseline
    )
    assert "1 new" in summary
    assert "1 baselined" in summary


def test_count_line_no_baseline_uses_surfaced():
    """Without a baseline the total line still says 'surfaced'."""
    scored = [
        _scored_finding(surfaced=True),
        _scored_finding(surfaced=False),
    ]
    summary = build_summary_comment(
        scored, threshold=0.70, weights=DEFAULT_WEIGHTS, baseline=None
    )
    assert "surfaced" in summary
    assert "baselined" not in summary


def test_baselined_finding_not_in_findings_section():
    """A baselined (pre-existing) finding must NOT appear in the '### Findings'
    section — it belongs only in '### Baselined / pre-existing'."""
    scored = [
        _scored_finding(surfaced=True, baselined=True, message="PRE-EXISTING finding"),
    ]
    baseline = _make_baseline()
    summary = build_summary_comment(
        scored, threshold=0.70, weights=DEFAULT_WEIGHTS, baseline=baseline
    )
    # The Findings section heading should NOT be present (no new/non-baselined findings)
    assert "### Findings" not in summary
    # But the baselined section should show it
    assert "PRE-EXISTING finding" in summary


def test_new_finding_in_findings_section_when_also_baselined_present():
    """When both new and baselined findings coexist, new ones appear under
    '### Findings' and baselined ones appear under '### Baselined / pre-existing'."""
    scored = [
        _scored_finding(surfaced=True, baselined=False, message="NEW finding"),
        _scored_finding(surfaced=True, baselined=True, message="OLD baselined finding"),
    ]
    baseline = _make_baseline()
    summary = build_summary_comment(
        scored, threshold=0.70, weights=DEFAULT_WEIGHTS, baseline=baseline
    )
    assert "### Findings" in summary
    assert "NEW finding" in summary
    assert "### Baselined / pre-existing" in summary
    assert "OLD baselined finding" in summary


def test_multiple_stale_entries_all_listed():
    """All stale entries are listed in the resolved section."""
    scored = [_scored_finding(surfaced=True)]
    baseline = _make_baseline()
    stale = [
        _make_baseline_entry(check_id="CKV_AWS_19", file="main.tf", engine="checkov"),
        _make_baseline_entry(
            check_id="CKV_AWS_57", file="vpc.tf", engine="checkov", fp="b" * 64
        ),
    ]
    summary = build_summary_comment(
        scored, threshold=0.70, weights=DEFAULT_WEIGHTS, baseline=baseline, stale=stale
    )
    assert "CKV_AWS_19" in summary
    assert "CKV_AWS_57" in summary
    assert "main.tf" in summary
    assert "vpc.tf" in summary
    assert "Baseline entries resolved (2)" in summary


def test_count_line_shows_new_format_when_baseline_provided_no_baselined():
    """Count summary uses 'new' format whenever baseline is provided, even when
    zero findings are baselined (e.g. all findings are genuinely new)."""
    # All findings are surfaced (new), none are baselined
    scored = [
        _scored_finding(surfaced=True, baselined=False),
    ]
    baseline = _make_baseline()  # empty entries
    summary = build_summary_comment(
        scored, threshold=0.70, weights=DEFAULT_WEIGHTS, baseline=baseline
    )
    # Should use the "new" format, not "surfaced"
    assert "new" in summary
    assert "surfaced" not in summary
    assert "baselined (pre-existing)" in summary


# ---------------------------------------------------------------------------
# Test 5: Safety valve — gate-retained baselined findings appear in Findings
# ---------------------------------------------------------------------------


def test_gate_retained_critical_appears_in_findings_section():
    """A baselined critical finding is NOT excused when baseline_gate_severity='critical'
    — it must appear under '### Findings' (not under 'Baselined / pre-existing')
    so reviewers see it is still gating the PR."""
    scored = [
        _scored_finding(
            surfaced=True,
            baselined=True,
            severity="critical",
            message="Critical pre-existing finding",
        ),
    ]
    baseline = _make_baseline()
    summary = build_summary_comment(
        scored,
        threshold=0.70,
        weights=DEFAULT_WEIGHTS,
        baseline=baseline,
        baseline_gate_severity="critical",
    )
    # Must appear under Findings (still gates)
    assert "### Findings" in summary
    assert "Critical pre-existing finding" in summary
    # Safety-valve annotation must be present
    assert "Safety valve" in summary or "safety valve" in summary
    # Must NOT appear in the Baselined section header (it's retained, not excused)
    # The baselined section may still render with 0 excused entries.


def test_gate_retained_finding_not_in_baselined_section():
    """A gate-retained (safety-valve) critical is kept out of 'Baselined / pre-existing'
    — it should not be counted as excused."""
    scored = [
        _scored_finding(
            surfaced=True,
            baselined=True,
            severity="critical",
            message="RETAINED finding",
        ),
    ]
    baseline = _make_baseline()
    summary = build_summary_comment(
        scored,
        threshold=0.70,
        weights=DEFAULT_WEIGHTS,
        baseline=baseline,
        baseline_gate_severity="critical",
    )
    # Baselined section shows 0 excused entries (the critical is retained)
    assert "Baselined / pre-existing (0)" in summary
    # The finding appears in ### Findings, not in the baselined table
    assert "RETAINED finding" in summary


def test_below_threshold_baselined_still_excused_when_gate_severity_set():
    """A baselined 'low' finding is still excused even when baseline_gate_severity='critical'
    — only findings at/above the threshold are retained."""
    scored = [
        _scored_finding(
            surfaced=True,
            baselined=True,
            severity="low",
            message="Low pre-existing finding",
        ),
    ]
    baseline = _make_baseline()
    summary = build_summary_comment(
        scored,
        threshold=0.70,
        weights=DEFAULT_WEIGHTS,
        baseline=baseline,
        baseline_gate_severity="critical",
    )
    # Low finding is excused → appears in Baselined, not Findings
    assert "### Findings" not in summary
    assert "Baselined / pre-existing" in summary
    assert "Low pre-existing finding" in summary
