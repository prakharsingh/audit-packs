"""Tests for audit_packs_core.baseline — fingerprinting and baseline matching.

Written TDD-style: these tests define the contract before (or alongside) the
implementation.
"""

import json

import pytest

from audit_packs_core.models import Finding
from audit_packs_core.baseline import (
    BASELINE_SCHEMA,
    Baseline,
    BaselineEntry,
    fingerprint,
    load,
    match,
    normalize_evidence,
    save,
    stale_entries,
)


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


def _entry_from_finding(f: Finding) -> BaselineEntry:
    fp = fingerprint(f)
    method = (
        "primary" if (f.evidence and normalize_evidence(f.evidence)) else "fallback"
    )
    return BaselineEntry(
        fingerprint=fp,
        engine=f.engine,
        check_id=f.check_id,
        file=f.file,
        line=f.line,
        severity=f.severity,
        message=f.message,
        fingerprint_method=method,
    )


def _baseline_with(finding: Finding) -> Baseline:
    return Baseline(
        schema_version=BASELINE_SCHEMA,
        generated_at="2026-01-01T00:00:00Z",
        entries=[_entry_from_finding(finding)],
    )


# ---------------------------------------------------------------------------
# 1. Fingerprint stability across line drift
# ---------------------------------------------------------------------------


def test_fingerprint_stable_across_line_drift():
    """Same finding with different line numbers → same fingerprint (evidence-based path)."""
    f1 = _finding(line=10, evidence="encrypted = false")
    f2 = _finding(line=99, evidence="encrypted = false")
    assert fingerprint(f1) == fingerprint(f2)


def test_fingerprint_stable_across_evidence_whitespace():
    """Whitespace normalisation keeps the fingerprint stable across formatting changes."""
    f1 = _finding(evidence="encrypted = false")
    f2 = _finding(evidence="  encrypted   =   false  ")
    assert fingerprint(f1) == fingerprint(f2)


def test_fingerprint_changes_when_evidence_changes():
    """Different evidence in the same location → different fingerprint."""
    f1 = _finding(evidence="encrypted = false")
    f2 = _finding(evidence="ssl_verify = false")
    assert fingerprint(f1) != fingerprint(f2)


# ---------------------------------------------------------------------------
# 2. Evidence-empty fallback: line-agnostic (engine|check_id|file only)
# ---------------------------------------------------------------------------


def test_fingerprint_fallback_line_agnostic_empty_evidence():
    """When evidence is empty the fallback is engine|check_id|file only —
    different line numbers produce the SAME fingerprint (line is advisory)."""
    f1 = _finding(line=10, evidence="")
    f2 = _finding(line=99, evidence="")
    assert fingerprint(f1) == fingerprint(f2)


def test_fingerprint_fallback_line_agnostic_blank_evidence():
    """Whitespace-only evidence normalises to empty (fallback path); line is
    not part of the key so different lines still match."""
    f1 = _finding(line=10, evidence="   ")
    f2 = _finding(line=20, evidence="   ")
    assert fingerprint(f1) == fingerprint(f2)


def test_fingerprint_fallback_is_deterministic():
    """Fallback fingerprint is deterministic: same engine/check_id/file → same fp."""
    f1 = _finding(line=42, evidence="")
    f2 = _finding(line=99, evidence="")  # different line, still matches
    assert fingerprint(f1) == fingerprint(f2)


# ---------------------------------------------------------------------------
# 3. Identical evidence in same file → same fingerprint (documented collision)
# ---------------------------------------------------------------------------


def test_fingerprint_collision_same_evidence_same_file():
    """Two distinct check_ids in the SAME file with IDENTICAL evidence get different
    fingerprints because the check_id is part of the key.

    Conversely, two findings with identical engine, check_id, file, AND evidence
    produce the same fingerprint intentionally — they are treated as one logical
    issue for baseline purposes.  See module docstring for the collision note.
    """
    # Two findings: same engine/check_id/file/evidence but different messages
    f1 = _finding(message="msg A", evidence="ssl_verify = false")
    f2 = _finding(message="msg B", evidence="ssl_verify = false")
    # Collision: message is NOT part of the fingerprint
    assert fingerprint(f1) == fingerprint(f2)  # intentional; see module docstring


def test_fingerprint_different_check_id_no_collision():
    """Different check_id → different fingerprint, even with identical evidence."""
    f1 = _finding(check_id="CKV_AWS_19", evidence="ssl = false")
    f2 = _finding(check_id="CKV_AWS_20", evidence="ssl = false")
    assert fingerprint(f1) != fingerprint(f2)


# ---------------------------------------------------------------------------
# 4. match() — True for entry in baseline, False otherwise
# ---------------------------------------------------------------------------


def test_match_returns_true_for_known_finding():
    f = _finding()
    baseline = _baseline_with(f)
    assert match(f, baseline) is True


def test_match_returns_true_for_line_drifted_finding():
    """match() works even when the finding's line has shifted since baseline capture."""
    f_original = _finding(line=10)
    f_drifted = _finding(line=55)  # same evidence, different line
    baseline = _baseline_with(f_original)
    assert match(f_drifted, baseline) is True


def test_match_returns_false_for_unknown_finding():
    f_known = _finding(evidence="encrypted = false")
    f_new = _finding(evidence="ssl_verify = false")
    baseline = _baseline_with(f_known)
    assert match(f_new, baseline) is False


def test_match_returns_false_for_empty_baseline():
    f = _finding()
    baseline = Baseline()
    assert match(f, baseline) is False


# ---------------------------------------------------------------------------
# 5. stale_entries()
# ---------------------------------------------------------------------------


def test_stale_entries_returns_resolved_entry():
    """An entry with no matching current finding is stale (resolved debt)."""
    f_old = _finding(evidence="encrypted = false")
    f_new = _finding(evidence="ssl_verify = false")
    baseline = _baseline_with(f_old)
    stale = stale_entries([f_new], baseline)
    assert len(stale) == 1
    assert stale[0].fingerprint == fingerprint(f_old)


def test_stale_entries_empty_when_all_match():
    """No stale entries when every baseline entry has a matching current finding."""
    f = _finding()
    baseline = _baseline_with(f)
    assert stale_entries([f], baseline) == []


def test_stale_entries_empty_when_no_baseline():
    """stale_entries() returns [] for an empty baseline."""
    f = _finding()
    assert stale_entries([f], Baseline()) == []


def test_stale_entries_partial():
    """Only the unmatched entries are returned."""
    f1 = _finding(check_id="CKV_AWS_19", evidence="enc = false")
    f2 = _finding(check_id="CKV_AWS_20", evidence="ssl = false")
    baseline = Baseline(entries=[_entry_from_finding(f1), _entry_from_finding(f2)])
    # current scan only has f1 — f2 entry is stale
    stale = stale_entries([f1], baseline)
    assert len(stale) == 1
    assert stale[0].check_id == "CKV_AWS_20"


def test_stale_entries_line_drift_does_not_create_stale():
    """Line drift does not make a baseline entry stale (primary fingerprint is line-agnostic)."""
    f_base = _finding(line=10, evidence="encrypted = false")
    f_drifted = _finding(line=50, evidence="encrypted = false")
    baseline = _baseline_with(f_base)
    assert stale_entries([f_drifted], baseline) == []


# ---------------------------------------------------------------------------
# load() / save()
# ---------------------------------------------------------------------------


def test_save_and_load_roundtrip(tmp_path):
    """save() + load() is a lossless roundtrip."""
    f = _finding()
    original = Baseline(
        schema_version=BASELINE_SCHEMA,
        generated_at="2026-01-01T00:00:00Z",
        frameworks=["soc2", "nist-800-53"],
        tool_version="1.2.3",
        entries=[_entry_from_finding(f)],
    )
    path = tmp_path / "baseline.json"
    save(original, path)
    loaded = load(path)

    assert loaded.schema_version == original.schema_version
    assert loaded.generated_at == original.generated_at
    assert loaded.frameworks == original.frameworks
    assert loaded.tool_version == original.tool_version
    assert len(loaded.entries) == 1
    assert loaded.entries[0].fingerprint == original.entries[0].fingerprint


def test_save_writes_valid_json(tmp_path):
    """save() produces human-readable indented JSON."""
    baseline = Baseline()
    path = tmp_path / "baseline.json"
    save(baseline, path)
    content = path.read_text()
    parsed = json.loads(content)  # must not raise
    assert parsed["schema_version"] == BASELINE_SCHEMA
    assert "  " in content  # indented


def test_save_atomic_no_tmp_file_left(tmp_path):
    """After save(), the .tmp file is gone (atomically renamed)."""
    path = tmp_path / "baseline.json"
    save(Baseline(), path)
    assert path.exists()
    assert not (tmp_path / "baseline.tmp").exists()


def test_load_raises_on_unknown_schema(tmp_path):
    """load() rejects files with an unrecognised schema_version."""
    bad = {"schema_version": "99", "entries": []}
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps(bad))
    with pytest.raises(ValueError, match="schema_version"):
        load(path)


def test_match_after_save_load_roundtrip(tmp_path):
    """Fingerprints survive a JSON roundtrip — match() still works after load()."""
    f = _finding()
    original = _baseline_with(f)
    path = tmp_path / "baseline.json"
    save(original, path)
    loaded = load(path)
    assert match(f, loaded) is True


# ---------------------------------------------------------------------------
# normalize_evidence
# ---------------------------------------------------------------------------


def test_normalize_evidence_preserves_digits():
    """Digits are preserved — security-relevant numerics (ports, CIDR bits) must
    not be stripped because they discriminate distinct findings."""
    result = normalize_evidence("port 8080 is open")
    assert "8080" in result
    assert "port" in result


def test_normalize_evidence_lowercases():
    assert normalize_evidence("ENCRYPTED = FALSE") == normalize_evidence(
        "encrypted = false"
    )


def test_normalize_evidence_collapses_whitespace():
    assert normalize_evidence("a  b   c") == "a b c"


def test_normalize_evidence_empty_string():
    assert normalize_evidence("") == ""
