import json
import pathlib
from audit_packs_core.normalize import sarif_to_findings

FIXTURE = pathlib.Path(__file__).parent / "fixtures/sarif/checkov_sample.json"


def test_maps_sarif_result_to_finding():
    sarif = json.loads(FIXTURE.read_text())
    findings = sarif_to_findings(sarif, engine="checkov")
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "CKV_AWS_19"
    assert f.engine == "checkov"
    assert f.file == "main.tf"
    assert f.line == 11
    assert f.severity == "high"


def test_empty_sarif_yields_no_findings():
    assert sarif_to_findings({"runs": []}, engine="semgrep") == []


def test_properties_severity_overrides_level():
    """Checkov encodes richer severity in result.properties.severity; verify it wins over level."""
    sarif = {
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "CKV_AWS_99",
                        "level": "warning",  # would resolve to "medium" via level
                        "properties": {
                            "severity": "CRITICAL"
                        },  # should win → "critical"
                        "message": {"text": "test finding"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "main.tf"},
                                    "region": {"startLine": 5},
                                }
                            }
                        ],
                    }
                ]
            }
        ]
    }
    findings = sarif_to_findings(sarif, engine="checkov")
    assert len(findings) == 1
    assert findings[0].severity == "critical"


def test_level_severity_used_when_no_properties():
    sarif = {
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "CKV_AWS_88",
                        "level": "note",
                        "message": {"text": "info finding"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "vpc.tf"},
                                    "region": {"startLine": 3},
                                }
                            }
                        ],
                    }
                ]
            }
        ]
    }
    findings = sarif_to_findings(sarif, engine="checkov")
    assert findings[0].severity == "low"


def test_semgrep_rule_id_keeps_two_segments():
    """Semgrep IDs strip leading registry prefixes but keep the last two segments."""
    from audit_packs_core.normalize import _normalize_rule_id

    assert (
        _normalize_rule_id("org.rules.no-tls-verify", "semgrep")
        == "rules.no-tls-verify"
    )
    assert _normalize_rule_id("no-tls-verify", "semgrep") == "no-tls-verify"
    assert _normalize_rule_id("a.b.c.d", "semgrep") == "c.d"
    # Non-semgrep engines unchanged
    assert (
        _normalize_rule_id("org.rules.no-tls-verify", "checkov")
        == "org.rules.no-tls-verify"
    )


def test_semgrep_collision_logged(caplog):
    """sarif_to_findings warns when two distinct raw IDs normalize to the same value."""
    import logging

    sarif = {
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "python.rules.no-tls-verify",
                        "level": "error",
                        "message": {"text": "a"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "a.py"},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "go.rules.no-tls-verify",
                        "level": "error",
                        "message": {"text": "b"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "b.go"},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    },
                ]
            }
        ]
    }
    with caplog.at_level(logging.WARNING, logger="audit_packs_core.normalize"):
        sarif_to_findings(sarif, engine="semgrep")
    assert any("collision" in r.message.lower() for r in caplog.records)


def test_snippet_used_as_evidence_over_message():
    sarif = {
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "CKV_AWS_19",
                        "level": "error",
                        "message": {"text": "generic message"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "s3.tf"},
                                    "region": {
                                        "startLine": 7,
                                        "snippet": {"text": "encrypted = false"},
                                    },
                                }
                            }
                        ],
                    }
                ]
            }
        ]
    }
    findings = sarif_to_findings(sarif, engine="checkov")
    assert findings[0].evidence == "encrypted = false"
