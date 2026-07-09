"""Tests for the ``audit-packs baseline`` subcommand (Task 4).

Tests follow the _patch_engines pattern from test_cli_assess_adjudication.py.

Covered:
1. Subcommand writes a valid JSON file with correct schema_version and entries.
2. Findings with duplicate fingerprints are deduplicated in the output.
3. Exit code is 0 on success.
4. Output file is parseable by load() — round-trip integrity.
"""

import json
import pathlib
import tempfile
from unittest.mock import patch


from audit_packs_action.cli import _handle_baseline_subcommand
from audit_packs_core.baseline import BASELINE_SCHEMA, load as load_baseline
from audit_packs_core.models import Finding

ROOT = pathlib.Path(__file__).parent.parent
PACKS = str(ROOT / "packs")
RULES = str(ROOT / "rules/weak-cipher.yaml")
FIXTURES_DIR = str(ROOT / "tests/fixtures/terraform")

# ---------------------------------------------------------------------------
# Mock SARIF with one finding
# ---------------------------------------------------------------------------

_FINDING = Finding(
    check_id="CKV_AWS_19",
    engine="checkov",
    file="main.tf",
    line=5,
    severity="high",
    message="S3 bucket not encrypted",
    evidence="aws_s3_bucket",
)

_MOCK_SARIF_ONE = {
    "runs": [
        {
            "tool": {"driver": {"name": "checkov", "rules": []}},
            "results": [
                {
                    "ruleId": "CKV_AWS_19",
                    "level": "error",
                    "message": {"text": "S3 bucket not encrypted"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "main.tf"},
                                "region": {"startLine": 5},
                            }
                        }
                    ],
                    "properties": {"severity": "high", "evidence": "aws_s3_bucket"},
                }
            ],
        }
    ]
}

# ---------------------------------------------------------------------------
# Patch helper (mirrors test_cli_assess_adjudication._patch_engines)
# ---------------------------------------------------------------------------


def _patch_engines(mock_sarif=None):
    """Return a context manager that stubs all scan engines."""
    from contextlib import ExitStack
    import contextlib
    from audit_packs_action.engines import (
        CheckovEngine,
        SemgrepEngine,
        ASTEngine,
        TfsecEngine,
        GitleaksEngine,
        CodeQLEngine,
    )

    sarif = mock_sarif if mock_sarif is not None else _MOCK_SARIF_ONE

    async def _mock_checkov(self, target, options):
        return sarif

    async def _noop(self, *a, **kw):
        return {"runs": []}

    @contextlib.contextmanager
    def _ctx():
        with ExitStack() as stack:
            stack.enter_context(
                patch.object(CheckovEngine, "run_scan_async", _mock_checkov)
            )
            stack.enter_context(patch.object(SemgrepEngine, "run_scan_async", _noop))
            stack.enter_context(patch.object(ASTEngine, "run_scan_async", _noop))
            stack.enter_context(patch.object(TfsecEngine, "run_scan_async", _noop))
            stack.enter_context(patch.object(GitleaksEngine, "run_scan_async", _noop))
            stack.enter_context(patch.object(CodeQLEngine, "run_scan_async", _noop))
            yield

    return _ctx()


# ---------------------------------------------------------------------------
# Test 1: Writes valid JSON with correct schema_version and at least one entry
# ---------------------------------------------------------------------------


def test_baseline_subcommand_writes_valid_json():
    """Baseline subcommand must write a valid JSON file with correct schema_version."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output = str(pathlib.Path(tmpdir) / "baseline.json")
        argv = [
            "--workspace",
            FIXTURES_DIR,
            "--packs-dir",
            PACKS,
            "--rules-path",
            RULES,
            "--frameworks",
            "nist-800-53",
            "--baseline-file",
            output,
        ]
        with _patch_engines():
            rc = _handle_baseline_subcommand(argv)

        assert rc == 0, f"Expected exit 0, got {rc}"
        assert pathlib.Path(output).exists(), "Output file was not created"

        data = json.loads(pathlib.Path(output).read_text())
        assert data.get("schema_version") == BASELINE_SCHEMA
        assert isinstance(data.get("entries"), list)
        assert len(data["entries"]) >= 1, "Expected at least one entry"


# ---------------------------------------------------------------------------
# Test 2: Exit code 0 on success
# ---------------------------------------------------------------------------


def test_baseline_subcommand_exit_zero():
    """Baseline subcommand must return exit code 0 when the scan succeeds."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output = str(pathlib.Path(tmpdir) / "baseline.json")
        argv = [
            "--workspace",
            FIXTURES_DIR,
            "--packs-dir",
            PACKS,
            "--rules-path",
            RULES,
            "--frameworks",
            "nist-800-53",
            "--baseline-file",
            output,
        ]
        with _patch_engines():
            rc = _handle_baseline_subcommand(argv)

    assert rc == 0


# ---------------------------------------------------------------------------
# Test 3: Duplicate fingerprints are deduplicated
# ---------------------------------------------------------------------------


def test_baseline_subcommand_deduplicates_findings():
    """Findings with the same fingerprint must appear only once in the output."""
    # Two identical SARIF results → same fingerprint → deduplicated to one entry
    duplicate_sarif = {
        "runs": [
            {
                "tool": {"driver": {"name": "checkov", "rules": []}},
                "results": [
                    {
                        "ruleId": "CKV_AWS_19",
                        "level": "error",
                        "message": {"text": "S3 bucket not encrypted"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "main.tf"},
                                    "region": {"startLine": 5},
                                }
                            }
                        ],
                        "properties": {
                            "severity": "high",
                            "evidence": "aws_s3_bucket",
                        },
                    },
                    # Identical finding — same engine/check_id/file/evidence
                    {
                        "ruleId": "CKV_AWS_19",
                        "level": "error",
                        "message": {"text": "S3 bucket not encrypted"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "main.tf"},
                                    "region": {"startLine": 5},
                                }
                            }
                        ],
                        "properties": {
                            "severity": "high",
                            "evidence": "aws_s3_bucket",
                        },
                    },
                ],
            }
        ]
    }

    with tempfile.TemporaryDirectory() as tmpdir:
        output = str(pathlib.Path(tmpdir) / "baseline.json")
        argv = [
            "--workspace",
            FIXTURES_DIR,
            "--packs-dir",
            PACKS,
            "--rules-path",
            RULES,
            "--frameworks",
            "nist-800-53",
            "--baseline-file",
            output,
        ]
        with _patch_engines(mock_sarif=duplicate_sarif):
            rc = _handle_baseline_subcommand(argv)

        assert rc == 0
        data = json.loads(pathlib.Path(output).read_text())
        fps = [e["fingerprint"] for e in data["entries"]]
        assert len(fps) == len(set(fps)), "Duplicate fingerprints found in output"


# ---------------------------------------------------------------------------
# Test 4: Round-trip — output is parseable by load()
# ---------------------------------------------------------------------------


def test_baseline_subcommand_roundtrip():
    """Output file must be parseable by load() and contain correct data."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = pathlib.Path(tmpdir) / "baseline.json"
        argv = [
            "--workspace",
            FIXTURES_DIR,
            "--packs-dir",
            PACKS,
            "--rules-path",
            RULES,
            "--frameworks",
            "nist-800-53",
            "--baseline-file",
            str(output_path),
        ]
        with _patch_engines():
            rc = _handle_baseline_subcommand(argv)

        assert rc == 0
        loaded = load_baseline(output_path)
        assert loaded.schema_version == BASELINE_SCHEMA
        assert isinstance(loaded.entries, list)
        assert len(loaded.entries) >= 1
        # Each entry must have the required fields
        for entry in loaded.entries:
            assert entry.fingerprint and len(entry.fingerprint) == 64
            assert entry.engine
            assert entry.check_id
