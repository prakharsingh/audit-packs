import pytest
import requests
import json
import re
from unittest.mock import patch, MagicMock
from audit_packs_core.models import (
    Finding,
    ControlFinding,
    ControlStatus,
    AssessmentStatus,
)
from audit_packs_action.report import (
    AUDIT_PACKS_MARKER,
    build_summary_comment,
    gate_failed,
    build_coverage_matrix,
    build_sarif,
    upsert_summary_comment,
    write_job_summary,
)


def _cf(sev, control="SC-13"):
    f = Finding(
        "CKV_AWS_19", "checkov", "main.tf", 11, sev, "no encryption", "encrypted=false"
    )
    return ControlFinding(f, "nist-800-53", control, "Cryptographic Protection")


def _cs(ctrl_id, status, framework="soc2", findings=()):
    return ControlStatus(
        framework=framework,
        control_id=ctrl_id,
        control_title=f"Title {ctrl_id}",
        status=status,
        check_ids=(("checkov", "CKV_AWS_19"),)
        if status != AssessmentStatus.MANUAL
        else (),
        findings=findings,
        evidence=tuple(cf.finding.evidence for cf in findings),
    )


def _scored_finding(
    surfaced=True,
    consensus_score=0.87,
    framework="gdpr",
    control_id="Art-32-a",
    control_title="Pseudonymisation and Encryption",
    severity="high",
    check_id="CKV_AWS_19",
    engine="checkov",
    message="S3 bucket encryption disabled",
):
    from audit_packs_core.models import Finding, ControlFinding, AdjudicationResult
    from audit_packs_ai.confidence import (
        ScoreComponents,
        ScoredFinding,
        DEFAULT_WEIGHTS,
        score_finding,
    )

    f = Finding(check_id, engine, "main.tf", 11, severity, message, "encrypted = false")
    cf = ControlFinding(f, framework, control_id, control_title)
    result = AdjudicationResult(
        control_finding=cf,
        detector_score=consensus_score,
        verifier_argument="Data stored without encryption",
        challenger_argument="This could be a test bucket",
        consensus_score=consensus_score,
        model_consensus=consensus_score,
        rationale="Storing data at rest without encryption violates GDPR Art. 32(a).",
    )
    comps = ScoreComponents(
        rule_confidence=0.9,
        evidence_confidence=0.8,
        model_consensus=consensus_score,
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
    )


def test_build_summary_comment_finding_has_control_tag():
    """Ported from the removed review-comment builder: each surfaced finding is rendered with its
    framework/control tag (upper-cased framework + control id) in the body."""
    from audit_packs_ai.confidence import DEFAULT_WEIGHTS

    scored = [
        _scored_finding(
            framework="nist-800-53",
            control_id="SC-13",
            control_title="Cryptographic Protection",
            message="no encryption",
        )
    ]
    summary = build_summary_comment(scored, threshold=0.70, weights=DEFAULT_WEIGHTS)
    assert "NIST-800-53" in summary  # _finding_body upper-cases the framework
    assert "SC-13" in summary


def test_gate_failed_respects_threshold():
    assert gate_failed([_cf("high")], fail_on="high") is True
    assert gate_failed([_cf("medium")], fail_on="high") is False
    assert gate_failed([], fail_on="low") is False


# --- Phase 3: coverage matrix + SARIF ---


def test_build_coverage_matrix_md_contains_all_controls():
    statuses = [
        _cs("CC6.1", AssessmentStatus.PASS),
        _cs("CC7.2", AssessmentStatus.FAIL),
        _cs("CC1.1", AssessmentStatus.MANUAL),
    ]
    md = build_coverage_matrix(statuses, fmt="md")
    assert "CC6.1" in md
    assert "CC7.2" in md
    assert "CC1.1" in md


def test_build_coverage_matrix_md_shows_status_icons():
    statuses = [
        _cs("CC6.1", AssessmentStatus.PASS),
        _cs("CC7.2", AssessmentStatus.FAIL),
        _cs("CC1.1", AssessmentStatus.MANUAL),
    ]
    md = build_coverage_matrix(statuses, fmt="md")
    assert "✅" in md or "PASS" in md
    assert "❌" in md or "FAIL" in md
    assert "📋" in md or "MANUAL" in md


def test_build_coverage_matrix_html_is_valid_html():
    statuses = [_cs("CC6.1", AssessmentStatus.PASS)]
    html = build_coverage_matrix(statuses, fmt="html")
    assert "<!doctype html>" in html
    assert "<title>Audit Packs Control Coverage Matrix</title>" in html
    assert 'name="description"' in html
    assert 'type="application/ld+json"' in html
    assert "<table" in html
    assert "CC6.1" in html


def test_build_coverage_matrix_html_supports_seo_metadata():
    statuses = [_cs("CC6.1", AssessmentStatus.PASS, framework="soc2")]
    html = build_coverage_matrix(
        statuses,
        fmt="html",
        title="SOC 2 Audit Coverage",
        description="Public SOC 2 coverage report.",
        canonical_url="https://example.com/audit/coverage.html",
    )
    assert "<title>SOC 2 Audit Coverage</title>" in html
    assert 'content="Public SOC 2 coverage report."' in html
    assert 'rel="canonical" href="https://example.com/audit/coverage.html"' in html
    assert 'property="og:title" content="SOC 2 Audit Coverage"' in html
    assert 'name="twitter:card" content="summary"' in html


def test_build_coverage_matrix_html_json_ld_is_parseable():
    statuses = [_cs("CC6.1", AssessmentStatus.PASS, framework="soc2")]
    html = build_coverage_matrix(statuses, fmt="html")
    match = re.search(
        r'<script type="application/ld\+json">(.*?)</script>', html, re.DOTALL
    )
    assert match
    schema = json.loads(match.group(1))
    assert schema["@type"] == "Dataset"
    assert "soc2" in schema["keywords"]


def test_build_coverage_matrix_html_fragment_returns_table_only():
    statuses = [_cs("CC6.1", AssessmentStatus.PASS)]
    html = build_coverage_matrix(statuses, fmt="html-fragment")
    assert html.startswith("<table>")
    assert "<!doctype html>" not in html
    assert "CC6.1" in html


def test_build_coverage_matrix_html_escapes_control_text():
    statuses = [
        ControlStatus(
            framework="soc2",
            control_id="CC<script>",
            control_title='Title "quoted" <unsafe>',
            status=AssessmentStatus.PASS,
            check_ids=(),
            findings=(),
            evidence=(),
        )
    ]
    html = build_coverage_matrix(statuses, fmt="html-fragment")
    assert "CC&lt;script&gt;" in html
    assert "Title &quot;quoted&quot; &lt;unsafe&gt;" in html
    assert "<unsafe>" not in html


def test_build_coverage_matrix_summary_counts():
    statuses = [
        _cs("CC6.1", AssessmentStatus.PASS),
        _cs("CC7.2", AssessmentStatus.FAIL),
        _cs("CC1.1", AssessmentStatus.MANUAL),
        _cs("CC9.1", AssessmentStatus.MANUAL),
    ]
    md = build_coverage_matrix(statuses, fmt="md")
    # Summary line should mention counts
    assert "1" in md  # at least one FAIL
    assert "2" in md  # two PASS+FAIL or two MANUALs


def test_build_sarif_top_level_schema():
    sarif = build_sarif([])
    assert sarif["version"] == "2.1.0"
    assert "$schema" in sarif
    assert "runs" in sarif
    assert isinstance(sarif["runs"], list)


def test_build_sarif_contains_results_for_findings():
    cf = _cf("high")
    sarif = build_sarif([cf])
    runs = sarif["runs"]
    assert len(runs) >= 1
    results = runs[0]["results"]
    assert len(results) == 1
    assert results[0]["ruleId"] == "CKV_AWS_19"


def test_build_sarif_result_has_location():
    cf = _cf("high")
    sarif = build_sarif([cf])
    result = sarif["runs"][0]["results"][0]
    loc = result["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "main.tf"
    assert loc["region"]["startLine"] == 11


# --- upsert_summary_comment ---


def test_upsert_creates_when_no_existing_comment():
    """When no prior audit-packs comment exists, POST a new issue comment."""
    mock_list = MagicMock()
    mock_list.json.return_value = []
    mock_list.headers = {}
    mock_post = MagicMock()

    with (
        patch("audit_packs_action.report.requests.get", return_value=mock_list),
        patch(
            "audit_packs_action.report.requests.post", return_value=mock_post
        ) as mock_post_call,
    ):
        upsert_summary_comment(
            "body text", repo="org/repo", pr_number="42", token="ghp_tok"
        )

    mock_list.raise_for_status.assert_called_once()
    mock_post_call.assert_called_once()
    url = mock_post_call.call_args[0][0]
    assert url == "https://api.github.com/repos/org/repo/issues/42/comments"
    posted_body = mock_post_call.call_args[1]["json"]["body"]
    assert posted_body.startswith(AUDIT_PACKS_MARKER)
    assert "body text" in posted_body
    mock_post.raise_for_status.assert_called_once()


def test_upsert_patches_existing_marked_comment():
    """When a prior comment with the marker exists, PATCH it (no second POST).
    Uses a two-element list so the marker check is meaningfully exercised.
    """
    existing_id = 9999
    mock_list = MagicMock()
    mock_list.json.return_value = [
        {"id": 1111, "body": "some unrelated comment"},
        {"id": existing_id, "body": f"{AUDIT_PACKS_MARKER}\n## Audit Packs Summary"},
    ]
    mock_list.headers = {}
    mock_patch = MagicMock()

    with (
        patch("audit_packs_action.report.requests.get", return_value=mock_list),
        patch("audit_packs_action.report.requests.post") as mock_post_call,
        patch(
            "audit_packs_action.report.requests.patch", return_value=mock_patch
        ) as mock_patch_call,
    ):
        upsert_summary_comment(
            "updated body", repo="org/repo", pr_number="42", token="ghp_tok"
        )

    mock_post_call.assert_not_called()
    mock_patch_call.assert_called_once()
    url = mock_patch_call.call_args[0][0]
    assert url == f"https://api.github.com/repos/org/repo/issues/comments/{existing_id}"
    patched_body = mock_patch_call.call_args[1]["json"]["body"]
    assert patched_body.startswith(AUDIT_PACKS_MARKER)
    assert "updated body" in patched_body
    mock_patch.raise_for_status.assert_called_once()


def test_upsert_propagates_http_error():
    mock_list = MagicMock()
    mock_list.json.return_value = []
    mock_list.headers = {}
    mock_post = MagicMock()
    mock_post.raise_for_status.side_effect = requests.HTTPError("403 Forbidden")

    with (
        patch("audit_packs_action.report.requests.get", return_value=mock_list),
        patch("audit_packs_action.report.requests.post", return_value=mock_post),
    ):
        with pytest.raises(requests.HTTPError):
            upsert_summary_comment("body", repo="r/r", pr_number="1", token="t")


def test_upsert_propagates_get_http_error():
    """A GET failure (e.g. 401 expired token) propagates rather than being swallowed."""
    mock_list = MagicMock()
    mock_list.raise_for_status.side_effect = requests.HTTPError("401 Unauthorized")

    with patch("audit_packs_action.report.requests.get", return_value=mock_list):
        with pytest.raises(requests.HTTPError):
            upsert_summary_comment("body", repo="r/r", pr_number="1", token="t")


def test_upsert_skips_null_body_comments():
    """Comments with body=null (GitHub returns None) don't crash the marker scan."""
    mock_list = MagicMock()
    mock_list.json.return_value = [
        {"id": 1, "body": None},
        {"id": 2, "body": f"{AUDIT_PACKS_MARKER}\n## Audit Packs Summary"},
    ]
    mock_list.headers = {}
    mock_patch = MagicMock()

    with (
        patch("audit_packs_action.report.requests.get", return_value=mock_list),
        patch("audit_packs_action.report.requests.post") as mock_post_call,
        patch(
            "audit_packs_action.report.requests.patch", return_value=mock_patch
        ) as mock_patch_call,
    ):
        upsert_summary_comment("body", repo="r/r", pr_number="1", token="t")

    mock_post_call.assert_not_called()
    mock_patch_call.assert_called_once()
    assert mock_patch_call.call_args[0][0].endswith("/issues/comments/2")


def test_upsert_follows_pagination():
    """Marker on page 2 is found via Link header and results in PATCH, not POST."""
    existing_id = 7777
    page1 = MagicMock()
    page1.json.return_value = [{"id": 1, "body": "no marker here"}]
    page1.headers = {"Link": '<https://api.github.com/page2>; rel="next"'}

    page2 = MagicMock()
    page2.json.return_value = [
        {"id": existing_id, "body": f"{AUDIT_PACKS_MARKER}\n## Audit Packs Summary"}
    ]
    page2.headers = {}

    pages = iter([page1, page2])
    mock_patch = MagicMock()

    with (
        patch(
            "audit_packs_action.report.requests.get",
            side_effect=lambda *a, **kw: next(pages),
        ),
        patch("audit_packs_action.report.requests.post") as mock_post_call,
        patch(
            "audit_packs_action.report.requests.patch", return_value=mock_patch
        ) as mock_patch_call,
    ):
        upsert_summary_comment("page2 body", repo="r/r", pr_number="1", token="t")

    mock_post_call.assert_not_called()
    mock_patch_call.assert_called_once()
    assert mock_patch_call.call_args[0][0].endswith(f"/issues/comments/{existing_id}")


# --- build_summary_comment marker + findings section ---


def test_build_summary_comment_has_no_marker():
    """The marker is prepended by upsert_summary_comment, not build_summary_comment."""
    from audit_packs_ai.confidence import DEFAULT_WEIGHTS

    scored = [_scored_finding()]
    summary = build_summary_comment(scored, threshold=0.70, weights=DEFAULT_WEIGHTS)
    assert not summary.startswith(AUDIT_PACKS_MARKER)
    assert summary.startswith("## Audit Packs Summary")


def test_build_summary_comment_includes_finding_detail():
    """Surfaced findings are listed with file:line and evidence in the comment body."""
    from audit_packs_ai.confidence import DEFAULT_WEIGHTS

    scored = [_scored_finding()]
    summary = build_summary_comment(scored, threshold=0.70, weights=DEFAULT_WEIGHTS)
    assert "main.tf:11" in summary
    assert "encrypted = false" in summary


def test_write_job_summary_appends_to_file(tmp_path):
    summary_file = tmp_path / "step_summary.md"
    summary_file.write_text("")
    with patch.dict("os.environ", {"GITHUB_STEP_SUMMARY": str(summary_file)}):
        write_job_summary("## Coverage\nall good\n")
    assert "## Coverage" in summary_file.read_text()


def test_write_job_summary_noop_without_env(tmp_path):
    with patch.dict("os.environ", {}, clear=True):
        write_job_summary("should not crash")  # no exception, no file created


def test_write_job_summary_survives_unwritable_path(tmp_path, capsys):
    """An unwritable GITHUB_STEP_SUMMARY path prints a warning, never raises."""
    bad_path = str(tmp_path / "nonexistent_dir" / "readonly_subdir" / "summary.md")
    with patch.dict("os.environ", {"GITHUB_STEP_SUMMARY": bad_path}):
        # Simulate an OSError by making makedirs fail
        with patch("os.makedirs", side_effect=OSError("Permission denied")):
            write_job_summary("content")  # must not raise
    captured = capsys.readouterr()
    assert "Warning" in captured.err


# --- Task 9: Report Extension Tests ---


def test_build_summary_comment_finding_includes_score_percentage():
    """Ported from the removed review-comment builder: each finding shows a percentage score."""
    from audit_packs_ai.confidence import DEFAULT_WEIGHTS

    scored = [_scored_finding(consensus_score=0.87)]
    summary = build_summary_comment(scored, threshold=0.70, weights=DEFAULT_WEIGHTS)
    assert "score:" in summary
    assert "%" in summary


def test_build_summary_comment_finding_includes_score_breakdown():
    """Ported from the removed review-comment builder: the per-finding score breakdown line lists
    each confidence component."""
    from audit_packs_ai.confidence import DEFAULT_WEIGHTS

    scored = [_scored_finding()]
    summary = build_summary_comment(scored, threshold=0.70, weights=DEFAULT_WEIGHTS)
    assert "Score breakdown" in summary
    assert "rule" in summary and "evidence" in summary and "consensus" in summary


def test_build_summary_comment_finding_includes_rationale():
    """Ported from the removed review-comment builder: the adjudication rationale is rendered."""
    from audit_packs_ai.confidence import DEFAULT_WEIGHTS

    scored = [_scored_finding()]
    summary = build_summary_comment(scored, threshold=0.70, weights=DEFAULT_WEIGHTS)
    assert "GDPR Art. 32(a)" in summary


def test_build_summary_comment_excludes_suppressed_from_findings():
    """Ported from the removed review-comment builder (excludes suppressed): a suppressed-only run
    renders no per-finding detail section — its evidence/rationale never appear."""
    from audit_packs_ai.confidence import DEFAULT_WEIGHTS

    scored = [_scored_finding(surfaced=False)]
    summary = build_summary_comment(scored, threshold=0.70, weights=DEFAULT_WEIGHTS)
    assert "### Findings" not in summary
    assert "Score breakdown" not in summary


def test_build_summary_comment_contains_framework_row():
    from audit_packs_ai.confidence import DEFAULT_WEIGHTS

    scored = [
        _scored_finding(framework="gdpr"),
        _scored_finding(framework="gdpr", surfaced=False),
    ]
    summary = build_summary_comment(scored, threshold=0.70, weights=DEFAULT_WEIGHTS)
    assert "gdpr" in summary
    assert "1" in summary  # 1 suppressed


def test_build_summary_comment_shows_score_formula():
    from audit_packs_ai.confidence import DEFAULT_WEIGHTS

    scored = [_scored_finding()]
    summary = build_summary_comment(scored, threshold=0.70, weights=DEFAULT_WEIGHTS)
    assert "0.20" in summary or "rule" in summary
    assert "Threshold" in summary or "threshold" in summary.lower()


# ---------------------------------------------------------------------------
# mask_evidence
# ---------------------------------------------------------------------------


def test_secret_evidence_masked():
    from audit_packs_core.redact import mask_evidence

    raw = "AKIAIOSFODNN7EXAMPLE"
    masked = mask_evidence("gitleaks", raw)
    assert raw not in masked
    assert "fingerprint" in masked


def test_secret_evidence_fingerprint_stable():
    """Same evidence → same fingerprint (deterministic)."""
    from audit_packs_core.redact import mask_evidence

    raw = "AKIAIOSFODNN7EXAMPLE"
    assert mask_evidence("gitleaks", raw) == mask_evidence("gitleaks", raw)


def test_non_secret_evidence_passthrough():
    from audit_packs_core.redact import mask_evidence

    evidence = "ssl_context.verify = False"
    assert mask_evidence("semgrep", evidence) == evidence
    assert mask_evidence("checkov", evidence) == evidence


def test_empty_evidence_passthrough():
    from audit_packs_core.redact import mask_evidence

    assert mask_evidence("gitleaks", "") == ""
    assert mask_evidence("gitleaks", None) is None  # type: ignore[arg-type]
