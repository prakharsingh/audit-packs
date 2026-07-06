"""E.4: Detector-agent accuracy regression tests."""

from unittest.mock import MagicMock, patch


# ---------------------------------------------------------------------------
# AnnAssign in GDPR-002
# ---------------------------------------------------------------------------


def test_gdpr_ann_assign_detected():
    """Typed annotations (AnnAssign) on PII fields trigger GDPR-002."""
    from audit_packs_evidence.agents import GDPRAgent

    # AnnAssign PII field, no data_subject_id → should fire.
    code = "class UserModel:\n    ssn: str\n"
    agent = GDPRAgent()
    sarif = agent.detect({"user.py": code})
    rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
    assert "GDPR-002" in rule_ids


def test_gdpr_assign_still_detected():
    """Plain class-body Assign nodes with PII fields still trigger GDPR-002."""
    from audit_packs_evidence.agents import GDPRAgent

    # Class-body Assign (not __init__), no data_subject_id → should fire.
    code = "class PatientModel:\n    card_number = ''\n"
    agent = GDPRAgent()
    sarif = agent.detect({"patient.py": code})
    rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
    assert "GDPR-002" in rule_ids


# ---------------------------------------------------------------------------
# AsyncFunctionDef in SOC2-002
# ---------------------------------------------------------------------------


def test_soc2_async_function_checked():
    """async def write functions without logging trigger SOC2-002."""
    from audit_packs_evidence.agents import SOC2Agent

    code = (
        "async def save_record(db, rec):\n"
        "    db.session.add(rec)\n"
        "    await db.session.commit()\n"
    )
    agent = SOC2Agent()
    sarif = agent.detect({"models.py": code})
    rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
    assert "SOC2-002" in rule_ids


def test_soc2_async_function_with_logging_ok():
    """async def write functions WITH logging do NOT trigger SOC2-002."""
    from audit_packs_evidence.agents import SOC2Agent

    code = (
        "import logging\n"
        "logger = logging.getLogger(__name__)\n"
        "async def save_record(db, rec):\n"
        "    db.session.add(rec)\n"
        "    logger.info('saved')\n"
        "    await db.session.commit()\n"
    )
    agent = SOC2Agent()
    sarif = agent.detect({"models.py": code})
    rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
    assert "SOC2-002" not in rule_ids


# ---------------------------------------------------------------------------
# SOC2-001 path-segment matching
# ---------------------------------------------------------------------------


def test_soc2_001_no_false_positive_on_substring():
    """SOC2-001 should NOT trigger when 'deploy' is a substring, not a segment."""
    from audit_packs_evidence.agents import SOC2Agent

    agent = SOC2Agent()
    # 'deployment' is not the same as a 'deploy' directory segment
    sarif = agent.detect({"my_deployment_utils.py": "x = 1\n"})
    rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
    assert "SOC2-001" not in rule_ids


def test_soc2_001_triggers_on_deploy_segment():
    """SOC2-001 triggers when file is inside a 'deploy' directory."""
    from audit_packs_evidence.agents import SOC2Agent

    agent = SOC2Agent()
    sarif = agent.detect({"deploy/release.sh": "set -e\n./run.sh\n"})
    rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
    assert "SOC2-001" in rule_ids


def test_soc2_001_no_false_positive_on_src_scripts():
    """SOC2-001 should NOT flag Python files buried under src/scripts/ (app code, not deployment)."""
    from audit_packs_evidence.agents import SOC2Agent

    agent = SOC2Agent()
    # Exact path pattern from the dubaideals false-positive report
    sarif = agent.detect(
        {
            "packages/scraper/src/scripts/scrapers/talabat-app-scraper/ui2-proxy.py": "#!/usr/bin/env python3\nimport requests\n"
        }
    )
    rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
    assert "SOC2-001" not in rule_ids


def test_soc2_001_triggers_on_top_level_scripts():
    """SOC2-001 still triggers for scripts/ at root (top-level deployment scripts dir)."""
    from audit_packs_evidence.agents import SOC2Agent

    agent = SOC2Agent()
    sarif = agent.detect({"scripts/deploy.sh": "set -e\n./deploy.sh\n"})
    rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
    assert "SOC2-001" in rule_ids


def test_soc2_001_no_false_positive_on_src_infra():
    """SOC2-001 should NOT flag files buried under src/infra/ (app-code tree, not deployment)."""
    from audit_packs_evidence.agents import SOC2Agent

    agent = SOC2Agent()
    sarif = agent.detect(
        {"packages/scraper/src/infra/config.py": "DB_HOST = 'localhost'\n"}
    )
    rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
    assert "SOC2-001" not in rule_ids


def test_soc2_001_triggers_on_top_level_infra():
    """SOC2-001 still triggers for infra/ at repo root (infrastructure-as-code)."""
    from audit_packs_evidence.agents import SOC2Agent

    agent = SOC2Agent()
    sarif = agent.detect({"infra/deploy.sh": "terraform apply\n"})
    rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
    assert "SOC2-001" in rule_ids


# ---------------------------------------------------------------------------
# DataFlowAgent cartesian explosion cap
# ---------------------------------------------------------------------------


def _make_flows(n: int, same_pair: bool = False):
    """Build n mock Flow objects."""
    flows = []
    for i in range(n):
        f = MagicMock()
        f.has_transform = False
        f.source_type = "src" if same_pair else f"src_{i}"
        f.sink_type = "sink" if same_pair else f"sink_{i}"
        f.source_line = i + 1
        f.sink_line = i + 2
        flows.append(f)
    return flows


def test_dataflow_agent_capped():
    """DataFlowAgent emits at most 50 findings per file (100 distinct flows → ≤50)."""
    from audit_packs_evidence.agents import DataFlowAgent

    flows = _make_flows(100, same_pair=False)
    # extract_data_flows is imported inside the method body, so patch at source.
    with patch("audit_packs_core.dataflow.extract_data_flows", return_value=flows):
        agent = DataFlowAgent()
        sarif = agent.detect({"app.py": "x = 1\n"})
    assert len(sarif["runs"][0]["results"]) <= 50


def test_dataflow_agent_dedupes_same_pair():
    """DataFlowAgent emits only one finding per (source_type, sink_type) pair."""
    from audit_packs_evidence.agents import DataFlowAgent

    flows = _make_flows(10, same_pair=True)
    with patch("audit_packs_core.dataflow.extract_data_flows", return_value=flows):
        agent = DataFlowAgent()
        sarif = agent.detect({"app.py": "x = 1\n"})
    assert len(sarif["runs"][0]["results"]) == 1


# ---------------------------------------------------------------------------
# package.json "x" version wildcard regex — tested via Nist80053Agent
# ---------------------------------------------------------------------------


def test_package_json_x_version_detected():
    """1.x, 1.2.x, and standalone x version strings are flagged."""
    from audit_packs_evidence.agents import Nist80053Agent

    agent = Nist80053Agent()
    for ver in ("1.x", "1.2.x", "x"):
        content = f'{{"dependencies": {{"lodash": "{ver}"}}}}'
        sarif = agent.detect({"package.json": content})
        rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
        assert "NIST-800-53-001" in rule_ids, f"Expected finding for version {ver!r}"


def test_package_json_x_no_false_positive():
    """Package names containing 'x' (axios, express) don't falsely trigger."""
    from audit_packs_evidence.agents import Nist80053Agent

    agent = Nist80053Agent()
    content = '{"dependencies": {"axios": "1.4.0", "express": "4.18.2"}}'
    sarif = agent.detect({"package.json": content})
    rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
    assert "NIST-800-53-001" not in rule_ids


# ---------------------------------------------------------------------------
# evidence.py pagination and empty commit message
# ---------------------------------------------------------------------------


def test_fetch_pr_context_pagination():
    """fetch_pr_context fetches up to 100 commits and returns the last 5 subjects."""
    from audit_packs_evidence.evidence import fetch_pr_context

    calls = []
    # Simulate 7 commits — the last 5 should be returned
    all_commits = [{"commit": {"message": f"commit {i}"}} for i in range(1, 8)]

    def fake_get(url, headers, timeout=15, params=None):
        calls.append((url, params))
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        if url.endswith("/commits"):
            resp.json.return_value = all_commits
        else:
            resp.json.return_value = {"body": "pr body"}
        return resp

    with patch("audit_packs_evidence.evidence.requests.get", side_effect=fake_get):
        ctx = fetch_pr_context("owner/repo", "42", "tok")

    commits_call = next(c for c in calls if "/commits" in c[0])
    assert commits_call[1] == {"per_page": 100}
    # Must return the LAST 5 subjects, not the first 5
    assert ctx.commit_messages == (
        "commit 3",
        "commit 4",
        "commit 5",
        "commit 6",
        "commit 7",
    )


def test_fetch_pr_context_empty_commit_message():
    """fetch_pr_context does not crash when a commit has an empty message."""
    from audit_packs_evidence.evidence import fetch_pr_context

    def fake_get(url, headers, timeout=15, params=None):
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        if url.endswith("/commits"):
            resp.json.return_value = [{"commit": {"message": ""}}]
        else:
            resp.json.return_value = {"body": ""}
        return resp

    with patch("audit_packs_evidence.evidence.requests.get", side_effect=fake_get):
        ctx = fetch_pr_context("owner/repo", "42", "tok")
    assert ctx.commit_messages == ("",)
