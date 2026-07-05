import logging

from audit_packs_core.models import Finding, PathNode

log = logging.getLogger(__name__)

_LEVEL_TO_SEVERITY = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "low",
}
_PROP_TO_SEVERITY = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "INFO": "low",
}
_CONFIDENCE_MAP = {"HIGH": 0.9, "MEDIUM": 0.6, "LOW": 0.3}


def _extract_evidence_path(result: dict) -> tuple[PathNode, ...]:
    """Parse codeFlows[0].threadFlows[0].locations into PathNode tuples."""
    code_flows = result.get("codeFlows", [])
    if not code_flows:
        return ()
    thread_flows = code_flows[0].get("threadFlows", [])
    if not thread_flows:
        return ()
    locations = thread_flows[0].get("locations", [])
    nodes = []
    for loc_entry in locations:
        loc = loc_entry.get("location", {})
        phys = loc.get("physicalLocation", {})
        uri = phys.get("artifactLocation", {}).get("uri", "")
        line = phys.get("region", {}).get("startLine", 0)
        snippet = phys.get("region", {}).get("snippet", {}).get("text", "")
        description = loc.get("message", {}).get("text", "")
        nodes.append(
            PathNode(file=uri, line=int(line), snippet=snippet, description=description)
        )
    return tuple(nodes)


def _normalize_rule_id(rule_id: str, engine: str) -> str:
    """Strip leading namespace from semgrep rule IDs, keeping the last two segments.

    e.g. 'org.rules.no-tls-verify' → 'rules.no-tls-verify'
         'no-tls-verify'           → 'no-tls-verify'

    Keeping two segments instead of one prevents collisions between rules that share
    a final segment but differ in their sub-namespace (e.g. 'python.no-tls-verify'
    vs 'go.no-tls-verify' would both collapse to 'no-tls-verify' with single-segment
    stripping). Only applied for semgrep — other engines use their own ID schemes.
    """
    if engine == "semgrep" and "." in rule_id:
        parts = rule_id.split(".")
        return ".".join(parts[-2:])
    return rule_id


def sarif_to_findings(sarif: dict, engine: str) -> list[Finding]:
    findings: list[Finding] = []
    # Track raw_id → normalized_id to warn on collisions within this SARIF run.
    _seen: dict[str, str] = {}
    for run in sarif.get("runs", []):
        for res in run.get("results", []):
            locs = res.get("locations", [])
            if not locs:
                continue
            phys = locs[0].get("physicalLocation", {})
            path = phys.get("artifactLocation", {}).get("uri", "")
            line = phys.get("region", {}).get("startLine", 1)
            msg = res.get("message", {}).get("text", "")
            snippet = phys.get("region", {}).get("snippet", {}).get("text", "")
            prop_sev = _PROP_TO_SEVERITY.get(
                res.get("properties", {}).get("severity", "").upper()
            )
            level_sev = _LEVEL_TO_SEVERITY.get(res.get("level", "warning"), "medium")
            evidence_path = _extract_evidence_path(res)

            raw_id = res.get("ruleId", "")
            check_id = _normalize_rule_id(raw_id, engine)
            if raw_id and check_id in _seen and _seen[check_id] != raw_id:
                log.warning(
                    "Rule ID collision after normalization: %r and %r both map to %r "
                    "(engine=%s). Findings may be misattributed.",
                    _seen[check_id],
                    raw_id,
                    check_id,
                    engine,
                )
            _seen[check_id] = raw_id

            findings.append(
                Finding(
                    check_id=check_id,
                    engine=engine,
                    file=path,
                    line=int(line),
                    severity=prop_sev or level_sev,
                    message=msg,
                    evidence=snippet or msg,
                    evidence_path=evidence_path,
                )
            )
    return findings


def extract_rule_confidences(sarif: dict, engine: str = "") -> dict[str, float]:
    """Return {rule_id → confidence_score} from SARIF tool rule metadata.

    The engine parameter must match the value passed to sarif_to_findings so that
    the keys in the returned dict align with Finding.check_id values.
    """
    confidences: dict[str, float] = {}
    for run in sarif.get("runs", []):
        rules = run.get("tool", {}).get("driver", {}).get("rules", [])
        for rule in rules:
            rule_id = rule.get("id", "")
            norm_id = _normalize_rule_id(rule_id, engine)
            conf_str = rule.get("properties", {}).get("confidence", "")
            if conf_str.upper() in _CONFIDENCE_MAP:
                confidences[norm_id] = _CONFIDENCE_MAP[conf_str.upper()]
    return confidences
