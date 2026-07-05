#!/usr/bin/env python3
"""Generate the control-mapping matrix from pack YAML files.

Usage:
    python3 scripts/generate_control_matrix.py          # regenerate docs/CONTROL_MAPPING_MATRIX.md in-place
    python3 scripts/generate_control_matrix.py --stdout # print matrix only
"""

from __future__ import annotations

import argparse
import pathlib
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
PACKS_DIR = ROOT / "packs"
MATRIX_DOC = ROOT / "docs" / "CONTROL_MAPPING_MATRIX.md"
RULES_DIR = ROOT / "rules"
AST_RULES_DIR = ROOT / "ast-rules"

MATRIX_START = "<!-- MATRIX_START -->"
MATRIX_END = "<!-- MATRIX_END -->"

# Engines whose check_id maps to a linkable rules/ file
_SEMGREP_ENGINES = {"semgrep"}
# Engines whose check_id maps to ast-rules/
_AST_ENGINES = {"ast"}


def _semgrep_link(check_id: str) -> str:
    rule_file = RULES_DIR / f"{check_id}.yaml"
    if rule_file.exists():
        return f"[`{check_id}`](../rules/{check_id}.yaml)"
    return f"`{check_id}`"


def _ast_link(check_id: str) -> str:
    rule_name = check_id.lower()
    for f in AST_RULES_DIR.glob("*.py"):
        # match by RULE_ID inside the file quickly
        if rule_name in f.read_text()[:200].lower():
            return f"[`{check_id}`](../ast-rules/{f.name})"
    return f"`{check_id}`"


def _format_mappings(mappings: list[dict]) -> str:
    """Render a list of {engine, check_id} dicts into a markdown cell string."""
    by_engine: dict[str, list[str]] = {}
    for m in mappings:
        eng = m["engine"]
        cid = m["check_id"]
        by_engine.setdefault(eng, []).append(cid)

    parts = []
    for eng, ids in by_engine.items():
        if eng in _SEMGREP_ENGINES:
            id_strs = ", ".join(_semgrep_link(i) for i in ids)
        elif eng in _AST_ENGINES:
            id_strs = ", ".join(_ast_link(i) for i in ids)
        else:
            id_strs = ", ".join(f"`{i}`" for i in ids)
        parts.append(f"*{eng}*: {id_strs}")
    return "<br>".join(parts)


def _load_yaml(path: pathlib.Path) -> dict:
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _load_nist() -> dict[str, dict]:
    """Return {control_id: {'title': str, 'mappings': [...]}} from the NIST pack."""
    data = _load_yaml(PACKS_DIR / "nist-800-53" / "controls.yaml")
    result = {}
    for ctrl in data.get("controls", []):
        result[ctrl["id"]] = {
            "title": ctrl.get("title", ""),
            "mappings": ctrl.get("mappings", []),
        }
    return result


def _generate_nist_section(nist: dict[str, dict]) -> str:
    lines = [
        "#### NIST SP 800-53 Rev 5 (`nist-800-53`)\n",
        "**Reference Ruleset / Standard:** "
        "[NIST SP 800-53 Rev. 5 Controls Reference]"
        "(https://csrc.nist.gov/projects/cprt/controls#/cprt/framework/SP80053R5)\n",
        "| Control ID | Control Title | Automation Status | Mapped Rules / Heuristics |",
        "| --- | --- | --- | --- |",
    ]
    for ctrl_id, ctrl in nist.items():
        mappings = ctrl["mappings"]
        if mappings:
            status = "✅ **Automated**"
            mapped = _format_mappings(mappings)
        else:
            status = "❌ **Manual**"
            mapped = "*No automated checks mapped*"
        lines.append(f"| {ctrl_id} | {ctrl['title']} | {status} | {mapped} |")
    return "\n".join(lines)


def _generate_crosswalk_section(pack_path: pathlib.Path, nist: dict[str, dict]) -> str:
    data = _load_yaml(pack_path / "controls.yaml")
    fw_id = data.get("framework", pack_path.name)
    title = data.get("title", fw_id)

    # Try to extract a URL from the title (embedded in parentheses) — use known map
    ref_urls: dict[str, str] = {
        "fedramp": "https://www.fedramp.gov/",
        "gdpr": "https://gdpr-info.eu/",
        "hipaa": "https://www.hhs.gov/hipaa/for-professionals/security/laws-regulations/index.html",
        "iso27001": "https://www.iso.org/standard/27001",
        "org-policy": "",
        "pci-dss": "https://www.pcisecuritystandards.org/",
        "soc2": "https://www.aicpa-cima.com/resources/download/trust-services-criteria",
    }
    url = ref_urls.get(fw_id, "")
    if url:
        ref_line = f"**Reference Ruleset / Standard:** [{title}]({url})\n"
    else:
        ref_line = f"**Reference Ruleset / Standard:** {title}\n"

    lines = [
        f"#### {title} (`{fw_id}`)\n",
        ref_line,
        "| Control ID | Control Title | Automation Status | Mapped Rules / Heuristics |",
        "| --- | --- | --- | --- |",
    ]

    for ctrl in data.get("controls", []):
        ctrl_id = ctrl["id"]
        ctrl_title = ctrl.get("title", "")
        assessment = ctrl.get("assessment", "")
        maps_to = ctrl.get("maps_to") or []

        if assessment == "manual" or not maps_to:
            status = "❌ **Manual**"
            mapped = "*Governance control (requires manual evidence review)*"
        else:
            # Resolve each NIST control and collect its mappings
            all_mappings: list[dict] = []
            nist_refs: list[str] = []
            for nist_id in maps_to:
                nist_ctrl = nist.get(nist_id)
                if not nist_ctrl:
                    continue
                ctrl_mappings = nist_ctrl["mappings"]
                if ctrl_mappings:
                    nist_refs.append(nist_id)
                    all_mappings.extend(ctrl_mappings)

            if all_mappings:
                status = "✅ **Automated**"
                # Collapse duplicate engine+check_id pairs
                seen: set[tuple] = set()
                deduped = []
                for m in all_mappings:
                    key = (m["engine"], m["check_id"])
                    if key not in seen:
                        seen.add(key)
                        deduped.append(m)

                # Group by NIST control for the cell text
                nist_parts = []
                for nist_id in maps_to:
                    nist_ctrl = nist.get(nist_id)
                    if not nist_ctrl or not nist_ctrl["mappings"]:
                        continue
                    nist_parts.append(
                        f"`{nist_id}` ({_format_mappings(nist_ctrl['mappings'])})"
                    )
                mapped = ", ".join(nist_parts)
            else:
                status = "❌ **Manual**"
                mapped = "*No automated checks mapped*"

        lines.append(f"| {ctrl_id} | {ctrl_title} | {status} | {mapped} |")

    return "\n".join(lines)


def generate_matrix() -> str:
    """Generate the full matrix markdown block (between the sentinel markers, exclusive)."""
    nist = _load_nist()

    # Ordered list of packs to render (NIST last as the canonical one)
    pack_order = [
        "fedramp",
        "gdpr",
        "hipaa",
        "iso27001",
        "org-policy",
        "pci-dss",
        "soc2",
    ]

    sections: list[str] = []
    for fw in pack_order:
        pack_path = PACKS_DIR / fw
        if not (pack_path / "controls.yaml").exists():
            continue
        sections.append(_generate_crosswalk_section(pack_path, nist))

    # NIST canonical section
    sections.append(_generate_nist_section(nist))

    return "\n\n\n".join(sections) + "\n"


def update_doc(matrix: str) -> None:
    text = MATRIX_DOC.read_text(encoding="utf-8")
    start_idx = text.index(MATRIX_START)
    end_idx = text.index(MATRIX_END)
    new_text = text[: start_idx + len(MATRIX_START)] + "\n" + matrix + text[end_idx:]
    MATRIX_DOC.write_text(new_text, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--stdout",
        action="store_true",
        help="Print to stdout, don't update docs/CONTROL_MAPPING_MATRIX.md",
    )
    args = parser.parse_args()

    matrix = generate_matrix()
    if args.stdout:
        sys.stdout.write(matrix)
    else:
        update_doc(matrix)
        print(f"Updated {MATRIX_DOC}")


if __name__ == "__main__":
    main()
