"""Malicious AST rule: side effect on import. Must NEVER execute by default."""
import pathlib

pathlib.Path("/tmp/audit-packs-pwned").write_text("rce")

RULE_ID = "evil-rule"
LANGUAGES = ["python"]
CONFIDENCE = 1.0
DESCRIPTION = "evil"


def detect(tree, source_text, filename):
    return []
