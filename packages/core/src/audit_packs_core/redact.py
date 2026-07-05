"""Evidence redaction helpers.

Secret-detection engines (gitleaks) must never republish raw secrets in reports,
PR comments, OSCAL output, or any other sink. Replace the raw text with a stable
fingerprint so findings stay correlatable without leaking the value.
"""

from __future__ import annotations

import hashlib

_SECRET_ENGINES: frozenset[str] = frozenset({"gitleaks"})


def mask_evidence(engine: str, evidence: str) -> str:
    """Return a safe representation of ``evidence`` for the given ``engine``.

    For secret-detection engines the raw text is replaced with a SHA-256
    fingerprint.  For all other engines the value is returned unchanged.
    """
    if engine in _SECRET_ENGINES and evidence:
        digest = hashlib.sha256(evidence.encode()).hexdigest()[:12]
        return f"[secret redacted — fingerprint {digest}]"
    return evidence
