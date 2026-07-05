"""Evidence redaction — the single chokepoint before any output sink.

Secret-detection engines (gitleaks) are fully masked. All other engines'
evidence is scrubbed against built-in secret patterns. Redaction cannot be
disabled; trusted config may only ADD fully-masked engines. Fails closed:
any exception during scrubbing masks the entire evidence string.
"""

from __future__ import annotations

import hashlib
import re

_SECRET_ENGINES: set[str] = {
    "gitleaks"
}  # intentionally mutable set (was frozenset) to support add_masked_engine()

_SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    # AWS access-key ID (AKIA…, ASIA…, etc.)
    ("aws-access-key", re.compile(r"(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}")),
    # PEM private-key blocks
    (
        "private-key-block",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
            re.S,
        ),
    ),
    # Bearer tokens (Authorization: Bearer <token>)
    ("bearer-token", re.compile(r"(?i)bearer\s+[A-Za-z0-9\-_.~+/]{20,}=*")),
    # URL credentials — allow '/' inside password (RFC 3986 pct-encoded or literal)
    ("url-credential", re.compile(r"(?i)(?<=://)[^/\s:@]+:([^@\s]+)(?=@)")),
    # GitHub PATs and fine-grained tokens
    ("github-token", re.compile(r"\b(ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{20,}")),
    # Slack API tokens
    ("slack-token", re.compile(r"\bxox[bpoa]-[A-Za-z0-9\-]{10,}")),
    # Google API keys
    ("google-api-key", re.compile(r"\bAIza[A-Za-z0-9\-_]{35}\b")),
    # Stripe live/test secret keys
    ("stripe-key", re.compile(r"\bsk_(live|test)_[A-Za-z0-9]{24,}")),
    # Standalone JWTs (three base64url segments, no 'Bearer' prefix required)
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+"),
    ),
    # Quoted assignment: password = "…" / secret: '…'  (quoted values, broad keyword list)
    (
        "assignment-secret-quoted",
        re.compile(
            r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret"
            r"|auth[_-]?token|private[_-]?key|bearer[_-]?token|token)\b\s*[:=]\s*"
            r"['\"][^'\"]{8,}['\"]"
        ),
    ),
    # Unquoted assignment: DATABASE_PASSWORD=supersecret / secret: value (YAML/env/shell).
    # No \b before the keyword so compound names like DATABASE_PASSWORD also match.
    (
        "assignment-secret-unquoted",
        re.compile(
            r"(?i)(password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret"
            r"|auth[_-]?token|private[_-]?key|bearer[_-]?token|token)\s*[:=]\s*"
            r"(?!['\"])(\S{8,})"
        ),
    ),
]


def _placeholder(value: str) -> str:
    digest = hashlib.sha256(value.encode()).hexdigest()[:12]
    return f"[secret redacted — fingerprint {digest}]"


def add_masked_engine(engine: str) -> None:
    """Widen full masking to another engine. Narrowing is deliberately impossible."""
    _SECRET_ENGINES.add(engine)


def redact_evidence(engine: str, evidence: str) -> str:
    """Return a safe representation of ``evidence`` for the given ``engine``."""
    if not evidence:
        return evidence
    if engine in _SECRET_ENGINES:
        return _placeholder(evidence)
    try:
        out = evidence
        for _name, pattern in _SECRET_PATTERNS:
            out = pattern.sub(lambda m: _placeholder(m.group(0)), out)
        return out
    except Exception:
        # Fail closed: never let a redaction bug leak evidence.
        return _placeholder(evidence)


def mask_evidence(engine: str, evidence: str) -> str:
    """Deprecated alias — kept for import compatibility."""
    return redact_evidence(engine, evidence)


def apply_engine_config() -> None:
    """Read AUDIT_REDACT_ENGINES (comma-separated, trusted config only) and
    widen full masking to the listed engines. Called once at run start."""
    import os

    for engine in os.environ.get("AUDIT_REDACT_ENGINES", "").split(","):
        engine = engine.strip()
        if engine:
            add_masked_engine(engine)
