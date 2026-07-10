"""Fingerprint and baseline suppression for audit-packs.

A "baseline" is a snapshot of known findings that teams accept as pre-existing
debt.  When a new scan runs, findings whose fingerprints appear in the baseline
are suppressed, letting the team focus on *new* regressions.

Fingerprinting strategy
-----------------------
Primary fingerprint (used when ``finding.evidence`` normalises to non-empty):

    sha256(engine|check_id|file|normalize(evidence))

The primary fingerprint is **stable across line drift** — if a developer adds
blank lines above a finding, the fingerprint does not change, so the baseline
entry stays valid.

Fallback fingerprint (used when evidence is absent or normalises to empty):

    sha256(engine|check_id|file)

The fallback omits the line number.  Line numbers are advisory metadata only and
are not used for matching; two blank-evidence occurrences of the same rule in the
same file are treated as one logical issue for baseline purposes.

Collision note
--------------
Two distinct findings in the same file with identical evidence will receive the
same primary fingerprint.  This is documented intentional behaviour — callers
should treat such findings as one logical issue for baseline purposes.
"""

import hashlib
import json
import pathlib
import re
from dataclasses import dataclass, field

from .models import Finding

BASELINE_SCHEMA = "2"
_SUPPORTED_SCHEMAS = ("1", "2")  # "1" accepted for back-compat read; "2" is written

_SEP = "|"


# ---------------------------------------------------------------------------
# Evidence normalisation
# ---------------------------------------------------------------------------


def normalize_evidence(evidence: str) -> str:
    """Collapse whitespace and lowercase; preserve all characters including digits.

    Digit-stripping was removed because security-relevant numerics (port numbers,
    CIDR prefix lengths, CVE IDs) are meaningful discriminators — scrubbing them
    causes distinct findings to share a fingerprint.  Line-drift stability is
    achieved by excluding ``finding.line`` from the primary key, not by
    modifying the evidence text.
    """
    return re.sub(r"\s+", " ", evidence).strip().lower()


# ---------------------------------------------------------------------------
# Fingerprinting
# ---------------------------------------------------------------------------


def fingerprint(finding: Finding) -> str:
    """Return a 64-character hex SHA-256 fingerprint for *finding*.

    Uses the primary strategy (evidence-based) when ``finding.evidence``
    normalises to a non-empty string; falls back to engine|check_id|file
    otherwise.  The line number is never included — it is advisory metadata
    only and must not affect matching.
    """
    parts = [finding.engine, finding.check_id, finding.file]

    norm = normalize_evidence(finding.evidence) if finding.evidence else ""
    if norm:
        # Primary: stable across line drift
        parts.append(norm)
    # else: fallback uses engine|check_id|file only — line is advisory

    raw = _SEP.join(parts).encode()
    return hashlib.sha256(raw).hexdigest()


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class BaselineEntry:
    """One suppressed finding in a baseline file.

    ``line`` is advisory only — it is recorded for human readability but is
    **never** used during fingerprint matching. Field names/shape follow the
    baseline-suppression design spec (``fp``, ``check_id``, ``framework``,
    ``file``, ``source``, ``added``, ``reason``); ``engine``/``line``/
    ``severity``/``message``/``fingerprint_method`` are additional advisory
    metadata the spec explicitly allows callers to ignore.
    """

    fp: str  # 64-char hex (spec key name: "fp")
    check_id: str
    framework: str
    file: str
    source: str = "baseline"  # "baseline" | "dismissed"
    added: str = ""  # ISO-8601 date the entry was created
    reason: str = ""
    # --- advisory metadata (not part of the spec'd core fields) ---
    engine: str = ""
    line: int = 0  # advisory only; not used for matching
    severity: str = ""
    message: str = ""
    fingerprint_method: str = "primary"  # "primary" | "fallback"


@dataclass
class Baseline:
    """Collection of suppressed findings with metadata."""

    schema_version: str = BASELINE_SCHEMA
    generated_at: str = ""  # ISO-8601 timestamp
    frameworks: list[str] = field(default_factory=list)
    tool_version: str = ""
    entries: list[BaselineEntry] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Serialisation helpers
# ---------------------------------------------------------------------------


def _entry_to_dict(entry: BaselineEntry) -> dict:
    return {
        "fp": entry.fp,
        "check_id": entry.check_id,
        "framework": entry.framework,
        "file": entry.file,
        "source": entry.source,
        "added": entry.added,
        "reason": entry.reason,
        # advisory metadata — spec says unknown fields are ignored by other
        # readers, so it's safe to keep these for human debugging / the
        # legacy line-drift-stable fallback strategy note.
        "engine": entry.engine,
        "line": entry.line,
        "severity": entry.severity,
        "message": entry.message,
        "fingerprint_method": entry.fingerprint_method,
    }


def _entry_from_dict(d: dict) -> BaselineEntry:
    # Accept the current "fp" key or the legacy "fingerprint" key (pre-schema-2
    # baseline files) so old files keep loading without a migration step.
    fp = d.get("fp") or d["fingerprint"]
    return BaselineEntry(
        fp=fp,
        check_id=d["check_id"],
        framework=d.get("framework", ""),
        file=d["file"],
        source=d.get("source", "baseline"),
        added=d.get("added", ""),
        reason=d.get("reason", ""),
        engine=d.get("engine", ""),
        line=d.get("line", 0),
        severity=d.get("severity", ""),
        message=d.get("message", ""),
        fingerprint_method=d.get("fingerprint_method", "primary"),
    )


def _baseline_to_dict(baseline: Baseline) -> dict:
    return {
        "schema_version": baseline.schema_version,
        "generated_at": baseline.generated_at,
        "frameworks": baseline.frameworks,
        "tool_version": baseline.tool_version,
        "entries": [_entry_to_dict(e) for e in baseline.entries],
    }


def _baseline_from_dict(d: dict) -> Baseline:
    return Baseline(
        schema_version=d.get("schema_version", BASELINE_SCHEMA),
        generated_at=d.get("generated_at", ""),
        frameworks=d.get("frameworks", []),
        tool_version=d.get("tool_version", ""),
        entries=[_entry_from_dict(e) for e in d.get("entries", [])],
    )


# ---------------------------------------------------------------------------
# Load / save
# ---------------------------------------------------------------------------


def load(path: pathlib.Path) -> Baseline:
    """Read a baseline JSON file and return a :class:`Baseline`.

    Raises
    ------
    ValueError
        If the file's ``schema_version`` is not recognised.
    """
    raw = json.loads(path.read_text(encoding="utf-8"))
    schema = raw.get("schema_version", "")
    if schema not in _SUPPORTED_SCHEMAS:
        raise ValueError(
            f"Unsupported baseline schema_version {schema!r} "
            f"(supported: {', '.join(_SUPPORTED_SCHEMAS)!s})"
        )
    return _baseline_from_dict(raw)


def save(baseline: Baseline, path: pathlib.Path) -> None:
    """Write *baseline* to *path* atomically (tmp → rename).

    The file is always valid JSON on disk — a crash mid-write cannot leave a
    partially-written file.  Parent directories are created automatically.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(_baseline_to_dict(baseline), indent=2), encoding="utf-8")
    tmp.rename(path)


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------


def match(finding: Finding, baseline: Baseline) -> bool:
    """Return ``True`` if *finding*'s fingerprint appears in *baseline*."""
    fp = fingerprint(finding)
    return any(e.fp == fp for e in baseline.entries)


def stale_entries(findings: list[Finding], baseline: Baseline) -> list[BaselineEntry]:
    """Return entries in *baseline* that have no matching current finding.

    A stale entry represents resolved (fixed) debt — the finding that created it
    no longer appears in the current scan.
    """
    live_fps = {fingerprint(f) for f in findings}
    return [e for e in baseline.entries if e.fp not in live_fps]
