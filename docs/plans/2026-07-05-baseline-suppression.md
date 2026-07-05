# Baseline / Suppression File Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `audit-packs baseline create` snapshots existing findings into a committed `.audit-packs/baseline.json`; later runs suppress them (no PR comments, no gate failure, no LLM adjudication) while counting them in summaries.

**Architecture:** A line-independent finding fingerprint in `audit_packs_core` keys a suppression store (`.audit-packs/baseline.json`, deterministic one-entry-per-line JSON array). A partition step after `map_findings` splits control findings into active vs suppressed; suppressed ones bypass adjudication and are appended to the scored list as synthetic non-surfaced entries so summary counting keeps working. `baseline` is a CLI subcommand alongside the existing `pack` subcommand.

**Tech Stack:** Python 3.11+, pytest (flat `tests/`), uv workspace.

**Spec:** `docs/specs/2026-07-05-baseline-suppression-design.md`

**Execution order note:** Independent of the trust-framework plan. MUST be executed before the feedback-flywheel plan (which consumes `finding_fingerprint` and `SuppressionStore` from Tasks 1–2).

## Global Constraints

- Fingerprint is line-INDEPENDENT: `sha256(check_id | framework | file | sha256(evidence))[:16]`, pipe-joined exactly.
- A malformed baseline file FAILS the run (exit code 2). Never silently ignore or silently suppress-nothing.
- Unknown fields in entries are ignored (forward compatibility).
- Suppressed findings: excluded from PR comments/Slack/Jira and the fail gate; counted in run summary and job summary; INCLUDED in coverage matrix and OSCAL with the suppression reason as a property.
- Suppressed findings must never trigger LLM adjudication calls.
- Store file: `.audit-packs/baseline.json` in the scanned workspace.
- Conventional commits. Run tests with `uv run pytest`.

---

### Task 1: `finding_fingerprint` in core

**Files:**
- Create: `packages/core/src/audit_packs_core/fingerprint.py`
- Test: `tests/test_fingerprint.py`

**Interfaces:**
- Consumes: `ControlFinding`, `Finding` from `audit_packs_core.models`.
- Produces: `finding_fingerprint(cf: ControlFinding) -> str` (16 hex chars) — used by the suppression store (Task 2), the flywheel's comment markers, and dismiss matching.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_fingerprint.py
from audit_packs_core.models import ControlFinding, Finding
from audit_packs_core.fingerprint import finding_fingerprint


def _cf(check_id="CKV_AWS_19", framework="nist-800-53", file="infra/s3.tf",
        line=10, evidence="server_side_encryption_configuration is not set"):
    f = Finding(check_id=check_id, engine="checkov", file=file, line=line,
                severity="high", message="unencrypted bucket", evidence=evidence)
    return ControlFinding(finding=f, framework=framework,
                          control_id="SC-13", control_title="Crypto")


def test_fingerprint_is_16_hex_chars():
    fp = finding_fingerprint(_cf())
    assert len(fp) == 16
    int(fp, 16)  # raises if not hex


def test_fingerprint_stable_across_line_moves():
    assert finding_fingerprint(_cf(line=10)) == finding_fingerprint(_cf(line=99))


def test_fingerprint_changes_with_evidence():
    assert finding_fingerprint(_cf(evidence="a")) != finding_fingerprint(_cf(evidence="b"))


def test_fingerprint_changes_with_file_check_framework():
    base = finding_fingerprint(_cf())
    assert finding_fingerprint(_cf(file="other.tf")) != base
    assert finding_fingerprint(_cf(check_id="CKV_AWS_20")) != base
    assert finding_fingerprint(_cf(framework="soc2")) != base


def test_fingerprint_deterministic():
    assert finding_fingerprint(_cf()) == finding_fingerprint(_cf())
```

- [ ] **Step 2: Run to verify failure**

Run: `uv run pytest tests/test_fingerprint.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'audit_packs_core.fingerprint'`

- [ ] **Step 3: Implement**

```python
# packages/core/src/audit_packs_core/fingerprint.py
"""Stable, line-independent finding identity.

Used to key baseline suppressions and PR-comment feedback markers. Excludes
the line number on purpose: adding an import at the top of a file must not
orphan every baseline entry below it.
"""

from __future__ import annotations

import hashlib

from audit_packs_core.models import ControlFinding


def finding_fingerprint(cf: ControlFinding) -> str:
    """16-hex-char stable identity: sha256(check_id|framework|file|evidence_digest)."""
    f = cf.finding
    evidence_digest = hashlib.sha256(f.evidence.encode()).hexdigest()
    raw = f"{f.check_id}|{cf.framework}|{f.file}|{evidence_digest}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]
```

- [ ] **Step 4: Run tests**

Run: `uv run pytest tests/test_fingerprint.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add packages/core/src/audit_packs_core/fingerprint.py tests/test_fingerprint.py
git commit -m "feat(core): line-independent finding fingerprint"
```

---

### Task 2: SuppressionStore

**Files:**
- Create: `packages/action/src/audit_packs_action/suppressions.py`
- Test: `tests/test_suppressions.py`

**Interfaces:**
- Consumes: nothing new.
- Produces:
  - `SuppressionError(Exception)`
  - `SuppressionStore.load(path: str) -> SuppressionStore` (missing file → empty store; malformed → `SuppressionError`)
  - `store.match(fp: str) -> dict | None` (the entry, or None)
  - `store.add(entries: list[dict]) -> int` (dedup by `fp`, returns number actually added)
  - `store.remove(fps: set[str]) -> int`
  - `store.save(path: str) -> None` (deterministic: sorted by `fp`, one JSON object per line inside a JSON array)
  - `store.entries: list[dict]`, `len(store)`
  - `BASELINE_RELPATH = ".audit-packs/baseline.json"`

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_suppressions.py
import pytest

from audit_packs_action.suppressions import (
    BASELINE_RELPATH, SuppressionError, SuppressionStore,
)


ENTRY = {"fp": "a1b2c3d4e5f60718", "check_id": "CKV_AWS_19",
         "framework": "nist-800-53", "file": "infra/s3.tf",
         "source": "baseline", "added": "2026-07-05", "reason": "pre-adoption debt"}


def test_missing_file_is_empty_store(tmp_path):
    store = SuppressionStore.load(str(tmp_path / "baseline.json"))
    assert len(store) == 0


def test_roundtrip_and_match(tmp_path):
    path = str(tmp_path / "baseline.json")
    store = SuppressionStore.load(path)
    assert store.add([ENTRY]) == 1
    store.save(path)
    reloaded = SuppressionStore.load(path)
    assert reloaded.match("a1b2c3d4e5f60718")["source"] == "baseline"
    assert reloaded.match("ffffffffffffffff") is None


def test_add_dedups_by_fp(tmp_path):
    store = SuppressionStore.load(str(tmp_path / "b.json"))
    assert store.add([ENTRY, dict(ENTRY)]) == 1
    assert store.add([ENTRY]) == 0


def test_save_is_deterministic_one_entry_per_line(tmp_path):
    path = str(tmp_path / "baseline.json")
    e2 = dict(ENTRY, fp="0000000000000001")
    store = SuppressionStore.load(path)
    store.add([ENTRY, e2])
    store.save(path)
    text = open(path).read()
    lines = text.strip().splitlines()
    assert lines[0] == "["
    assert lines[-1] == "]"
    assert len(lines) == 4  # [ + 2 entries + ]
    # sorted by fp: the 0000... entry comes first
    assert "0000000000000001" in lines[1]


def test_malformed_file_raises(tmp_path):
    path = tmp_path / "baseline.json"
    path.write_text("{not json")
    with pytest.raises(SuppressionError):
        SuppressionStore.load(str(path))


def test_entry_missing_fp_raises(tmp_path):
    path = tmp_path / "baseline.json"
    path.write_text('[{"check_id": "x"}]')
    with pytest.raises(SuppressionError):
        SuppressionStore.load(str(path))


def test_unknown_fields_ignored(tmp_path):
    path = tmp_path / "baseline.json"
    path.write_text('[{"fp": "a1b2c3d4e5f60718", "source": "baseline", "future_field": 1}]')
    store = SuppressionStore.load(str(path))
    assert store.match("a1b2c3d4e5f60718") is not None


def test_remove(tmp_path):
    store = SuppressionStore.load(str(tmp_path / "b.json"))
    store.add([ENTRY])
    assert store.remove({ENTRY["fp"]}) == 1
    assert store.match(ENTRY["fp"]) is None


def test_relpath_constant():
    assert BASELINE_RELPATH == ".audit-packs/baseline.json"
```

- [ ] **Step 2: Run to verify failure**

Run: `uv run pytest tests/test_suppressions.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'audit_packs_action.suppressions'`

- [ ] **Step 3: Implement**

```python
# packages/action/src/audit_packs_action/suppressions.py
"""One suppression store, two entry points: bulk baseline + per-finding dismissals.

File format: a JSON array with exactly one entry object per line, sorted by
fingerprint — deterministic output keeps diffs minimal and git merges clean.
A malformed file is a hard error: silently ignoring a suppression file (or
silently suppressing nothing) is the one failure this feature must not have.
"""

from __future__ import annotations

import json
import os

BASELINE_RELPATH = ".audit-packs/baseline.json"


class SuppressionError(Exception):
    """Baseline/suppression file is malformed — the run must fail loudly."""


class SuppressionStore:
    def __init__(self, entries: list[dict] | None = None) -> None:
        self._by_fp: dict[str, dict] = {}
        for e in entries or []:
            self._by_fp[e["fp"]] = e

    @classmethod
    def load(cls, path: str) -> "SuppressionStore":
        if not os.path.exists(path):
            return cls()
        try:
            with open(path) as fh:
                raw = json.load(fh)
        except (json.JSONDecodeError, OSError) as exc:
            raise SuppressionError(f"Cannot parse suppression file {path!r}: {exc}") from exc
        if not isinstance(raw, list):
            raise SuppressionError(f"Suppression file {path!r} must be a JSON array")
        for entry in raw:
            if not isinstance(entry, dict) or "fp" not in entry:
                raise SuppressionError(
                    f"Suppression file {path!r}: every entry needs an 'fp' key: {entry!r}"
                )
        return cls(raw)

    def match(self, fp: str) -> dict | None:
        return self._by_fp.get(fp)

    def add(self, entries: list[dict]) -> int:
        added = 0
        for e in entries:
            if e["fp"] not in self._by_fp:
                self._by_fp[e["fp"]] = e
                added += 1
        return added

    def remove(self, fps: set[str]) -> int:
        removed = 0
        for fp in fps:
            if fp in self._by_fp:
                del self._by_fp[fp]
                removed += 1
        return removed

    @property
    def entries(self) -> list[dict]:
        return [self._by_fp[fp] for fp in sorted(self._by_fp)]

    def __len__(self) -> int:
        return len(self._by_fp)

    def save(self, path: str) -> None:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        body = ",\n".join(json.dumps(e, sort_keys=True) for e in self.entries)
        with open(path, "w") as fh:
            fh.write("[\n" + body + "\n]\n" if body else "[]\n")
```

- [ ] **Step 4: Run tests**

Run: `uv run pytest tests/test_suppressions.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add packages/action/src/audit_packs_action/suppressions.py tests/test_suppressions.py
git commit -m "feat(baseline): SuppressionStore with deterministic on-disk format"
```

---

### Task 3: Pipeline partition — suppressed findings skip adjudication

**Files:**
- Modify: `packages/action/src/audit_packs_action/cli.py` (`analyze()` after `map_findings` at `cli.py:499`; `assess()` after `map_findings` at `cli.py:703`)
- Test: `tests/test_baseline_pipeline.py` (create)

**Interfaces:**
- Consumes: `finding_fingerprint` (Task 1), `SuppressionStore` (Task 2), `ScoredFinding`/`ScoreComponents`/`AdjudicationResult`.
- Produces: `_partition_suppressed(cfs: list[ControlFinding], store: SuppressionStore) -> tuple[list[ControlFinding], list[ScoredFinding]]` in `cli.py` — returns (active control findings, synthetic non-surfaced ScoredFindings for the suppressed ones). `analyze()` and `assess()` gain a `suppression_store: SuppressionStore | None = None` parameter.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_baseline_pipeline.py
from unittest.mock import patch

from audit_packs_core.models import ControlFinding, Finding
from audit_packs_core.fingerprint import finding_fingerprint
from audit_packs_action.suppressions import SuppressionStore


def _cf(check_id="c1", evidence="ev"):
    f = Finding(check_id=check_id, engine="semgrep", file="a.py", line=1,
                severity="high", message="m", evidence=evidence)
    return ControlFinding(finding=f, framework="nist-800-53",
                          control_id="SC-13", control_title="Crypto")


def test_partition_splits_and_synthesizes():
    from audit_packs_action.cli import _partition_suppressed

    suppressed_cf, active_cf = _cf("baselined-check"), _cf("new-check")
    store = SuppressionStore()
    store.add([{"fp": finding_fingerprint(suppressed_cf), "source": "baseline"}])

    active, synthetic = _partition_suppressed([suppressed_cf, active_cf], store)
    assert active == [active_cf]
    assert len(synthetic) == 1
    sf = synthetic[0]
    assert sf.surfaced is False
    assert sf.suppression_reason == "baselined"
    assert sf.finding_score == 0.0
    assert sf.result.control_finding is suppressed_cf


def test_partition_uses_entry_source_as_reason():
    from audit_packs_action.cli import _partition_suppressed

    cf = _cf()
    store = SuppressionStore()
    store.add([{"fp": finding_fingerprint(cf), "source": "dismissed"}])
    _active, synthetic = _partition_suppressed([cf], store)
    assert synthetic[0].suppression_reason == "dismissed"


def test_suppressed_findings_never_reach_adjudication():
    from audit_packs_action.cli import _partition_suppressed

    cf = _cf()
    store = SuppressionStore()
    store.add([{"fp": finding_fingerprint(cf), "source": "baseline"}])
    with patch("audit_packs_action.cli.adj_finding") as adj:
        active, _synthetic = _partition_suppressed([cf], store)
        assert active == []
        adj.assert_not_called()
```

- [ ] **Step 2: Run to verify failure**

Run: `uv run pytest tests/test_baseline_pipeline.py -v`
Expected: FAIL — `ImportError: cannot import name '_partition_suppressed'`

- [ ] **Step 3: Implement**

Add to `cli.py` (near the other module-level helpers):

```python
from audit_packs_core.fingerprint import finding_fingerprint
from audit_packs_action.suppressions import SuppressionStore, BASELINE_RELPATH


def _partition_suppressed(cfs, store):
    """Split mapped control findings into (active, synthetic suppressed ScoredFindings).

    Suppressed findings bypass adjudication entirely (token saving) and are
    appended to the scored list as non-surfaced entries so summary counting
    and coverage keep seeing them.
    """
    from audit_packs_core.models import AdjudicationResult
    from audit_packs_ai.confidence import ScoreComponents, ScoredFinding

    active, synthetic = [], []
    for cf in cfs:
        entry = store.match(finding_fingerprint(cf)) if store else None
        if entry is None:
            active.append(cf)
            continue
        reason = "dismissed" if entry.get("source") == "dismissed" else "baselined"
        result = AdjudicationResult(
            control_finding=cf, detector_score=0.0, verifier_argument="",
            challenger_argument="", consensus_score=0.0, model_consensus=0.0,
            rationale=f"suppressed: {reason}",
        )
        components = ScoreComponents(0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
        synthetic.append(ScoredFinding(
            result=result, components=components, finding_score=0.0,
            surfaced=False, suppression_reason=reason,
        ))
    return active, synthetic
```

Wire into `analyze()` — signature gains `suppression_store=None`; after `control_findings = map_findings(in_diff, packs_dir, frameworks)` (`cli.py:499`) insert:

```python
    synthetic_suppressed: list = []
    if suppression_store is not None:
        control_findings, synthetic_suppressed = _partition_suppressed(
            control_findings, suppression_store
        )
```

and change the return to include them:

```python
    return redact_scored_findings(apply_confidence_gate(
        pairs, threshold=threshold, mode=adj_mode, weights=weights
    )) + synthetic_suppressed
```

(If the trust-framework plan hasn't run yet and `redact_scored_findings` doesn't exist, wrap only `apply_confidence_gate(...)` — the two plans touch the same line; whichever lands second adapts.)

Wire into `assess()` identically after `cfs = map_findings(...)` (`cli.py:703`); in the `AdjudicationMode.OFF` early-return branch, the suppressed cfs must be excluded from `compute_coverage`'s FAIL-driving list only via the surfaced filter, i.e. keep passing all cfs to coverage (spec: coverage/OSCAL include them) but exclude synthetic suppressed from the gate list.

**OSCAL suppression property (spec requirement):** in `oscal.py`'s `_build_result` (`oscal.py:76`), when the finding being serialized matches a suppression entry, add a prop to the observation's `props` list: `{"name": "suppression-reason", "ns": "https://audit-packs.dev/ns/oscal", "value": "baselined"}` (or `"dismissed"`). The cleanest wiring: thread `suppression_reason` through whatever structure `to_assessment_results` receives (check its input shape at `oscal.py:29` first — if it receives `ControlStatus` objects, carry the reason on the synthetic entries' rationale and read it from there). Add one test to `tests/test_baseline_pipeline.py` asserting the prop appears for a suppressed finding and is absent for an active one.

In `main()`, before calling `analyze`/`assess`, load the store once and fail loudly on malformed input:

```python
    from audit_packs_action.suppressions import SuppressionError
    try:
        suppression_store = SuppressionStore.load(
            os.path.join(workspace, BASELINE_RELPATH)
        )
    except SuppressionError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
```

and pass `suppression_store=suppression_store` to both `analyze()` and `assess()` calls. Where `main()` computes the gate (the `gate_failed`/`gate_tripped` logic), ensure only `sf.surfaced` findings feed it (this is already the case today — verify, don't assume: check the call site of `gate_failed` in `main()`).

- [ ] **Step 4: Run tests**

Run: `uv run pytest tests/test_baseline_pipeline.py tests/test_cli_assess_adjudication.py -v`
Expected: all PASS

- [ ] **Step 5: Commit**

```bash
git add packages/action/src/audit_packs_action/cli.py tests/test_baseline_pipeline.py
git commit -m "feat(baseline): suppressed findings bypass adjudication and gate, stay counted"
```

---

### Task 4: `baseline create` subcommand

**Files:**
- Modify: `packages/action/src/audit_packs_action/cli.py` (`main()` dispatch at `cli.py:1650`; new `handle_baseline_subcommand`)
- Test: `tests/test_baseline_cli.py` (create)

**Interfaces:**
- Consumes: Tasks 1–2. Reuses the existing full-scan collection path: engines → `sarif_to_findings` → `map_findings` (the same sequence `assess()` uses up to `cli.py:703`).
- Produces: `handle_baseline_subcommand(argv: list[str]) -> int`; `_collect_current_control_findings(workspace, packs_dir, rules_path, frameworks) -> list[ControlFinding]` — a factored helper that `baseline create`, `baseline prune`, and (optionally later) `assess` share. `main()` dispatches `sys.argv[1] == "baseline"` exactly like the existing `pack` subcommand.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_baseline_cli.py
import json
from unittest.mock import patch

from audit_packs_core.models import ControlFinding, Finding
from audit_packs_core.fingerprint import finding_fingerprint


def _cf(check_id="c1"):
    f = Finding(check_id=check_id, engine="semgrep", file="a.py", line=1,
                severity="high", message="m", evidence="ev")
    return ControlFinding(finding=f, framework="nist-800-53",
                          control_id="SC-13", control_title="Crypto")


def test_baseline_create_writes_all_current_findings(tmp_path):
    from audit_packs_action.cli import handle_baseline_subcommand

    cfs = [_cf("c1"), _cf("c2")]
    with patch(
        "audit_packs_action.cli._collect_current_control_findings", return_value=cfs
    ):
        rc = handle_baseline_subcommand(["create", "--workspace", str(tmp_path)])
    assert rc == 0
    data = json.load(open(tmp_path / ".audit-packs" / "baseline.json"))
    assert {e["fp"] for e in data} == {finding_fingerprint(cf) for cf in cfs}
    assert all(e["source"] == "baseline" for e in data)
    assert all(e["check_id"] in ("c1", "c2") for e in data)


def test_baseline_create_is_idempotent_preserving_added_dates(tmp_path):
    from audit_packs_action.cli import handle_baseline_subcommand

    cfs = [_cf("c1")]
    with patch(
        "audit_packs_action.cli._collect_current_control_findings", return_value=cfs
    ):
        handle_baseline_subcommand(["create", "--workspace", str(tmp_path)])
        first = json.load(open(tmp_path / ".audit-packs" / "baseline.json"))
        handle_baseline_subcommand(["create", "--workspace", str(tmp_path)])
        second = json.load(open(tmp_path / ".audit-packs" / "baseline.json"))
    assert first == second  # re-run adds nothing, changes nothing


def test_baseline_unknown_verb_errors(tmp_path):
    from audit_packs_action.cli import handle_baseline_subcommand

    assert handle_baseline_subcommand(["frobnicate"]) == 2
```

- [ ] **Step 2: Run to verify failure**

Run: `uv run pytest tests/test_baseline_cli.py -v`
Expected: FAIL — `ImportError: cannot import name 'handle_baseline_subcommand'`

- [ ] **Step 3: Implement**

First factor the collection helper. Extract from `assess()` the sequence "run engines → normalize to findings → relativize paths → `map_findings`" into:

```python
def _collect_current_control_findings(
    workspace: str, packs_dir: str, rules_path: str, frameworks: list[str]
) -> list:
    """Full-scan collection up through control mapping — no adjudication, no gating.

    Shared by `baseline create` / `baseline prune`. Mirrors the head of assess():
    engines → sarif_to_findings → relative paths → map_findings.
    """
```

The body reuses the exact engine-invocation and normalization calls found at the head of `assess()` (`cli.py:577` onward) — move, don't duplicate: make `assess()` call this helper too if the extraction is clean; if `assess()`'s head is too entangled with enrichment/dataflow state, duplicate ONLY the engine+normalize+map calls here and leave `assess()` untouched (note which choice was made in the commit message).

Then the subcommand (mirror the structure of `handle_pack_subcommand`):

```python
def handle_baseline_subcommand(argv: list[str]) -> int:
    import argparse
    from datetime import date

    parser = argparse.ArgumentParser(prog="audit-packs baseline")
    parser.add_argument("verb", choices=["create", "prune"])
    parser.add_argument("--workspace", default=os.environ.get("GITHUB_WORKSPACE", "."))
    parser.add_argument("--packs-dir", default=os.environ.get("PACKS_DIR"))
    parser.add_argument("--rules-path", default=os.environ.get("RULES_PATH"))
    parser.add_argument("--frameworks",
                        default=os.environ.get("FRAMEWORKS", "nist-800-53"))
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return 2

    frameworks = [f.strip() for f in args.frameworks.replace("\n", ",").split(",") if f.strip()]
    path = os.path.join(args.workspace, BASELINE_RELPATH)
    try:
        store = SuppressionStore.load(path)
    except SuppressionError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    cfs = _collect_current_control_findings(
        args.workspace, args.packs_dir, args.rules_path, frameworks
    )
    current_fps = {finding_fingerprint(cf) for cf in cfs}

    if args.verb == "create":
        today = date.today().isoformat()
        added = store.add([
            {
                "fp": finding_fingerprint(cf),
                "check_id": cf.finding.check_id,
                "framework": cf.framework,
                "file": cf.finding.file,
                "source": "baseline",
                "added": today,
                "reason": "pre-adoption debt",
            }
            for cf in cfs
        ])
        store.save(path)
        print(f"Baselined {added} new finding(s); {len(store)} total in {path}")
        return 0

    # prune
    stale = {e["fp"] for e in store.entries} - current_fps
    removed = store.remove(stale)
    store.save(path)
    print(f"Pruned {removed} stale entr(ies); {len(store)} remain in {path}")
    return 0
```

Wire the dispatch in `main()` right after the existing `pack` dispatch (`cli.py:1650`):

```python
    if len(sys.argv) > 1 and sys.argv[1] == "baseline":
        return handle_baseline_subcommand(sys.argv[2:])
```

(`sys` is imported at the top of `main()` already; `handle_baseline_subcommand` needs `import sys` at module level or its own local import — match how `handle_pack_subcommand` does it.)

- [ ] **Step 4: Run tests**

Run: `uv run pytest tests/test_baseline_cli.py -v`
Expected: PASS (note the prune verb is implemented here but its tests land in Task 5 — keep them together if preferred)

- [ ] **Step 5: Commit**

```bash
git add packages/action/src/audit_packs_action/cli.py tests/test_baseline_cli.py
git commit -m "feat(baseline): audit-packs baseline create/prune subcommand"
```

---

### Task 5: Prune behavior tests + summary counts

**Files:**
- Modify: `packages/action/src/audit_packs_action/report.py` (`build_summary_comment`, `report.py:72-118`)
- Test: `tests/test_baseline_cli.py` (extend), `tests/test_report_summary.py` (create or extend existing report tests)

**Interfaces:**
- Consumes: synthetic suppressed `ScoredFinding`s (suppression_reason `"baselined"`/`"dismissed"`) from Task 3.
- Produces: summary comment distinguishes baselined/dismissed counts from confidence-gate suppressions.

- [ ] **Step 1: Write the failing tests**

```python
# append to tests/test_baseline_cli.py
def test_baseline_prune_removes_only_stale(tmp_path):
    from unittest.mock import patch
    from audit_packs_action.cli import handle_baseline_subcommand

    live, dead = _cf("live"), _cf("dead")
    with patch(
        "audit_packs_action.cli._collect_current_control_findings",
        return_value=[live, dead],
    ):
        handle_baseline_subcommand(["create", "--workspace", str(tmp_path)])
    with patch(
        "audit_packs_action.cli._collect_current_control_findings",
        return_value=[live],
    ):
        handle_baseline_subcommand(["prune", "--workspace", str(tmp_path)])
    import json
    data = json.load(open(tmp_path / ".audit-packs" / "baseline.json"))
    assert [e["check_id"] for e in data] == ["live"]
```

```python
# tests/test_report_summary.py
from audit_packs_core.models import AdjudicationResult, ControlFinding, Finding
from audit_packs_ai.confidence import ScoreComponents, ScoredFinding
from audit_packs_action.report import build_summary_comment


def _sf(surfaced=True, reason=""):
    f = Finding(check_id="c1", engine="semgrep", file="a.py", line=1,
                severity="high", message="m", evidence="ev")
    cf = ControlFinding(finding=f, framework="nist-800-53",
                        control_id="SC-13", control_title="Crypto")
    result = AdjudicationResult(cf, 1.0, "", "", 1.0, 1.0, "")
    return ScoredFinding(result, ScoreComponents(1, 1, 1, 0.8, 0.8, 0.5),
                         0.9 if surfaced else 0.0, surfaced, reason)


def test_summary_counts_baselined_separately():
    scored = [_sf(), _sf(surfaced=False, reason="baselined"),
              _sf(surfaced=False, reason="baselined"),
              _sf(surfaced=False, reason="score 0.50 < threshold 0.70")]
    out = build_summary_comment(scored, threshold=0.70, weights={})
    assert "2 known findings baselined" in out
    assert "(see .audit-packs/baseline.json)" in out


def test_summary_no_baseline_line_when_none():
    out = build_summary_comment([_sf()], threshold=0.70, weights={})
    assert "baselined" not in out
```

- [ ] **Step 2: Run to verify failure**

Run: `uv run pytest tests/test_report_summary.py tests/test_baseline_cli.py -v`
Expected: summary tests FAIL (`"2 known findings baselined" not in ...`); prune test should PASS already (implemented in Task 4) — if it fails, fix prune now.

- [ ] **Step 3: Implement the summary line**

In `build_summary_comment` (`report.py:72`), after the totals line (`report.py:101-105`), add:

```python
    baselined = [s for s in all_scored
                 if s.suppression_reason in ("baselined", "dismissed")]
    if baselined:
        lines.append(
            f"{len(baselined)} known findings baselined "
            f"(see .audit-packs/baseline.json)"
        )
```

Also make the existing "Suppressed (FP)" wording precise: the `Suppressed` column counts non-surfaced entries of ALL kinds; leave the column as-is (counts stay correct because synthetic entries are in `all_scored`), only the extra line distinguishes the baseline share.

- [ ] **Step 4: Run tests**

Run: `uv run pytest tests/test_report_summary.py tests/test_baseline_cli.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add packages/action/src/audit_packs_action/report.py tests/test_report_summary.py tests/test_baseline_cli.py
git commit -m "feat(baseline): summary shows baselined count; prune covered by tests"
```

---

### Task 6: "PR grows the baseline" warning

**Files:**
- Modify: `packages/action/src/audit_packs_action/cli.py` (new helper + call in PR-context path of `main()`)
- Test: `tests/test_baseline_pr_warning.py` (create)

**Interfaces:**
- Consumes: git CLI (repo is available in the workspace), `BASELINE_RELPATH`.
- Produces: `_baseline_growth(workspace: str, base_ref: str) -> int` — how many entries the current checkout adds vs `base_ref`; `main()` appends a warning line to the summary comment and job summary when > 0.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_baseline_pr_warning.py
import subprocess


def _git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def test_baseline_growth_counts_added_entries(tmp_path):
    from audit_packs_action.cli import _baseline_growth

    _git(tmp_path, "init", "-b", "main")
    _git(tmp_path, "config", "user.email", "t@t")
    _git(tmp_path, "config", "user.name", "t")
    pack_dir = tmp_path / ".audit-packs"
    pack_dir.mkdir()
    (pack_dir / "baseline.json").write_text(
        '[\n{"fp": "aaaaaaaaaaaaaaaa", "source": "baseline"}\n]\n'
    )
    _git(tmp_path, "add", "."); _git(tmp_path, "commit", "-m", "base")
    _git(tmp_path, "checkout", "-b", "feature")
    (pack_dir / "baseline.json").write_text(
        '[\n{"fp": "aaaaaaaaaaaaaaaa", "source": "baseline"},\n'
        '{"fp": "bbbbbbbbbbbbbbbb", "source": "baseline"},\n'
        '{"fp": "cccccccccccccccc", "source": "dismissed"}\n]\n'
    )
    _git(tmp_path, "add", "."); _git(tmp_path, "commit", "-m", "grow")

    assert _baseline_growth(str(tmp_path), "main") == 2


def test_baseline_growth_zero_when_absent(tmp_path):
    from audit_packs_action.cli import _baseline_growth

    _git(tmp_path, "init", "-b", "main")
    assert _baseline_growth(str(tmp_path), "main") == 0
```

- [ ] **Step 2: Run to verify failure**

Run: `uv run pytest tests/test_baseline_pr_warning.py -v`
Expected: FAIL — `ImportError: cannot import name '_baseline_growth'`

- [ ] **Step 3: Implement**

```python
def _baseline_growth(workspace: str, base_ref: str) -> int:
    """How many baseline entries the current checkout adds vs base_ref.

    Compares fingerprint sets, not diff hunks, so reordering/reformatting
    doesn't false-positive. Any git/parse failure returns 0 — the warning is
    best-effort and must never break a scan.
    """
    import json as _json
    import subprocess

    try:
        head_path = os.path.join(workspace, BASELINE_RELPATH)
        head_fps: set = set()
        if os.path.exists(head_path):
            head_fps = {e["fp"] for e in _json.load(open(head_path))}
        proc = subprocess.run(
            ["git", "show", f"{base_ref}:{BASELINE_RELPATH}"],
            cwd=workspace, capture_output=True, text=True, timeout=30,
        )
        base_fps = (
            {e["fp"] for e in _json.loads(proc.stdout)} if proc.returncode == 0 else set()
        )
        return len(head_fps - base_fps)
    except Exception:
        return 0
```

In `main()`'s PR-context path (where the summary comment is built and posted), add:

```python
    growth = _baseline_growth(workspace, args.base_ref)
    if growth:
        summary_body += (
            f"\n\n⚠ this PR baselines {growth} new finding(s) — review "
            f"`{BASELINE_RELPATH}` in the diff."
        )
```

(adapt the variable name to whatever holds the `build_summary_comment` output at that call site; also append the same line to the job-summary content).

- [ ] **Step 4: Run tests**

Run: `uv run pytest tests/test_baseline_pr_warning.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add packages/action/src/audit_packs_action/cli.py tests/test_baseline_pr_warning.py
git commit -m "feat(baseline): warn when a PR adds baseline entries"
```

---

### Task 7: Brownfield e2e test + docs

**Files:**
- Test: `tests/test_baseline_e2e.py` (create)
- Modify: `README.md` (adoption section), `CHANGELOG.md`

**Interfaces:**
- Consumes: everything above. Uses an existing insecure fixture under `real_world_fixtures/` (pick the richest Python/Terraform one; check what `tests/test_e2e_integration.py` uses and reuse its fixture and invocation pattern).

- [ ] **Step 1: Write the e2e test**

Follow the invocation pattern of `tests/test_e2e_integration.py` (env setup, entrypoint used, exit-code convention — note the repo lesson: exit code 1 = quality gate tripped is a VALID outcome for insecure fixtures, alongside 0):

```python
# tests/test_baseline_e2e.py
"""Brownfield adoption e2e: scan → baseline create → rescan → zero surfaced."""
import json
import os

from unittest.mock import patch

from audit_packs_core.fingerprint import finding_fingerprint
from audit_packs_action.suppressions import SuppressionStore, BASELINE_RELPATH
from audit_packs_action.cli import _partition_suppressed, handle_baseline_subcommand


def test_full_baseline_cycle(tmp_path):
    # Use the real collection helper against a real fixture if cheap enough;
    # otherwise drive _collect_current_control_findings with a recorded list.
    from audit_packs_core.models import ControlFinding, Finding

    def cf(i):
        f = Finding(check_id=f"chk{i}", engine="semgrep", file=f"f{i}.py",
                    line=i, severity="high", message="m", evidence=f"ev{i}")
        return ControlFinding(finding=f, framework="nist-800-53",
                              control_id="SC-13", control_title="Crypto")

    wall_of_red = [cf(i) for i in range(40)]

    with patch("audit_packs_action.cli._collect_current_control_findings",
               return_value=wall_of_red):
        assert handle_baseline_subcommand(["create", "--workspace", str(tmp_path)]) == 0

    store = SuppressionStore.load(os.path.join(str(tmp_path), BASELINE_RELPATH))
    assert len(store) == 40

    # rescan: every previously-seen finding suppressed, a new one stays active
    new_finding = cf(999)
    active, synthetic = _partition_suppressed(wall_of_red + [new_finding], store)
    assert active == [new_finding]
    assert len(synthetic) == 40
    assert all(not s.surfaced for s in synthetic)
```

- [ ] **Step 2: Run it**

Run: `uv run pytest tests/test_baseline_e2e.py -v`
Expected: PASS

- [ ] **Step 3: Write the docs**

`README.md` — add under the setup/quick-start docs:

```markdown
### Adopting on an existing repository

A mature repo can have hundreds of pre-existing findings. Baseline them once
so PRs only surface NEW findings:

    audit-packs baseline create
    git add .audit-packs/baseline.json && git commit -m "chore: baseline existing audit findings"

Baselined findings don't comment on PRs and don't fail the gate, but stay
counted in the run summary and included in coverage/OSCAL output. When a PR
adds baseline entries, the summary warns reviewers explicitly. Periodically
run `audit-packs baseline prune` to drop entries for findings you've fixed.
```

`CHANGELOG.md` under unreleased:

```markdown
### Added
- `audit-packs baseline create|prune` and `.audit-packs/baseline.json`:
  brownfield repos adopt without a wall of red. Baselined findings skip PR
  comments, the fail gate, and LLM adjudication, but remain counted in
  summaries and included in coverage/OSCAL.
```

- [ ] **Step 4: Full suite + commit**

Run: `uv run pytest tests/ -q`
Expected: all PASS

```bash
git add tests/test_baseline_e2e.py README.md CHANGELOG.md
git commit -m "test(baseline): brownfield e2e cycle; document adoption workflow"
```
