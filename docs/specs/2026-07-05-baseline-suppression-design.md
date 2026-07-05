# Design: Baseline / Suppression File

Date: 2026-07-05
Status: Approved
Source: docs/enhancements/2026-07-05-feature-backlog.md, item 6
Related specs: [feedback flywheel](2026-07-05-feedback-flywheel-design.md)
(shared fingerprint + suppression store)

## Goal

A brownfield repo adopts audit-packs in two commands, sees zero legacy noise
on PRs, and keeps the accepted debt visible and reviewable. This is the
biggest adoption blocker today.

## Context

No baseline, inline suppression, or ignore mechanism exists. The only
filters are the ENFORCE-mode confidence gate (`apply_confidence_gate`,
`confidence.py:51`), the severity exit-code gate (`gate_failed`,
`report.py:121`), and the diff filter in `analyze()`. Pipeline order:
scan → normalize (`sarif_to_findings`) → map (`map_findings`) → adjudicate →
gate → sinks.

## Decisions made

- **Semantics:** baselined findings are hidden from the gate and PR comments
  but visible as a count in the run summary. Rejected: fully silent (debt
  becomes invisible); downgraded-to-notes (wall of grey — weakest adoption fix).
- **Mechanism:** fingerprint baseline file. Rejected: git-blame age cutoff
  (slow, breaks on refactors/reformats and shallow clones, no per-finding
  control); severity ratchet (only softens the exit code, noise remains, and
  new findings get a free pass while the ratchet is loose).
- **Location:** `.audit-packs/baseline.json`, sharing the config directory
  with the flywheel's `precision.json`. The backlog's root-level
  `.audit-packs-baseline.json` name is dropped for directory consistency.

## 1. One suppression store

`.audit-packs/baseline.json`, committed to the repo. One sorted line per
entry:

```json
{"fp": "a1b2c3d4e5f6...", "check_id": "CKV_AWS_19", "framework": "nist-800-53",
 "file": "infra/s3.tf", "source": "baseline", "added": "2026-07-05",
 "reason": "pre-adoption debt"}
```

`source` is `"baseline"` (bulk snapshot via CLI) or `"dismissed"` (appended
by the flywheel's `/audit dismiss`, with user + reason). Baseline and
dismissals are **one mechanism with two entry points**; the pipeline only
knows "suppressed fingerprints". Fingerprint definition lives in the
flywheel spec (line-independent: `check_id | framework | file | evidence_digest`).

## 2. CLI

- `audit-packs baseline create` — runs the pipeline up through mapping and
  writes every current finding's fingerprint to the file. Idempotent:
  re-running adds only new entries (existing `added` dates preserved).
  Adoption story: run once, commit, done.
- `audit-packs baseline prune` — removes entries whose fingerprints no longer
  match any current finding (code fixed or deleted). Periodic chore, not
  required for correctness.

## 3. Pipeline integration

Matching happens **after `map_findings`, before adjudication**
(`cli.py:499` / `cli.py:703`):

- matching findings get `surfaced=False`,
  `suppression_reason="baselined"` (or `"dismissed"`)
- suppressed findings **skip LLM adjudication entirely** — on a 400-finding
  brownfield repo this is a large token saving on every run.

Output semantics:

| Output | Baselined findings |
|---|---|
| PR comments, Slack, Jira | excluded |
| Fail gate (`gate_failed`) | excluded |
| Run summary / job summary | counted: "412 known findings baselined (see .audit-packs/baseline.json)" |
| Coverage matrix, OSCAL | **included**, with suppression reason as a property — compliance posture must reflect reality |

## 4. Suppression-abuse edge

A baseline file that hides findings is itself an attack surface: a malicious
PR could add entries to smuggle a vulnerability past review. The file never
executes anything, so it stays **outside** the `--allow-repo-config` gate —
but when the current PR's diff adds baseline entries, the run summary prints:

> ⚠ this PR baselines 3 new findings — review them

The reviewer sees the suppression in the diff and gets it called out. (Same
protection model as Semgrep/detect-secrets baselines, plus the explicit
callout.)

## Error handling

- A malformed or unparseable baseline file **fails the run** with a clear
  error. Silently ignoring a suppression file — unleashing 400 findings, or
  worse, suppressing nothing while claiming to — is the one failure this
  feature must never have.
- Unknown fields in entries are ignored (forward compatibility).

## Testing

- Fingerprint stability: line shifts do not change it; evidence changes do.
- E2E on a brownfield fixture: findings present → `baseline create` → rerun →
  zero surfaced, summary count correct, gate passes.
- `prune` round-trip (fix a finding, prune, entry gone; others intact).
- PR-adds-baseline-entries warning fires on a diff that grows the file.
- Malformed-file failure path.
- Suppressed findings verifiably skip adjudication (no LLM calls made).

## Out of scope

- Expiring/time-boxed suppressions (possible v2 for compliance workflows).
- Inline code-comment suppression (`# audit-ignore`) — different mechanism,
  separate future discussion.
- Org-level shared baselines.
