# Design: False-Positive Feedback Flywheel

Date: 2026-07-05
Status: Approved
Source: docs/enhancements/2026-07-05-feature-backlog.md, item 4
Related specs: [baseline/suppression](2026-07-05-baseline-suppression-design.md)
(shared fingerprint + suppression store), [trust framework](2026-07-05-trust-framework-design.md)

## Goal

Wire human feedback on PR findings into the Bayesian precision model that is
already built, so per-check confidence reflects real-world accuracy — and
dismissed findings stay dismissed.

## Context

`confidence.py` keeps a Beta-Bernoulli posterior per `check_id:framework`
(`{"alpha": n, "beta": n}`; posterior mean `alpha/(alpha+beta)` feeds 10% of
the composite score via `get_historical_precision`, `confidence.py:78`).
`update_precision` (`confidence.py:87`) only ever increments `alpha`; the
`beta` (false-positive) path does not exist. State lives in
`.audit-cache/precision.json` — ephemeral in CI, so nothing learned survives.
There is no stable per-finding fingerprint.

## Decisions made

- **Channels:** 👍/👎 reactions on finding comments AND a
  `/audit dismiss <id> [reason]` reply command. Reactions give volume; the
  command gives labeled, attributable data.
- **Harvest/persistence model:** pull-on-run + repo-committed state.
  Rejected: actions/cache (state silently evicted after 7 idle days, not
  inspectable — unacceptable for a compliance tool); event-driven dismiss
  workflow (doubles install burden, and reactions have no webhook events so
  polling is needed anyway — documented as the v2 instant-ack add-on).

## 1. Stable finding fingerprint (shared infrastructure)

New in `audit_packs_core`:

```
fingerprint(finding) = sha256(check_id | framework | file_path | evidence_digest)[:16]
```

- **Line-independent** by design: code motion (an added import shifting every
  line below it) must not orphan feedback or baselines.
- The same fingerprint keys the baseline/suppression store (see related
  spec). The adjudication cache key (`_cache_key`, `adjudicate.py:314`) stays
  separate — it includes line and model fingerprint on purpose because it
  caches LLM responses, not identity.

Every PR finding comment gains:

- an invisible marker `<!-- audit-packs:fp=<fingerprint> -->` (in
  `build_comments`, `report.py:39`)
- a visible short id (`id: a1b2c3d4` — the first 8 chars of the
  fingerprint; dismiss commands accept any unambiguous prefix) so
  `/audit dismiss a1b2c3d4` is typeable.

## 2. Harvester — pull on run

At the start of any PR-context run, before scoring:

1. List the bot's own prior comments on this PR (GitHub API); extract
   fingerprints from markers.
2. Collect 👍/👎 reactions and `/audit dismiss <id> [reason]` replies.
3. **Permission gate:** only feedback from users with write/maintain/admin
   permission counts. Drive-by reactions are ignored — this is training data
   and must not be poisonable.
4. **Idempotency:** processed reaction/comment IDs are recorded in the state
   file; re-runs never double-count.
5. Apply updates:
   - 👍 → `alpha + 1` for that `check_id:framework`
   - 👎 → `beta + 1`
   - `/audit dismiss` → `beta + 1` **plus** a per-fingerprint suppression
     entry (`source: "dismissed"`, user, reason, date) in the shared
     suppression store, so that specific finding never surfaces again.

`update_precision` gains the missing outcome parameter
(`confirmed` | `false_positive`) — the `beta` increment the backlog points
at. The existing `AUDIT_CONFIRM` env path (`cli.py:1904`) becomes a caller of
the same function.

## 3. Persistence — repo-committed state

- `.audit-packs/precision.json`: counters + processed-feedback IDs.
- Dismissal suppression entries go to `.audit-packs/baseline.json` (see
  baseline spec — one suppression store, two entry points).
- After harvesting, the action commits changes **to the PR's head branch**:
  the dismissal travels with the PR where the conversation happened and lands
  on the default branch at merge (auto-format-bot pattern).
- File format: sorted keys, one entry per line — minimal diffs, rare merge
  conflicts.

### Accepted trade-offs

- **Fork PRs** get a read-only token → harvesting records nothing there.
  Acceptable v1 limitation; documented.
- **Concurrent PRs** can conflict on the counters. Sorted single-line entries
  make git merges succeed in most cases; a conflict degrades to "one PR's
  counts win" — a bounded, self-correcting error for a Bayesian counter.
- Requires `permissions: contents: write` in the consumer workflow —
  documented in the quick-start.
- Feedback takes effect on the next run, not instantly (instant-ack
  event-driven workflow is the documented v2).

## 4. Scoring wiring

No downstream changes: `get_historical_precision` already computes
`alpha/(alpha+beta)`. Dismissed fingerprints are filtered at the same
post-mapping suppression step as baseline entries (built in the baseline
spec).

## Error handling

- GitHub API failures during harvest are **non-fatal**: log and continue
  with existing state. A scan must never fail because feedback could not be
  read.
- Malformed `/audit dismiss` commands get a reply comment explaining usage.
- Commit failures (e.g. protected branch) log a warning and dump the updated
  JSON into the job summary so state is not silently lost.

## Testing

- Unit: marker round-tripping; permission filtering; idempotency; alpha/beta
  math; `AUDIT_CONFIRM` compatibility.
- Integration: harvester against recorded GitHub API fixtures.
- Adversarial (in the trust-framework hostile suite): an injection payload
  inside a dismiss reason must not break parsing and must reach the LLM only
  fenced.

## Out of scope

- Event-driven instant-ack workflow (v2).
- Cross-repo/org-level precision sharing.
- Any UI beyond PR comments.
