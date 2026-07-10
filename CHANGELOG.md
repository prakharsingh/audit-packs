# CHANGELOG


## v0.9.0 (2026-07-10)

### Features

- **baseline**: Match before adjudication, fp/v2 schema, prune + PR-growth warning + OSCAL
  suppression-reason
  ([`bbc9f84`](https://github.com/prakharsingh/audit-packs/commit/bbc9f840228a6ac42c70d1c628ac8598c82f90b2))

Phase 1 (correctness/ordering): - Move baseline fingerprint matching BEFORE AI adjudication so
  baselined findings skip the LLM ensemble entirely (zero tokens); they are still scored/gated and
  marked baselined=True post-gate for report visibility. - Fail closed on a malformed baseline file
  (bad JSON / unsupported schema_version -> exit 2) instead of silently disabling suppression; keep
  fail-open only for the TOCTOU FileNotFoundError case.

Phase 2 (spec-fidelity): - Rename BaselineEntry.fingerprint -> fp and add framework/source/added/
  reason core fields; demote engine/line/severity/message to advisory. - Bump BASELINE_SCHEMA to "2"
  while still reading legacy "1" files (accepts either fp or fingerprint key on load). - Add
  `audit-packs baseline prune [--dry-run]` to drop resolved entries. - Warn in the run summary when
  a PR adds new baseline entries vs base ref. - Thread suppression-reason into OSCAL observation
  props (posture still reflects reality; suppressed findings are annotated, not dropped). - Update
  tests/fixtures for the fp/schema rename; refresh knowledge graph.


## v0.8.0 (2026-07-09)

### Features

- **baseline**: Finding suppression + docs/summary-comment corrections
  ([#22](https://github.com/prakharsingh/audit-packs/pull/22),
  [`23666b2`](https://github.com/prakharsingh/audit-packs/commit/23666b2af4592fe886ad59618212ebb460f51b4d))

* docs: fix nonexistent @v1 action tag and scalar maps_to example

Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>

* fix: update action description and init template to summary-comment behavior

* docs: describe summary-comment flow instead of removed inline comments

* chore(vscode): add extension changelog, nudge hook, and README version note

* refactor: remove dead build_comments(); port coverage to build_summary_comment

* chore(release): exclude uv.lock sync commits from changelog

* fix(action): correct ast-rules input description

* docs: split action README into CLI/inputs/outputs; fix counts and stale flags

* docs: complete README inputs table, project layout, and CLI section

* docs: correct onboarding setup claims, codebase map, and validation attribution

* docs: contributing CI section and sub-package README corrections

* docs: correct pack-validate required keys and crosswalk phrasing in onboarding

* fix: correct knowledge-graph doc links; regenerate and guard freshness

* fix(action): correct github-token and redact-engines input descriptions

* docs: finish inline-comment wording sweep and redact-engines caveat in README

* chore(vscode): add marketplace icon and gallery banner

* docs: dedicated banner art for the action package PyPI page

* feat(baseline): add fingerprint + baseline core

Implements pure-Python baseline suppression foundation: - normalize_evidence(): strips standalone
  integers and collapses whitespace - fingerprint(): hybrid SHA-256 (primary evidence-based,
  fallback line-based) - BaselineEntry / Baseline dataclasses with JSON serialisation - load() /
  save() with atomic tmp→rename write - match() and stale_entries() matching helpers

Tests: +26 (414 passed, 0 failed, 3 skipped)

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

* feat(baseline): add baselined and baseline_reason fields to ScoredFinding

Add two new fields to ScoredFinding dataclass to track baseline suppression: - baselined: bool =
  False - baseline_reason: str = ""

These fields are parallel to surfaced/suppression_reason and allow the pipeline to track which
  findings were baselined. All existing construction sites remain compatible due to default values.

* feat(baseline): wire baseline suppression into severity gate

- Add --baseline-file and --baseline-gate-severity CLI flags (env-var backed) to main() argparse
  block. - Load Baseline from JSON after arg parsing; warn and disable suppression if file is
  missing or malformed (no crash). - Diff path: mark matching ScoredFindings with baselined=True /
  baseline_reason using O(n+m) frozenset lookup; exclude them from surfaced_cfs fed to gate_failed
  unless they exceed the safety valve. - Full path (scan_mode=full): build gated_cfs excluding
  baseline matches below the safety valve before passing to gate_failed. - Add
  _exceeds_gate_severity() helper using severity_rank for the safety valve comparison; import
  severity_rank + pathlib at module level. - Add tests/test_baseline_gate.py: 12 tests covering all
  five required scenarios (excused, unmatched, safety-valve gates, safety-valve excuses, no-baseline
  passthrough).

* fix(baseline): improve gate tests to exercise real CLI filter + cleanup

Extract the diff-path and full-path baseline gate filter logic from main() into two public helpers
  (_filter_diff_gate, _filter_full_gate) so tests can call the actual production condition rather
  than maintaining an inline copy that diverges silently on refactors.

- Move 'from audit_packs_core.baseline import fingerprint as _fp' to module level, removing the two
  repeated local imports inside the diff-path and full-path guards in main() - Add
  _filter_diff_gate() and _filter_full_gate() near _exceeds_gate_severity(); main() now delegates to
  both helpers - Add inline comment on the full-path gate guard explaining why scan_mode == "both"
  does not fire that block - Rewrite all diff-path (scenarios 1-4) and full-path scenario tests to
  call _filter_diff_gate / _filter_full_gate from cli.py instead of duplicating the comprehension
  inline; a change to either helper now fails the corresponding tests

* feat(baseline): add baseline subcommand to snapshot current findings

* feat(baseline): add baselined section and stale-entry reporting to PR comment

- build_summary_comment() gains optional `baseline` and `stale` keyword args; when baseline is None,
  all new sections are suppressed so existing behaviour is unchanged - Adds "### Baselined /
  pre-existing (N)" table for surfaced-but-excused findings; only non-baselined surfaced findings
  appear in "### Findings" - Adds "### Baseline entries resolved (N)" list for stale entries - Count
  line switches to "N new, M baselined (pre-existing), K suppressed" when a baseline is in use -
  cli.main() computes stale entries after diff-path baseline marking, passes baseline + stale into
  build_summary_comment(), and prints a [audit-packs] count summary to stdout - 12 new tests in
  tests/test_baseline_report.py; 446 total, 0 failures

* fix(baseline): count line switches to "new" format whenever baseline is active

* feat(baseline): add action.yml inputs and adoption docs

Add baseline-file and baseline-gate-severity inputs to action.yml with corresponding BASELINE_FILE
  and BASELINE_GATE_SEVERITY runs.env entries. Document the baseline adoption workflow in README.md
  (new inputs table rows + "Adopting on a legacy repo" section) and docs/SETUP.md (condensed
  quickstart).

* fix(baseline): rename --output to --baseline-file, fix pkg_version name, pass engine flags to
  assess, fix entrie(s) typo

* fix(baseline): address 9 code-review findings in baseline suppression

#1 — Redaction asymmetry (CRITICAL): capture raw pre-redaction fingerprint in
  redact_scored_findings() and store as ScoredFinding.baseline_fingerprint; diff-gate now uses
  sf.baseline_fingerprint instead of re-fingerprinting redacted evidence so gitleaks secrets
  correctly match the baseline.

#2 — Digit-strip collision (HIGH): normalize_evidence() no longer strips digits; line-drift
  stability comes from excluding finding.line from the primary key, not from scrubbing
  security-relevant numerics like port numbers.

#3 — Gate-severity env bypass (HIGH): validate and normalize args.baseline_gate_severity after
  parse_args so invalid or mis-cased BASELINE_GATE_SEVERITY env values exit 2 instead of silently
  disabling the safety valve.

#4 — Diff-scoped stale false-resolved (HIGH): stale detection removed from diff path (subset scan);
  stale is now computed in full/both mode over the complete raw all_cfs set and reported there.

#5 — Evidence-less fallback line drift (MEDIUM): fallback fingerprint is now engine|check_id|file
  only; line number removed per "advisory only" invariant documented in the module docstring.

#6 — save() crash on missing parent dir (MEDIUM): path.parent.mkdir( parents=True, exist_ok=True)
  before atomic write.

#7 — Safety-valve comment mismatch (MEDIUM): build_summary_comment gains baseline_gate_severity
  param; gate-retained baselined findings route into ### Findings with a safety-valve annotation
  instead of being hidden in the Baselined section.

#8 — Slack/Jira inflated counts (MEDIUM): surfaced filter in post_slack_message and
  create_jira_issue now excludes baselined findings.

#9 — Baseline-file CWD vs workspace (PLAUSIBLE): relative baseline paths are joined to the workspace
  root before use.

Tests: 450 passed, 0 failed (42 baseline/report tests).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>

* chore(deps): sync uv.lock workspace versions to 0.7.6

Rebase onto origin/main kept pyproject version 0.7.6 (main's semantic-release bump) while carrying
  our summary-comment description change; the committed lockfile still pinned 0.7.5. Regenerate
  uv.lock so workspace package versions match pyproject and uv lock --check passes.

---------

Co-authored-by: Claude Fable 5 <noreply@anthropic.com>


## v0.7.6 (2026-07-06)

### Bug Fixes

- **report**: Apply 15 code-review findings from max-effort review
  ([`4fabfc7`](https://github.com/prakharsingh/audit-packs/commit/4fabfc7c87112c31159d63a224432b8c73e216de))

Correctness fixes: - upsert_summary_comment: fix null-body TypeError (`get("body") or ""` guards
  GitHub's "body": null on minimized/deleted comments) - upsert_summary_comment: move
  AUDIT_PACKS_MARKER prepend out of build_summary_comment so Slack / Jira callers receive clean
  Markdown - upsert_summary_comment: add 65 000-char body size guard (GitHub limit 65536) -
  upsert_summary_comment: use str.find() instead of str.index() for Link header parsing to avoid
  ValueError on malformed parts - upsert_summary_comment: guard resp.json() list type before
  iterating - create_jira_issue: remove duplicate findings loop — summary already carries the ###
  Findings section, so the explicit per-finding loop doubled every entry - _finding_body: escape
  evidence backticks with double-backtick delimiters - build_summary_comment: guard f.line == 0 →
  renders "(file)" instead of ":0" - _write_github_output: add try/except OSError + makedirs (same
  Docker-mount hardening already applied to write_job_summary) - cli.py else clause: report the
  correct missing variable name (GITHUB_REPOSITORY vs PR_NUMBER) when only one of the two is unset

Tests: - assert GET raise_for_status called in happy-path upsert tests - add
  test_upsert_propagates_get_http_error (GET 401 propagates) - add
  test_upsert_skips_null_body_comments (body=None doesn't TypeError) - add
  test_upsert_follows_pagination (marker on page 2 → PATCH not POST) - improve
  test_upsert_patches_existing_marked_comment: two-element list so the AUDIT_PACKS_MARKER filter is
  meaningfully exercised - update test_build_summary_comment_has_marker → has_no_marker (marker is
  now prepended by upsert_summary_comment, not build_summary_comment)

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>


## v0.7.5 (2026-07-06)

### Bug Fixes

- **pr-comment**: Replace post_review with upsert_summary_comment; harden write_job_summary
  ([`d3f2b33`](https://github.com/prakharsingh/audit-packs/commit/d3f2b338b1820df7c260a9c895480b48f1a6fee3))

post_review POSTed a new PR review on every run, stacking new inline comments and summary bodies
  indefinitely. Replace with upsert_summary_comment which: - GETs /issues/{pr}/comments (paginated),
  searches for AUDIT_PACKS_MARKER - PATCHes the existing comment if found, otherwise POSTs a new one

build_summary_comment now includes the hidden marker as its first line and a ### Findings section
  with per-finding detail (file:line, evidence, rationale), so the single updatable comment carries
  all context that was previously split across inline review comments.

write_job_summary gains a try/except OSError + makedirs so an unwritable GITHUB_STEP_SUMMARY path
  (stale container mount) prints a warning to stderr rather than raising and aborting the action.

Tests: +3 (391 total, 388 pass, 8 skipped).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>


## v0.7.4 (2026-07-06)

### Bug Fixes

- **soc2**: Generalize src/ guard to all deploy segments; drop unused entrypoint remaps
  ([`3235494`](https://github.com/prakharsingh/audit-packs/commit/323549416553938b336be09e9297827d63549299))

The src/ exclusion that silenced false positives on src/scripts/ paths was only applied to the
  'scripts' segment. Any file under src/infra/, src/deploy/, src/release/, or src/ci/ would still
  fire SOC2-001 via the _deploy_segments branch — the exact same class of false positive.

Apply the guard uniformly: any path containing a 'src' component is treated as application code
  regardless of which segment matched. Adds two regression tests (src/infra no-fire, top-level infra
  fires).

Also remove three unused file-command remaps (GITHUB_ENV, GITHUB_STATE, GITHUB_PATH) from
  entrypoint.sh — only GITHUB_STEP_SUMMARY and GITHUB_OUTPUT are consumed by the Python entrypoint.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>


## v0.7.3 (2026-07-06)

### Bug Fixes

- **docker**: Remap runner file-command paths to container mount point
  ([`125d3ba`](https://github.com/prakharsingh/audit-packs/commit/125d3bab9abc3a20b1d2736313443b731d7d34b5))

The runner passes GITHUB_STEP_SUMMARY, GITHUB_OUTPUT, GITHUB_ENV, GITHUB_STATE, and GITHUB_PATH as
  host-absolute paths (/home/runner/work/_temp/_runner_file_commands/…). Inside the Docker container
  that directory is mounted as /github/file_commands/. Python's open() in append mode creates the
  file at the host path inside the container's ephemeral layer — the runner never sees what was
  written, so the job summary and step outputs were silently dropped.

Fix: remap all five variables to /github/file_commands/<basename> in entrypoint.sh before exec-ing
  Python.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>


## v0.7.2 (2026-07-06)

### Bug Fixes

- **soc2-agent**: Don't flag src/scripts/ as deployment artifacts in SOC2-001
  ([`d43d56e`](https://github.com/prakharsingh/audit-packs/commit/d43d56e929ab38e3640a2dd36791d71b0652f993))

SOC2-001 matched any file with "scripts" anywhere in its path, causing false positives on
  application code like src/scripts/scrapers/*.py. The intent is to flag top-level deployment/CI
  scripts, not files buried under src/.

Fix: treat "scripts" as a deploy signal only when the path does NOT also contain a "src" segment.
  Top-level scripts/ directories still trigger the rule; src/scripts/** no longer does.

Adds two regression tests: the exact dubaideals false-positive path and a positive assertion that
  scripts/ at root is still caught.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>


## v0.7.1 (2026-07-06)

### Bug Fixes

- **docker**: Add entrypoint.sh to set git safe.directory for runner workspace
  ([`fa6eb11`](https://github.com/prakharsingh/audit-packs/commit/fa6eb117ad6ba7356cf218353fd6fcc9ffae87f2))

Docker containers run as root; the GitHub Actions runner owns the workspace files. Git 2.35.2+
  refuses to operate in directories with an owner mismatch, falling through to "Not a git
  repository" (exit 129). This broke git diff for scan-mode=diff and scan-mode=both.

Fix: wrap the Python entrypoint in a shell script that marks the mounted workspace as safe before
  exec-ing the module.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>


## v0.7.0 (2026-07-06)

### Bug Fixes

- **action**: Route github-token and pr-number through inputs to fix Docker action load failure
  ([`e23d6fb`](https://github.com/prakharsingh/audit-packs/commit/e23d6fb03c574c8b7531614e5c007dd09fe053c4))

The `github` context is not valid inside a Docker action's `runs.env`. Lines 163-164 used `${{
  github.token }}` and `${{ github.event.pull_request.number }}` directly in `runs.env`, causing
  GitHub to fail loading `action.yml` with: "Unrecognized named-value: 'github'"

Fix: add two optional inputs (`github-token`, `pr-number`) with the `github` context in their
  `default` values (evaluated in the caller's context, where `github` is valid), and reference `${{
  inputs.github-token }}` / `${{ inputs.pr-number }}` in `runs.env`. Backward-compatible — no
  consumer `with:` changes needed.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>

- **redact**: Redact ControlFinding evidence in compute_coverage; plug OSCAL raw-evidence leak
  ([`324770e`](https://github.com/prakharsingh/audit-packs/commit/324770e0087747d66110a9098f13f817a9edb13e))

On the adjudication-OFF path, ControlStatus.findings held raw (un-redacted) ControlFinding objects.
  The OSCAL sink reads cf.finding.evidence directly from cs.findings, so raw secrets reached
  oscal.json.

Fix: in compute_coverage(), deep-copy each matched ControlFinding with dataclasses.replace(),
  writing the redact_evidence() result back into Finding.evidence before the ControlFinding is
  stored in ControlStatus.findings. The parallel ControlStatus.evidence tuple is now derived from
  the already-redacted findings rather than calling redact_evidence() a second time.

Also update the stale "raw evidence strings" comment on ControlStatus.evidence to reflect that
  evidence is redacted before it reaches this structure.

Add test_compute_coverage_redacts_findings_evidence() to tests/test_redaction_boundary.py — the
  adversarial test that would have caught this regression: asserts no raw AWS key survives in
  cs.findings after compute_coverage(). 370 tests pass, 0 failures.

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

### Chores

- Untrack docs/plans, docs/specs, docs/enhancements via .gitignore
  ([`a97905b`](https://github.com/prakharsingh/audit-packs/commit/a97905b3fee12f0e0c2b30f6961c4d47cc2d0a56))

These directories contain local planning artefacts (implementation plans, design specs, feature
  backlog) that should not be version-controlled. Updated .gitignore to ignore docs/**/plans,
  docs/**/specs, and docs/**/enhancements; removed already-tracked files with git rm --cached.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>

### Code Style

- Ruff-format post cherry-pick
  ([`ca0313f`](https://github.com/prakharsingh/audit-packs/commit/ca0313fab75af5480b71ad51cf8868440e5f4282))

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

### Documentation

- Add design specs for trust framework, feedback flywheel, baseline, and multi-language rules
  ([`90c8444`](https://github.com/prakharsingh/audit-packs/commit/90c8444d116fcdf3ef61e85936b3f3fcb0c442ab))

Four approved brainstorming specs from docs/enhancements/2026-07-05-feature-backlog.md (items 1-3,
  4, 6, 9).

Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>

- Add implementation plans for the four approved feature specs
  ([`43e46c5`](https://github.com/prakharsingh/audit-packs/commit/43e46c5609c967d0539eb655313bcf518a67f596))

Execution order: trust-framework → baseline-suppression → feedback-flywheel (consumes fingerprint +
  suppression store from baseline) → multi-language-rules (independent, parallelizable).

Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>

- **trust**: Apply reality-check fixes to trust framework plan
  ([`74459ce`](https://github.com/prakharsingh/audit-packs/commit/74459ce710cfd145a775f8999c2d37a39918bf14))

- Task 9: fix _fence wrong arity (_fence("EVIDENCE", payload)), add UNTRUSTED delimiter assertion,
  update note with real 2-arg signature - Task 7: add cli.py:1078 console sink and cli.py:30 import
  to strip list; note SARIF is evidence-free (no change needed) - Task 4: add ordering constraint —
  hoist workspace derivation before cli.py:1817 scanners call; add analyze()/assess() re-resolution
  nuance - Task 4: fix action.yml inputs: citation (line 8, not 126-151) - Task 6: correct
  url-credential regex note (masks user+password, host preserved) - Task 7: note _SECRET_ENGINES
  intentional frozenset→set change

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>

- **trust**: Document trust model, opt-in flag, and always-on redaction
  ([`d5bb71f`](https://github.com/prakharsingh/audit-packs/commit/d5bb71f2632626f485fc97fc3b94d6c56cb144f7))

### Features

- **redact**: Pattern-based redact_evidence with fail-closed scrubbing
  ([`1c45b10`](https://github.com/prakharsingh/audit-packs/commit/1c45b1056451e4d13ae4acd750740adfd70c83ba))

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

### Testing

- **redact**: Avoid GitHub secret-scanning false positive in test fixture
  ([`5282ae3`](https://github.com/prakharsingh/audit-packs/commit/5282ae3c71c409d586f010ec61d0313d45063766))

Replace ghp_abcdefghij1234567890 with ghp_XXXXXXXXXXXXXXXXXXXX — same length, same prefix, exercises
  the same regex, but uses a repeated 'X' body that cannot be mistaken for a real token by secret
  scanners.

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>


## v0.6.1 (2026-07-05)

### Bug Fixes

- Post-merge followups — code review fixes, redaction hardening, secret scan fix
  ([#21](https://github.com/prakharsingh/audit-packs/pull/21),
  [`128c9aa`](https://github.com/prakharsingh/audit-packs/commit/128c9aa6211956020242213f6d2333d0055e3dd7))

* docs: add design specs for trust framework, feedback flywheel, baseline, and multi-language rules

Four approved brainstorming specs from docs/enhancements/2026-07-05-feature-backlog.md (items 1-3,
  4, 6, 9).

Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>

* docs: add implementation plans for the four approved feature specs

Execution order: trust-framework → baseline-suppression → feedback-flywheel (consumes fingerprint +
  suppression store from baseline) → multi-language-rules (independent, parallelizable).

* docs(trust): apply reality-check fixes to trust framework plan

- Task 9: fix _fence wrong arity (_fence("EVIDENCE", payload)), add UNTRUSTED delimiter assertion,
  update note with real 2-arg signature - Task 7: add cli.py:1078 console sink and cli.py:30 import
  to strip list; note SARIF is evidence-free (no change needed) - Task 4: add ordering constraint —
  hoist workspace derivation before cli.py:1817 scanners call; add analyze()/assess() re-resolution
  nuance - Task 4: fix action.yml inputs: citation (line 8, not 126-151) - Task 6: correct
  url-credential regex note (masks user+password, host preserved) - Task 7: note _SECRET_ENGINES
  intentional frozenset→set change

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>

* feat(redact): pattern-based redact_evidence with fail-closed scrubbing

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

* docs(trust): document trust model, opt-in flag, and always-on redaction

* fix(redact): redact ControlFinding evidence in compute_coverage; plug OSCAL raw-evidence leak

On the adjudication-OFF path, ControlStatus.findings held raw (un-redacted) ControlFinding objects.
  The OSCAL sink reads cf.finding.evidence directly from cs.findings, so raw secrets reached
  oscal.json.

Fix: in compute_coverage(), deep-copy each matched ControlFinding with dataclasses.replace(),
  writing the redact_evidence() result back into Finding.evidence before the ControlFinding is
  stored in ControlStatus.findings. The parallel ControlStatus.evidence tuple is now derived from
  the already-redacted findings rather than calling redact_evidence() a second time.

Also update the stale "raw evidence strings" comment on ControlStatus.evidence to reflect that
  evidence is redacted before it reaches this structure.

Add test_compute_coverage_redacts_findings_evidence() to tests/test_redaction_boundary.py — the
  adversarial test that would have caught this regression: asserts no raw AWS key survives in
  cs.findings after compute_coverage(). 370 tests pass, 0 failures.

* chore: untrack docs/plans, docs/specs, docs/enhancements via .gitignore

These directories contain local planning artefacts (implementation plans, design specs, feature
  backlog) that should not be version-controlled. Updated .gitignore to ignore docs/**/plans,
  docs/**/specs, and docs/**/enhancements; removed already-tracked files with git rm --cached.

* fix(review): 8 code-review fixes + move control mapping matrix to docs

Security fixes: - coverage.py: redact finding.message alongside evidence so OSCAL and SARIF outputs
  never leak matched secrets (gitleaks tokens, AWS keys) - agents.py: replace undefined `line`
  variable with "" in Cargo.toml and pyproject.toml wildcard-dep fallback — eliminates NameError

Functional fixes: - cli.py: fix init_wizard template role names adversarial/judge →
  challenger/consensus to match _ROLE_DEFAULTS in adjudicate.py - cli.py: thread trust_policy into
  analyze() and assess() so orphan TrustPolicy decisions appear in the trust audit trail - cli.py:
  use _TRUTHY set for TRIVY_ENABLED, TFSEC_ENABLED, GITLEAKS_ENABLED, EMIT_OSCAL, EMIT_COVERAGE,
  EMIT_SARIF — values like "1" and "yes" no longer silently disable engines

Test reliability: - test_redact.py: autouse fixture restores _SECRET_ENGINES after each test to
  prevent cross-test pollution

Efficiency: - trust.py: pre-compute and cache _effective_root() in __post_init__

Docs / tooling: - README.md: move Detailed Control Mapping Matrix to docs/CONTROL_MAPPING_MATRIX.md;
  replace with backlink - generate_control_matrix.py: repoint write target to new doc; add ../
  prefix to rule links so they resolve from docs/; fix --stdout help text

* test(redact): avoid GitHub secret-scanning false positive in test fixture

Replace ghp_abcdefghij1234567890 with ghp_XXXXXXXXXXXXXXXXXXXX — same length, same prefix, exercises
  the same regex, but uses a repeated 'X' body that cannot be mistaken for a real token by secret
  scanners.

* style: ruff-format post cherry-pick

---------

Co-authored-by: Claude Fable 5 <noreply@anthropic.com>


## v0.6.0 (2026-07-05)

### Continuous Integration

- Auto-create OVSX namespace and add VS Code Marketplace publish step
  ([`67d7e43`](https://github.com/prakharsingh/audit-packs/commit/67d7e439bc82d7ad0d03a792aefe10835552b141))

The publish-extension workflow was failing with "Unknown publisher: prakharsingh" because the Open
  VSX namespace hadn't been created yet. Add a create-namespace step (with || true so it is
  idempotent — safe to run even when the namespace already exists) before the ovsx publish.

Also add a Publish to VS Code Marketplace step guarded by VSCE_PAT so the extension is published to
  both registries from the same workflow.

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

### Features

- **trust**: Unified trust framework with fail-closed gate and secret redaction
  ([#20](https://github.com/prakharsingh/audit-packs/pull/20),
  [`abcca67`](https://github.com/prakharsingh/audit-packs/commit/abcca67ea55b0c32051a680e76987503af38986c))

* feat(trust): add TrustPolicy in core with recorded decisions

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

* test(trust): restore back-compat import assertion in test_action_package_reexports_core

* refactor(trust): route ast-rules and scanners resolution through TrustPolicy

* refactor(trust): model-config gating uses core trust, deletes env-check duplicate

* feat(trust): --allow-repo-config CLI flag and action input

Wire a single TrustPolicy per run through main(): hoist workspace derivation, apply the new
  --allow-repo-config flag/env-var into AUDIT_ALLOW_REPO_CONFIG, then thread trust_policy into
  _resolve_scanners_dir, load_model_config, and _resolve_ast_rules_dir.

Add allow-repo-config and redact-engines inputs to action.yml with corresponding
  AUDIT_ALLOW_REPO_CONFIG and AUDIT_REDACT_ENGINES env mappings.

* feat(trust): render trust-decision audit trail in console and job summary

* feat(redact): pattern-based redact_evidence with fail-closed scrubbing

* feat(redact): single post-gate redaction chokepoint; sinks receive pre-redacted evidence

* test(trust): add hostile-repo adversarial fixture

* test(trust): adversarial suite proving gate, redaction, and fencing hold

* docs(trust): document trust model, opt-in flag, and always-on redaction

* fix(redact): redact ControlFinding evidence in compute_coverage; plug OSCAL raw-evidence leak

On the adjudication-OFF path, ControlStatus.findings held raw (un-redacted) ControlFinding objects.
  The OSCAL sink reads cf.finding.evidence directly from cs.findings, so raw secrets reached
  oscal.json.

Fix: in compute_coverage(), deep-copy each matched ControlFinding with dataclasses.replace(),
  writing the redact_evidence() result back into Finding.evidence before the ControlFinding is
  stored in ControlStatus.findings. The parallel ControlStatus.evidence tuple is now derived from
  the already-redacted findings rather than calling redact_evidence() a second time.

Also update the stale "raw evidence strings" comment on ControlStatus.evidence to reflect that
  evidence is redacted before it reaches this structure.

Add test_compute_coverage_redacts_findings_evidence() to tests/test_redaction_boundary.py — the
  adversarial test that would have caught this regression: asserts no raw AWS key survives in
  cs.findings after compute_coverage(). 370 tests pass, 0 failures.

* fix(trust): patch 5 security defects found in code review (C1–C5+Q1)

C1 (Critical): is_workspace_entry used realpath(workspace) vs abspath(path) — the asymmetry made a
  workspace with a symlinked ancestor (macOS /tmp, container mounts) fail-open, trusting hostile
  ast-rules and scanners without opt-in. Fix: normalise both operands with abspath consistently.

C2 (High): model-config was trust-checked against the narrowed --workspace, so audit-models.yaml in
  the repo root was 'outside workspace → trusted' when workspace is a monorepo subdir. Fix: add
  repo_root field to TrustPolicy (defaults to workspace); cli.py sets it to cwd so any cwd-relative
  config requires opt-in.

C3 (High): the redaction chokepoint only covered finding.evidence — finding.message and
  result.rationale (LLM-generated from raw evidence) reached every sink unredacted. Fix:
  redact_scored_findings now redacts all three fields.

C4 (Medium-High): extend _SECRET_PATTERNS with GitHub tokens (ghp_/gho_/ghs_/ ghu_/github_pat_),
  Slack (xoxb-), Google (AIza), Stripe (sk_live_/sk_test_), bare JWTs (eyJ…), unquoted assignments
  (DATABASE_PASSWORD=value), and fix the url-credential regex to allow '/' in passwords.

C5 (Medium): action.yml description for redact-engines claimed "before LLM adjudication" but masking
  runs post-adjudication. Corrected to "before output sinks."

Q1 (cleanup): --allow-repo-config argparse default re-inlined the truthy set instead of calling
  repo_config_allowed() — a security-relevant drift risk. Fixed.

Tests: 11 new regression tests added; full suite 379 passed, 0 failed.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>

* chore: untrack docs/plans, docs/specs, docs/enhancements via .gitignore

These directories contain local planning artefacts (implementation plans, design specs, feature
  backlog) that should not be version-controlled. Updated .gitignore to ignore docs/**/plans,
  docs/**/specs, and docs/**/enhancements; removed already-tracked files with git rm --cached.

---------

Co-authored-by: Claude Fable 5 <noreply@anthropic.com>


## v0.5.8 (2026-07-05)

### Bug Fixes

- Correct --out-dir flag in PSR build_command (was --outdir)
  ([`4550c43`](https://github.com/prakharsingh/audit-packs/commit/4550c433c893748558c5178e188a7b8a13ba6e88))

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

- Hardening, correctness, and doc accuracy (49 commits)
  ([#18](https://github.com/prakharsingh/audit-packs/pull/18),
  [`3f22e88`](https://github.com/prakharsingh/audit-packs/commit/3f22e882fa8691d3862087d2b34c7cf50fd42035))

* chore: untrack agent file(s) + add to .gitignore | ANTIGRAVITY.md

* docs: add Part 3 feature backlog for later brainstorming

* chore: add pytest and pytest-timeout to dev deps

* feat: add repo-config trust gate helper

* fix: block repo-supplied AST rules and scanner plugins unless AUDIT_ALLOW_REPO_CONFIG opt-in

* fix: redact detected secrets in gitleaks output and all report sinks

* fix: sanitize tar extraction and framework install path in pack_install

* fix: gate repo-supplied base_url/api_key_env; fence untrusted content in prompts

* fix: use execFile + workspace-trust gate in VS Code extension

* fix: version all workspace packages in lockstep; track uv.lock; stop silent PyPI skip

* fix: populate GitHub Action outputs via GITHUB_OUTPUT; fix action.yml output declarations

* fix: trigger extension publish on release completion; sync version; pin ovsx; harden

* fix: pin actions to SHAs, drop misleading OIDC perm, add concurrency, harden workflows

* fix: pin checkov/semgrep, use versioned trivy release, reorder Dockerfile layers

* fix: mark controls with zero mapped checks NOT_APPLICABLE instead of PASS

* fix: guard iter_controls against missing crosswalk pack

* fix: make OSCAL assessment-results schema-conformant (start + observations)

* fix: include line, evidence, and model in adjudication cache key

* fix: strip code fences before JSON parse for anthropic/ollama; add json_object format to ollama

* fix: update cache test to use _cache_key() after key format change

* fix: thread model_config into adjudication cache load/save so model changes invalidate

_load_cache / _save_cache previously called _cache_key(cf) without forwarding model_config, so
  model_fp was always "" at runtime — a stale adjudication result survived a model-config change.
  Now both helpers accept model_config and pass it through; adjudicate() forwards its resolved
  config to both call sites.

Updated test_cache_hit_skips_llm_calls to key with the same config used at adjudication time. Added
  test_cache_miss_when_model_changes to exercise the production path directly (_save_cache /
  _load_cache with mismatched configs).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>

* fix: gate extension publish on real main releases, not every workflow_run

workflow_run fires for any completed Release run including PR-triggered ones (skipped jobs still
  conclude 'success'). Added branches:[main] to the trigger and tightened the job if-guard to
  require event=push + head_branch=main so only genuine on-main releases trigger the publish.
  workflow_dispatch bypass preserved for manual re-publish.

* fix: neutralize fence-delimiter injection and filename newlines in adjudication prompts

_fence() now sanitizes the body before wrapping: any line matching
  /^\s*-+\s*(BEGIN|END)\s+UNTRUSTED/i is prefixed with '[sanitized]' so an attacker cannot embed a
  matching delimiter to close the fence early and inject instructions that skew the confidence
  score.

_finding_context() now strips newlines from f.file (POSIX filenames can contain \n, which would
  inject a new prompt field outside any fence) and from f.message for the same reason.

Added tests: test_fence_neutralizes_embedded_delimiter, test_file_path_newlines_stripped.

* fix: clear medium-severity review findings (R.4/R.5/R.6/R.7)

R.4 — Mask evidence at the CLI console sink: cli.py:1197 now calls mask_evidence(f.engine,
  f.evidence) — the last unmasked evidence sink. Closes the defense-in-depth gap for future gitleaks
  edge cases.

R.5 — Fix Dockerfile ai→action install order: packages/ai is now installed before packages/action so
  the local copy satisfies action's audit-packs-ai dependency. Prevents PyPI round-trip on first
  release and offline builds.

R.6 — Only emit GITHUB_OUTPUT keys for artifacts actually produced: the _write_github_output call
  now gates each key on the emit_oscal / emit_coverage / emit_sarif flags so consumers don't receive
  dangling paths when an artifact type is disabled.

R.7 — Add NOT_APPLICABLE to markdown and CLI coverage summaries: both _coverage_md and
  print_local_coverage_matrix now include an n/a bucket so pass + fail + manual + n/a == total
  (matching the HTML renderer).

* chore: clear low-severity review findings (symlink boundary, py floor, oscal, warnings)

Symlink trust boundary: add is_workspace_entry() to trust.py that checks the pre-realpath location
  so a repo symlink pointing outside the workspace is still classified as workspace-supplied
  (untrusted). _resolve_ast_rules_dir and _resolve_scanners_dir now use is_workspace_entry instead
  of is_under. Added two tests to test_trust.py exercising the symlink edge case.

Python floor: bump requires-python to >=3.11.4 in all packages so tarfile.extractall(filter='data')
  (added in 3.11.4) doesn't raise a TypeError on 3.11.0-3.11.3 with a misleading error message.

OSCAL: omit related-observations key for manual findings (empty [] fails strict validators) rather
  than emitting an empty array.

iter_controls: warn to stderr when the primary pack is missing (mirrors the existing warning for
  missing crosswalk packs), instead of silently returning [].

adjudicate.py: add comment linking the inline AUDIT_ALLOW_REPO_CONFIG check to
  trust.repo_config_allowed() and documenting the accepted provider/model risk.

* fix: correct FedRAMP cipher and HIPAA wildcard regexes (word boundaries + array form)

FedRAMP FEDRAMP-001: - Added \b word boundaries so 'description', 'password', and other words
  containing 'des' as a substring no longer trigger the rule. - Moved '3des' before 'des' in the
  alternation so the longer token wins. - Normalised ssl_v3/tls_v1 patterns to ssl_?v?3 /
  tls_?v?1(_1)? to match common variant spellings (ssl3, sslv3, tls1, tlsv1, etc.).

HIPAA HIPAA-002: - Fixed typo \bresourced\b (matched the word "resourced", not "resource"). - Added
  array-bracket support: now matches "Resource": ["*"] and resources = ["*"] in addition to the
  bare-string forms. - Removed the overly broad 'resource\s+.*\*' fallback that caused false
  positives on any Terraform resource block whose file contained a *.

Added 9 tests covering true-positive and false-positive cases for both rules.

* fix: distinguish EngineError from asyncio RuntimeError to stop silent double-runs

Introduces EngineError(Exception) in engines.py; all engine timeout/exit-code failures now raise it
  instead of RuntimeError. The event-loop condition is detected proactively via
  asyncio.get_running_loop() before calling asyncio.run(), so EngineError can never be mistaken for
  a nested-loop signal and trigger the (now removed) sequential fallback.

* fix: run scanners once in both-mode instead of twice

Extracts _run_engines_parallel() as a module-level function that both analyze() and assess() call.
  In both-mode, main() calls it once and passes the result as precomputed_sarif to both functions,
  eliminating the double engine invocation. Adds precomputed_sarif=None parameter to both functions
  so callers can supply pre-run results.

* fix: renumber compliance packs to correct editions and fix AST placements

D.1: Renumber PCI-DSS to v4.0 (Req-3.4→3.5.1, Req-4.1→4.2.1, Req-6.4→6.2.4) D.2: Renumber ISO 27001
  to 2022 Annex A, consolidating duplicates (10 → 7 controls) D.3: Realign SOC 2
  CC6.4/CC6.6/CC6.7/A1.1 titles and mappings to AICPA 2017 TSC D.4: Add SI-10 (input validation),
  move AST-002 (SQLi) from AC-3 to SI-10, move AST-004 from SC-8 to AC-3, add AST-001 to SC-8
  (in-transit detection), move pii-variable-name from SC-28 to SC-13

* fix: reduce false positives across Semgrep rules

- no-tls-verify: remove urllib3.disable_warnings and ssl.create_default_context false positive
  patterns; keep only ssl._create_unverified_context - hardcoded-credential: accept single-quoted
  strings; add placeholder exclusions (CHANGE_ME/PLACEHOLDER/your_/example_/test_/dummy_) -
  missing-audit-log: extend pattern-not to cover $LOG.$METHOD() where $LOG matches log/logger/audit
  variable names, not just logging.$METHOD() - weak-cipher: add usedforsecurity=False exemption; add
  SHA1, 3DES, Blowfish, and ECB mode coverage

* fix: replace substring heuristics in AST rules with anchored matching

- logging-pii: drop 'user'/'patient'/'customer' name substrings as PII proxies; only vars whose type
  is a detected PII class are flagged - public-endpoint-pii: anchor route detection to attribute
  calls (app.get/bp.post etc.) instead of bare substring match; drop 'patient'/'user_profile'/'ssn'
  fallback - unmasked-pii-sink: check keyword args at sink call sites in addition to positional -
  db-user-input: add session.execute/engine.execute; detect '+' concat SQLi; tighten param-name
  check to exact 'request'/'user_input' instead of substring - all rules: word-boundary short PII
  tokens (\bssn\b, \bdob\b, \bcvv\b)

* docs: generate README control matrix from pack YAML (fixes drift)

Add scripts/generate_control_matrix.py which reads all pack YAML files and regenerates the
  MATRIX_START/MATRIX_END block in README.md. The regenerated matrix now includes previously-missing
  trivy, gitleaks, tfsec, and AST mappings (e.g. gitleaks rules under IA-5, AVD-AWS-* under SC-8,
  AST-001/003 under SC-28/AU-3). ISO 27001 block updated to 2022 Annex A IDs; PCI-DSS block updated
  to v4.0 requirement numbers.

* docs: fix stale version/rule/AST references in README and SETUP

- Update all @v1 action references to @v0.5.6 (v1 tag doesn't exist yet) - Fix ast-rules input
  description: it is live, not reserved for Phase 2 - Update control matrix description to list all
  engines (trivy/tfsec/gitleaks) - Fix SETUP.md: replace LaTeX $\ge$ with Unicode ≥

* fix: repair knowledge-graph generator paths for the packages/ layout

- Derive ROOT from Path(__file__).parent.parent instead of hardcoded path - Glob
  packages/*/src/**/*.py instead of non-existent src/audit_packs/ - Write output to
  docs/code_knowledge_graph.md (was ~/.gemini/...) - Handle ast.AsyncFunctionDef alongside
  FunctionDef - Fix internal import prefix to match audit_packs_* package names - Fix relative
  import resolution per-package src root - Regenerated docs/code_knowledge_graph.md with 21 modules
  discovered

* fix: engine robustness — warn on JSON errors, reap zombies, validate declarative config (E.1)

- Log warning before every silent {"runs": []} return on JSONDecodeError (checkov, semgrep, trivy,
  tfsec, gitleaks, declarative engine) - Add await proc.wait() after proc.kill() in all timeout
  handlers to prevent zombie processes - Add start_new_session=True to all create_subprocess_exec
  calls so timed-out child process groups can be cleaned up - DeclarativeEngine.__init__ now
  validates that 'id' and 'executable' are present; raises ValueError with a clear message otherwise
  - DeclarativeEngine.run_scan_async now checks proc.returncode >= 2 and raises EngineError (was
  silently returning empty SARIF)

* fix: CLI correctness — UTF-8 reads, path sep, arg validation, precision cache (E.2)

- open(abs_path) → open(abs_path, encoding="utf-8", errors="ignore") at both changed-file read sites
  in analyze() and assess() - _rel() normalizes path separators with .replace(os.sep, "/") so diff
  keys match on Windows - --adjudication-mode now has choices=["off","advisory","enforce"] so
  argparse rejects invalid values immediately - --confidence-threshold now range-checks [0.0, 1.0]
  with a clear error - Precision cache anchored to workspace: os.path.join(workspace,
  ".audit-cache", ...) - --trivy/--tfsec/--gitleaks use BooleanOptionalAction to allow --no-*
  overrides - run_git_diff wrapped in try/except with a "fetch-depth: 0" hint on failure -
  post_review wrapped in try/except; error is a warning, gate still applies

* fix: AI adjudication robustness — key check, retry, timeout, score clamp (E.3)

- _call_with_retry now only retries transient errors (timeouts, 429, 5xx); ImportError, ValueError,
  and JSONDecodeError propagate immediately - Fail fast on missing API key env vars (after
  confirming the package is installed) so operators get a clear error instead of 3 retry cycles -
  Round-2 ThreadPoolExecutor no longer uses a context manager — uses executor.shutdown(wait=False,
  cancel_futures=True) on TimeoutError so timed-out threads don't block the rest of the pipeline -
  Confidence scores clamped to [0.0, 1.0] with min/max on all reads - Provider validation now runs
  AFTER env-var overrides so env-set providers are also validated (e.g. DETECTOR_PROVIDER=bad-value
  is caught) - Install hint: 'audit-packs[ai]' → 'audit-packs-ai[ai]' (correct package) - Update
  tests: set dummy API key env vars for mocked provider tests

* fix: improve detector-agent accuracy (E.4)

- GDPRAgent GDPR-002: handle ast.AnnAssign targets alongside ast.Assign so typed annotations on PII
  fields are detected - SOC2Agent SOC2-002: check (ast.FunctionDef, ast.AsyncFunctionDef) so async
  write paths without audit logging are flagged - SOC2Agent SOC2-001: require full path segment
  match for deploy/release directories instead of substring, avoiding false positives on names like
  'my_deployment_utils.py' - DataFlowAgent: cap flows per file at 50 and deduplicate by
  (source_type, sink_type) pair to prevent cartesian explosion - Nist80053Agent package.json check:
  use re.search for proper x-wildcard detection instead of 'x' in str which false-positives on
  package names like 'axios' and 'express' - evidence.py fetch_pr_context: add per_page=5 query
  param to commits API call; guard against empty commit messages with (splitlines() or [''])[0]

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

* fix: keep last two segments in semgrep rule-ID normalization; warn on collisions (E.5)

Previously _normalize_rule_id for semgrep kept only the last dot-separated segment, causing rules
  like 'python.rules.no-tls-verify' and 'go.rules.no-tls-verify' to collapse to the same
  'no-tls-verify', silently dropping one finding or mis-attributing confidence scores. Now keeps the
  last two segments so distinct sub-namespaced rules remain distinguishable. Also adds a log.warning
  when two different raw IDs normalize to the same check_id within a single SARIF run so collisions
  are visible.

* chore: clear low-severity code cleanups (F.1)

- report.py: drop unused commit_sha param from build_comments - report.py: derive SARIF driver
  version from importlib.metadata instead of hardcoded "1.0.0" - cli.py: remove dead 'elif not repo:
  pass' branch - cli.py: deduplicate build_summary_comment import (was imported twice) - models.py:
  severity_rank returns 0 for unknown severity instead of raising ValueError

* chore: repo hygiene — gitignore artifacts, fix pre-commit pytest hook (F.2)

- .gitignore: add audit-packs.sarif, oscal.json, coverage.md, coverage.html, *.vsix so generated
  scan artifacts are never committed - .pre-commit-config.yaml: change pre-push pytest entry from
  .venv/bin/pytest to uv run pytest so it works regardless of venv path

* ci: add ruff lint/format and tsc type checks to PR job (F.3)

Adds three steps to the 'test' CI job: - ruff check: fails on lint violations - ruff format --check:
  fails if files would be reformatted - npm ci + npm run compile (tsc): fails on TypeScript type
  errors in the VS Code extension

These gates run on every push/PR and catch regressions before they reach the release job.

* fix: three post-review defects in PII detection, evidence pagination, and JSON parsing

- ast-rules: replace \b word-boundary anchors for ssn/dob/cvv with lookbehind/lookahead on [a-z0-9]
  so underscore-prefixed field names (patient_ssn, user_dob, card_cvv) are correctly matched while
  true mid-word substrings (lesson, doberman, cvvx) remain excluded. Applied identically to
  unmasked-pii-sink.py, logging-pii.py, and public-endpoint-pii.py.

- evidence.py: fetch up to 100 commits (per_page=100) and take the last 5 with [-5:]. GitHub's
  list-commits endpoint is oldest-first, so per_page=5 was returning the 5 oldest subjects,
  contradicting the docstring and weakening evidence_confidence file-reference scoring.

- adjudicate.py: wrap the openai/openai-compatible JSON parse with _clean_json_text so fence-wrapped
  responses from compatible endpoints (vLLM, LiteLLM) don't produce a non-retryable JSONDecodeError.
  The sibling ollama/anthropic/google branches already applied this strip.

* ci: maintain floating v0 tag after each semantic-release

Add a workflow step that force-moves the floating v0 tag to the release commit after
  python-semantic-release publishes. Per-release tags (v0.5.6 etc.) are created by PSR; this step
  adds the major-tag convention that GitHub Actions @v0 refs require.

Bootstrap: run `git tag -f v0 v0.5.6 && git push -f origin v0` once before the next release so @v0
  resolves immediately.

* docs: document AUDIT_ALLOW_REPO_CONFIG trust gate in README

Add a note to the ast-rules input row clarifying that rules inside the scanned repo are silently
  ignored unless AUDIT_ALLOW_REPO_CONFIG=true. Add a new 'Trusting repo-supplied configuration'
  subsection after the Inputs table documenting all three things the flag controls: repo AST rule
  dirs, scanner plugin dirs, and base_url/api_key_env in a repo audit-models.yaml.

* docs: standardize GitHub Action ref to floating @v0

Replace all @v1 and @v0.5.6 pins with @v0 (the floating major tag) across: - docs/SETUP.md (setup
  guide quickstart) - docs/ONBOARDING.md (running the action locally example) -
  examples/workflows/*.yml (all seven example workflow files) -
  packages/action/src/audit_packs_action/cli.py (--init wizard output)

* docs: correct flat pack paths to dir-based layout

CONTRIBUTING.md and examples/README.md told users to create packs/<framework-id>.yaml, but
  packs.py:_pack_path enforces the directory layout packs/<framework-id>/controls.yaml.

- CONTRIBUTING.md: fix scaffold path and update the YAML example to match the real schema
  (schema_version, framework key instead of id, consistent with ONBOARDING.md:294-307) -
  CONTRIBUTING.md: fix three stale file:// links to agents.py, test_packs.py, and nist-800-53.yaml
  that hardcoded a machine-specific absolute path; update nist-800-53.yaml link to its current dir
  layout - examples/README.md: fix org-policy.yaml copy target

* docs: note Workspace Trust requirement in VS Code extension README

extension.ts:58 silently skips scans when the workspace is not trusted (vscode.workspace.isTrusted),
  but the README gave no explanation. A user opening an untrusted folder would see nothing happen
  with no indication why.

Add a callout under Features explaining that Workspace Trust is required and that scans are skipped
  in untrusted workspaces (a security measure since .vscode/settings.json feeds scan parameters).

* fix: correct env var names for adversarial/judge model overrides in action

action.yml was setting ADVERSARIAL_MODEL and JUDGE_MODEL from the adversarial-model and judge-model
  inputs, but adjudicate.py reads CHALLENGER_MODEL and CONSENSUS_MODEL (matching the role names in
  _ROLE_DEFAULTS). The two inputs had no effect.

Fix action.yml to set CHALLENGER_MODEL and CONSENSUS_MODEL. The user-facing input names
  (adversarial-model, judge-model) are intentionally kept for backward compatibility; their
  descriptions now correctly name the underlying roles (challenger, consensus).

Also update README.md inputs table to reflect the corrected env vars.

* fix: skip API key env check when base_url is set (custom/local endpoints)

The hard-fail guard at adjudicate.py rejected calls when api_key_env was configured but the variable
  was absent from the environment, even for custom base_url endpoints (Ollama, vLLM, mock servers)
  that don't require a cloud API key. Scope the check to cloud-only paths (no base_url).

* chore: tighten uv.lock python floor to >=3.11.4

* ci: use --frozen instead of --locked for uv sync

--locked re-resolves the lockfile on the CI runner and fails when the Linux x86_64 resolver produces
  a slightly different resolution graph than the macOS arm64 lockfile that is committed. --frozen
  installs from the committed lockfile as-is, which is the correct CI behaviour.

* ci: add ruff to dev deps and fix all formatting violations

ruff was added to the CI lint/format steps but was never declared as a dev dependency, so it wasn't
  installed in CI. Add ruff>=0.4.8 to the dev dependency group and run ruff format + ruff check
  --fix across the codebase to clear the accumulated formatting drift.

* style: reformat tests with ruff 0.15.20; update pre-commit pin to match

The pre-commit ruff-format hook was pinned to v0.4.8 while CI uses ruff 0.15.20 (from the new dev
  dependency). The formatter output changed between these versions, causing CI format checks to
  fail. Update the pre-commit pin to v0.15.20 and reformat all affected test files so local hooks
  and CI agree.

---------

Co-authored-by: Claude Opus 4.8 <noreply@anthropic.com>

- Install uv in PSR container so semantic release build succeeds
  ([#19](https://github.com/prakharsingh/audit-packs/pull/19),
  [`8d5065c`](https://github.com/prakharsingh/audit-packs/commit/8d5065c942b6beb7cd32a5ee42879ad28715f270))

* fix: install uv in PSR container before building; add --out-dir to workflow build

The PSR Docker container has Python + pip but not uv. The build_command changed from 'python -m
  build' to 'uv build' in b6efee3 without accounting for this — uv: command not found (exit 127)
  aborted every release since.

Fix: prepend 'pip install uv &&' so uv is available inside the PSR container. Also add --out-dir
  dist to the workflow's separate build step so both paths write to the same dist/ directory;
  skip-existing on the pypi-publish step prevents duplicate-upload errors.

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

* chore: update uv.lock for 0.5.7 version bump

---------

Co-authored-by: Claude Sonnet 4.6 <noreply@anthropic.com>

### Documentation

- Correct doc accuracy, standardize @v0 ref, fix broken env vars
  ([#17](https://github.com/prakharsingh/audit-packs/pull/17),
  [`d075501`](https://github.com/prakharsingh/audit-packs/commit/d075501b9c7bc183e89e7fb77e43e4ab80be93d4))

* docs: correct docs accuracy, standardize @v0 ref, fix env vars

Seven correctness fixes found during a full cross-check of six user-facing docs against the current
  codebase:

- chore: remove ANTIGRAVITY.md (replaced by CLAUDE.md adapter) - ci(release): add floating v0 tag
  step so @v0 refs resolve - docs(README): document AUDIT_ALLOW_REPO_CONFIG trust gate; the
  ast-rules input silently ignores repo-supplied rules unless opt-in is set - docs(README, SETUP,
  ONBOARDING, examples/workflows, cli.py): standardize all action refs to floating @v0 (was a mix of
  @v1 and @v0.5.6, neither of which resolved) - docs(CONTRIBUTING, examples): fix pack path
  flat->dir layout (packs/<id>.yaml -> packs/<id>/controls.yaml) and stale file:// links -
  docs(vscode README): add Workspace Trust callout; extension silently skips scans in untrusted
  workspaces with no user-visible explanation - fix(action, README): correct env var names for
  adversarial/judge model overrides (ADVERSARIAL_MODEL/JUDGE_MODEL ->
  CHALLENGER_MODEL/CONSENSUS_MODEL); the old names were never read by adjudicate.py so those inputs
  had no effect - docs(ONBOARDING): fix title, add Nist80053Agent/NoOpAgent to agent list, update
  I/O module count (four -> five, add cli.py), correct pack validation claim (title/schema_version
  not required by load_pack)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>

* fix: install uv in PSR container before building; add --out-dir to workflow build

The PSR Docker container has Python + pip but not uv. The build_command changed from 'python -m
  build' to 'uv build' in b6efee3 without accounting for this — uv: command not found (exit 127)
  aborted every release since.

Fix: prepend 'pip install uv &&' so uv is available inside the PSR container. Also add --out-dir
  dist to the workflow's separate build step so both paths write to the same dist/ directory;
  skip-existing on the pypi-publish step prevents duplicate-upload errors.

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

---------

Co-authored-by: Claude Opus 4.8 <noreply@anthropic.com>


## v0.5.7 (2026-06-28)

### Bug Fixes

- Update package descriptions and trigger release
  ([`e6ec15b`](https://github.com/prakharsingh/audit-packs/commit/e6ec15b4d7f02e28832085a07b8c48f42817a63d))

### Documentation

- Rewrite READMEs for PyPI and OpenVSX marketplace
  ([`cd54cf5`](https://github.com/prakharsingh/audit-packs/commit/cd54cf524b590bad0a9c87f9e4bc1b0a0b7f1160))


## v0.5.6 (2026-06-27)

### Bug Fixes

- Trigger release for PyPI package descriptions
  ([`3fceff4`](https://github.com/prakharsingh/audit-packs/commit/3fceff4cae44ddacfb4b596bde0ae9ebc915b5a2))

### Documentation

- Add readme and description metadata to all workspace packages for PyPI
  ([#16](https://github.com/prakharsingh/audit-packs/pull/16),
  [`29c19dc`](https://github.com/prakharsingh/audit-packs/commit/29c19dc669fe948504668a9872429d354977a09b))

- Update PyPI publishing instructions for token secret
  ([`2743438`](https://github.com/prakharsingh/audit-packs/commit/27434383ee431689bcd946b5b3f942bdb42d77b8))


## v0.5.5 (2026-06-27)

### Bug Fixes

- **ci**: Switch PyPI publishing from OIDC to PYPI_API_TOKEN secret
  ([`9cc07b7`](https://github.com/prakharsingh/audit-packs/commit/9cc07b7652a5972ffccc0c388c72a8f46e8545a4))


## v0.5.4 (2026-06-27)

### Bug Fixes

- **ci**: Fix permission denied on package source egg-info dirs during build
  ([`f86c23f`](https://github.com/prakharsingh/audit-packs/commit/f86c23f423af70f292e7e93a9775dafca7b97ac9))


## v0.5.3 (2026-06-27)

### Bug Fixes

- **ci**: Resolve permission denied on dist/ created by docker semantic release
  ([`5e23a80`](https://github.com/prakharsingh/audit-packs/commit/5e23a804c99b1a31a27cb1bb128f3c7d051e66b2))


## v0.5.2 (2026-06-27)

### Bug Fixes

- **ci**: Fix semantic-release build command CWD setuptools collision
  ([`93d0569`](https://github.com/prakharsingh/audit-packs/commit/93d0569705953f510860e27dbee397e31e093269))


## v0.5.1 (2026-06-27)

### Bug Fixes

- **ci**: Use github_token input parameter in release workflow
  ([`69d3ed2`](https://github.com/prakharsingh/audit-packs/commit/69d3ed2a1d0d5b2fe81c5c7b53b372f2b505063f))


## v0.5.0 (2026-06-27)

### Bug Fixes

- **evidence**: Trigger release for Nist80053Agent parsing fixes
  ([#14](https://github.com/prakharsingh/audit-packs/pull/14),
  [`91ab7db`](https://github.com/prakharsingh/audit-packs/commit/91ab7dbc1171aa904d6487db9ed7089d0a62efe9))

trigger release for Nist80053Agent parsing fixes

### Features

- **ecosystem**: Pluggable scanner plugins, pack registry CLI & contribution tooling
  ([#15](https://github.com/prakharsingh/audit-packs/pull/15),
  [`990cf7f`](https://github.com/prakharsingh/audit-packs/commit/990cf7f2c365ed53f620ff71e78312900647322f))

* feat: refactor notifications, add onboarding features and vscode extension template

- Add Slack/Jira webhook integration for compliance alert notifications - Implement compact coverage
  summaries to prevent exceeding Slack payload sizes - Handle full scan failures correctly in Jira
  tickets - Add interactive bootstrapping wizard (--init) and policy validator (--validate-policy) -
  Introduce vscode-extension template - Add test coverage for notifications and CLI wizard features

* ci: add workflow to publish vscode extension to marketplace and openvsx

- Add GitHub Actions workflow publish-extension.yml to automatically compile and publish the
  extension when a new release is cut - Configure tsconfig.json and build scripts in
  packages/vscode-extension/package.json to compile the extension - Update .gitignore to ignore the
  compiled out/ directory - Update docs/SETUP.md with instructions on setting up publishing secret
  tokens

* ci: fix vscode extension packaging metadata, ignore files, and license

- Add repository field to package.json manifest - Add .vscodeignore to exclude development and
  configuration files from the packaged bundle - Copy main LICENSE into extension folder for
  inclusion in VS Marketplace

* ci: add PyPI automatic publishing workflow

* docs: update installation & release docs and rename package to audit-packs

* test: allow expected quality gate failure in docker smoke test

* ci(vscode-extension): publish to Open VSX Registry and support local VS VSIX install

* build: configure uv link-mode to copy for cross-filesystem compatibility

* feat(ecosystem): pluggable scanner plugins, pack registry CLI, and docs

- Add DeclarativeEngine and load_plugins() to engines.py for YAML-based and entrypoint-based
  third-party scanner plugin support - Add --scanners-dir CLI arg to analyze() and assess() enabling
  concurrent execution of custom plugins alongside built-in engines - Add pack subcommand namespace:
  pack init, validate, test, publish, install - pack install resolves GitHub owner/repo@tag
  shorthands, HTTPS URLs, and local tarballs; extracts and caches to ~/.audit-packs/installed/ -
  pack publish packages controls.yaml, metadata.json, rules/, agents/ into a versioned .tar.gz for
  redistribution - Update _pack_path() to transparently resolve packs from both local dir and global
  ~/.audit-packs/installed/ registry cache - Add unit tests covering declarative engine loading,
  pack init/validate, and publish/install roundtrip (238 passed) - Update docs/SETUP.md with scanner
  plugin and pack CLI usage - Update docs/ONBOARDING.md to use pack CLI for crosswalk pack authoring
  - fix(ci): use GH_TOKEN env var instead of github_token input for python-semantic-release v9 to
  resolve GITHUB_-prefixed secret error

* fix(ci): use github.token instead of secrets.GITHUB_TOKEN

GitHub's validator rejects any secrets context reference whose name starts with GITHUB_.
  github.token is the identical built-in token but accessed through the github expression context,
  bypassing the restriction entirely.

* fix(engines): gracefully skip missing scanner executables

Instead of crashing with a RuntimeError when checkov or semgrep are not on PATH (FileNotFoundError
  from subprocess), print a clear warning to stderr and return an empty SARIF so other engines can
  still run.

* fix(init): use github.token instead of secrets.GITHUB_TOKEN in generated audit.yml

The --init wizard was embedding GITHUB_TOKEN as an env var name in the generated
  .github/workflows/audit.yml template. GitHub's validator rejects any env/secret name starting with
  GITHUB_ in user-defined contexts.

Switched to GH_TOKEN: ${{ github.token }} which is the identical built-in token via the github
  expression context and has no naming restriction.

* fix(cli): bundle default semgrep rules and fix crash when rules_path is empty

### Refactoring

- **evidence**: Robust dependency parsing and line lookup in Nist80053Agent
  ([#13](https://github.com/prakharsingh/audit-packs/pull/13),
  [`d0ccfe0`](https://github.com/prakharsingh/audit-packs/commit/d0ccfe05a1e33ae003cf78e0e676c87b41659baa))

- Replaced simple substring checks in _find_toml_line with strict regex boundary checks
  (?<![a-zA-Z0-9_.-]){term}(?![a-zA-Z0-9_.-]) to prevent package name collisions (e.g. matching
  'flask-app' when looking for 'flask'). - Stripped packaging extras (e.g. 'flask[async]') before
  running validation regex or looking up line numbers. - Added unpinned optional-dependencies check
  in PEP 621 pyproject.toml. - Supported modern Poetry group dependencies (e.g. group.dev) and
  legacy dev-dependencies. - Added comprehensive unit tests in tests/test_agents.py.


## v0.4.0 (2026-06-27)

### Features

- Scanner coverage expansion — Trivy, tfsec, gitleaks
  ([#12](https://github.com/prakharsingh/audit-packs/pull/12),
  [`8910307`](https://github.com/prakharsingh/audit-packs/commit/891030719f45ab65c9f22d4029be194758ee926b))

* docs: add scanner expansion design spec (Trivy + tfsec + gitleaks)

Three new SARIF engine adapters + curated pack mappings for nist-800-53. Trivy covers fs + image
  scanning; gitleaks covers IA-5; tfsec is opt-in (legacy overlap with Checkov/Trivy). CVE→SI-2
  wildcard deferred to Phase 2.


## v0.3.1 (2026-06-26)

### Bug Fixes

- **action**: Shorten description for marketplace compliance
  ([`92e3b79`](https://github.com/prakharsingh/audit-packs/commit/92e3b79e7d8f0ae2674f8cb56c1f5d4b7d494153))


## v0.3.0 (2026-06-26)

### Bug Fixes

- Miscellaneous fixes -
  ([`252ae8a`](https://github.com/prakharsingh/audit-packs/commit/252ae8aec26734eae4db19f97089035cfafd07d5))

- Update run_e2e_manual.py imports for new package names
  ([`95d1c71`](https://github.com/prakharsingh/audit-packs/commit/95d1c71b69b5ed03fd0d0d19e863a7325849bb37))

### Chores

- Add monorepo package scaffolding and workspace config
  ([`bd373b6`](https://github.com/prakharsingh/audit-packs/commit/bd373b68e58465d325635aa2c05ee8c9e6f67ab0))

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

- Untrack local agent/IDE files and update gitignore for open sourcing
  ([`a21df68`](https://github.com/prakharsingh/audit-packs/commit/a21df68ac7993568195dc36065e16c5ecbdd583d))

To prepare the repository for open-sourcing, we keep it minimal by untracking local agent and
  developer helper files (.agent, .agents, .claude, AGENTS.md, gemini.md, CLAUDE.md) that are
  specific to the agentic workspace, while updating .gitignore to exclude them.

### Continuous Integration

- Use uv in test workflow for monorepo support
  ([`206f29c`](https://github.com/prakharsingh/audit-packs/commit/206f29c4999a868e24ba10329f398cb6898e2dad))

### Documentation

- Add architectural alignment design spec
  ([`f4e74f4`](https://github.com/prakharsingh/audit-packs/commit/f4e74f4a519f1e14874e73248da817a1654d0c30))

Five-package monorepo split, pack schema v2, terminology rename, README repositioning.

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

- Add architectural alignment implementation plan
  ([`4b0cd3e`](https://github.com/prakharsingh/audit-packs/commit/4b0cd3ef73bee05cb38acdeee1f936c7d30cd872))

5-task plan: pack schema v2, terminology rename, monorepo scaffolding, module move, README update.
  Full code for every step.

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

- Fix three spec errors — dep graph, roles wrapper, gap count
  ([`f17e073`](https://github.com/prakharsingh/audit-packs/commit/f17e073c633da6b7e4f9ae64b042a3bcfc4dd35e))

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

- Reposition as Evidence-first Compliance Intelligence Engine
  ([`d4b40d0`](https://github.com/prakharsingh/audit-packs/commit/d4b40d043e3436f70b8d25a5350f2f02db601a2d))

- Update ONBOARDING.md for monorepo package layout and schema v2
  ([`5886a5a`](https://github.com/prakharsingh/audit-packs/commit/5886a5a47f72e6ce2a943a37ff55e7d401c3f1ed))

### Features

- Big-bang module move — src/audit_packs/ → packages/*/src/
  ([`6bf70a6`](https://github.com/prakharsingh/audit-packs/commit/6bf70a690bbbfae6cc00d3dca6ad81b64b5090df))

Move all 14 source modules to their respective package homes: - models, diff, normalize, dataflow →
  packages/core/src/audit_packs_core/ - packs, coverage, oscal →
  packages/mapping/src/audit_packs_mapping/ - evidence, agents →
  packages/evidence/src/audit_packs_evidence/ - adjudicate, confidence →
  packages/ai/src/audit_packs_ai/ - engines, report, cli → packages/action/src/audit_packs_action/

Update all imports in moved files and 25 test files to use new package names. Remove "src" from
  pytest pythonpath. Fix packages/action/pyproject.toml (dependencies was nested under
  [project.urls]). Fix Dockerfile install order (packages/ai must precede packages/action to satisfy
  audit-packs-ai dep).

Tests: 186 passed, 9 skipped (env-based), 0 failed.

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

- Pack schema v2 — per-framework dirs, evidence_requirements, mappings
  ([`ad7a24f`](https://github.com/prakharsingh/audit-packs/commit/ad7a24fe0c89a3659bd7280255381abbcb3f1e14))

- Migrate 8 pack files from flat packs/<fw>.yaml (v1, checks/ids) to packs/<fw>/controls.yaml (v2,
  mappings/check_id) - Add scripts/migrate_packs_v2.py for the one-time migration - Add
  ControlFinding.evidence_requirements: tuple = () to models.py - Rewrite packs.py: _pack_path() ->
  <fw>/controls.yaml, _canonical_index and map_findings carry evidence_requirements through,
  load_pack reads org-policy from new subdir path - Update tests/test_packs.py: 4 inline-pack tests
  use v2 format + new test_map_findings_populates_evidence_requirements - Update
  tests/test_rules.py: _nist_semgrep_ids() reads v2 mappings

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

### Refactoring

- Rename adversarial→challenger, judge→consensus in AI ensemble
  ([`5afd754`](https://github.com/prakharsingh/audit-packs/commit/5afd7545dcb619b7c9673769352eec964abc4830))


## v0.2.0 (2026-06-25)

### Bug Fixes

- Resolve 6 review findings in ASTEngine, normalize, and cli
  ([`2fda38e`](https://github.com/prakharsingh/audit-packs/commit/2fda38e19192842b032055ed204a00f36ef2f6ed))

- normalize.py: extract _normalize_rule_id() helper and use it in both sarif_to_findings and
  extract_rule_confidences (with new engine param) so confidence dict keys always match
  Finding.check_id — fixes silent 0.6 fallback for all non-semgrep dotted ruleIds - engines.py: add
  sys.modules cache check in _run_ast_rules_sync to avoid re-exec'ing rule files on every call; move
  del sys.modules on exec_module failure so broken modules are not left cached - engines.py: replace
  asyncio.get_event_loop() with get_running_loop() in CodeQLEngine and ASTEngine (deprecated 3.10+,
  broken in 3.12) - engines.py: add "env" to os.walk exclusion list to prevent scanning python -m
  venv env virtualenvs - cli.py: resolve ast_rules_dir relative to repo_dir at the top of analyze()
  and assess() so direct callers get correct path regardless of process CWD; pass engine name to
  extract_rule_confidences() calls - CLAUDE.md: document ASTEngine as the sole sanctioned in-process
  engine exception to the "never re-implement detection logic" rule

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

- Resolve 8 bugs in ASTEngine, async gather, test isolation, and path handling
  ([`fbed178`](https://github.com/prakharsingh/audit-packs/commit/fbed1782f368b0e438b805d481c29059da3af796))

- engines.py: namespace rule modules as audit_packs.ast_rules.<name> to prevent clobbering stdlib
  modules (ast, os, re, etc.) if a rule file shares a name - engines.py: run
  ASTEngine._run_ast_rules_sync via run_in_executor so it no longer blocks the event loop during
  filesystem walk and AST parsing - cli.py: include ast_task inside asyncio.gather in analyze() so
  exceptions are handled uniformly and don't trigger redundant re-runs of checkov/semgrep - cli.py:
  join relative ast_rules_dir to workspace in main() so it resolves correctly when CWD differs from
  GITHUB_WORKSPACE - test_ast_rules.py: guard _load_rule() against None spec/spec.loader so a
  missing rule file raises ImportError rather than crashing all test collection - test_live_llm.py:
  replace shutil.rmtree('.audit-cache') with isolated_cache fixture that patches
  adjudicate._CACHE_DIR to tmp_path per test - test_live_llm.py: wrap test bodies in try/finally to
  reset server_fail_verifier, eliminating ordering-sensitive global state - test_live_llm.py: bind
  MockLLMServer to port 0 and read assigned port from server_address[1], eliminating TOCTOU race in
  get_free_port() - test_live_llm.py: skip if openai package not installed -
  test_e2e_integration.py: skip if checkov or semgrep not on PATH

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

### Features

- Implement Option A AST rules engine and Option C live LLM test coverage
  ([`407009b`](https://github.com/prakharsingh/audit-packs/commit/407009bb5ccf589dbba7bbc70d7fe4c8e69a03ba))


## v0.1.1 (2026-06-25)

### Bug Fixes

- Add [ai] optional deps; actionable ImportError for missing LLM packages; Dockerfile INSTALL_AI ARG
  ([`bd95e7f`](https://github.com/prakharsingh/audit-packs/commit/bd95e7fe23afd161bea4ec3b3d8b674918cf0a6f))

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

- Correct ScoredFinding field access in integration test
  ([`cd5b9ba`](https://github.com/prakharsingh/audit-packs/commit/cd5b9ba20cdd0ae612d28de575a088a01f9fb665))

- Key ev_conf_map by (check_id, file, line) tuple in analyze() to prevent id() aliasing
  ([`60e7445`](https://github.com/prakharsingh/audit-packs/commit/60e74450df8c89a094b741d44f58805bda53c1ba))

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

- Key ev_conf_map by tuple in assess(); add codeql_sarif_dir param to assess()
  ([`e6f7dcf`](https://github.com/prakharsingh/audit-packs/commit/e6f7dcfbfed57347e524f4d9616d72d299765a3d))

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

- Map ssl-verify-disabled, tls-enabled-false, pii-variable-name to NIST controls; add
  forward-direction pack test
  ([`1d84942`](https://github.com/prakharsingh/audit-packs/commit/1d84942258f8e5b2d382de1f13f01214e63b745f))


## v0.1.0 (2026-06-25)

### Chores

- Add .agents compatibility symlink and finalize episodic log
  ([`b633808`](https://github.com/prakharsingh/audit-packs/commit/b633808cab78615203c94c3d3fcab2f84c18078e))

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

- Configure pre-commit hooks, semantic versioning, and CI/CD release workflow
  ([`70fe726`](https://github.com/prakharsingh/audit-packs/commit/70fe726298402eb5fa8e10af6aac4a88f0abf8a8))

- Sync agentic brain — skills, memory, and install manifest
  ([`bb3e00a`](https://github.com/prakharsingh/audit-packs/commit/bb3e00ade6266f787900cd2109d4eed094b705eb))

Update skill index and manifest with new engineering agent skills, refresh working memory and review
  queue, graduate two candidates, add episodic learnings, and update install.json.

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

- Update episodic agent learnings log
  ([`02633a3`](https://github.com/prakharsingh/audit-packs/commit/02633a30d942077bf380f4c8253d34920f840c23))

### Documentation

- Add codebase onboarding guide, compliance design plan, and repository documentation
  ([`60fa991`](https://github.com/prakharsingh/audit-packs/commit/60fa99114f7b2ef3bf2f1bdb1ecd61a6888d6b74))

- Compliance framework extension design spec
  ([`0c94c97`](https://github.com/prakharsingh/audit-packs/commit/0c94c973c5dd2d3b2124ff1fd8b63e659ba339e9))

Phase 1: evidence enrichment, prompt-agent ensemble, confidence-weighted false-positive gate. Phase
  2 stub: DetectionAgent ABC for framework-specific detection agents (GDPR, HIPAA, SOC2, FedRAMP,
  OrgPolicy).

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

### Features

- Add default semgrep detection rules
  ([`3378226`](https://github.com/prakharsingh/audit-packs/commit/3378226004fd248acde71715d0a47e38eff65240))

- Add FedRAMP, GDPR, HIPAA, ISO 27001, PCI-DSS, and Org Policy compliance packs
  ([`5c7d692`](https://github.com/prakharsingh/audit-packs/commit/5c7d6925141146a2788557147aaacef3717feb47))

- Add SEO metadata to coverage HTML and extend report pipeline
  ([`2fa6341`](https://github.com/prakharsingh/audit-packs/commit/2fa6341040cd5197cd9ab14c41f29380796beb29))

Add seo-title, seo-description, seo-canonical-url action inputs; inject Open Graph, JSON-LD, and
  canonical link tags into coverage.html output. Extend CLI to thread SEO params through assess().
  Add CHANGELOG.md and document release workflow in CONTRIBUTING.md.

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

- Format review comments and implement PR gating based on severity threshold
  ([#7](https://github.com/prakharsingh/audit-packs/pull/7),
  [`0888b18`](https://github.com/prakharsingh/audit-packs/commit/0888b184d19f1af2356cf9cd506fe0328ee3fc7b))

- Implement 6-signal composite confidence scoring model
  ([`7866f67`](https://github.com/prakharsingh/audit-packs/commit/7866f67ba9e1b8cc97ceebbf7a814eb6f1510102))

- Implement checkov and semgrep subprocess runners with custom weak-cipher rule
  ([#6](https://github.com/prakharsingh/audit-packs/pull/6),
  [`b99c011`](https://github.com/prakharsingh/audit-packs/commit/b99c011c42389fea6d1471bc20d24a88034c1c93))

- Implement control coverage computation
  ([`b2bdb6f`](https://github.com/prakharsingh/audit-packs/commit/b2bdb6fc9508612d3b2ca67123265f707ce55ada))

- Implement control-mapping pack loader and crosswalk mapper
  ([#5](https://github.com/prakharsingh/audit-packs/pull/5),
  [`2b770bf`](https://github.com/prakharsingh/audit-packs/commit/2b770bfd635726d7ec38764536c36e79a53a9bfc))

- Implement data flow analysis source-transform-sink extraction
  ([`e9fe6a1`](https://github.com/prakharsingh/audit-packs/commit/e9fe6a17a779a984629e63e5b61d3a21190bb087))

- Implement framework-specific detection agents and sequential debate pipeline
  ([`67debfb`](https://github.com/prakharsingh/audit-packs/commit/67debfb87ac219bb2a9f1570b13684e5413449b2))

- Implement orchestration CLI and integration test running Checkov and Semgrep
  ([#8](https://github.com/prakharsingh/audit-packs/pull/8),
  [`8c43046`](https://github.com/prakharsingh/audit-packs/commit/8c4304681a89ffe97a45516690d40a2e19902e02))

- Implement OSCAL assessment results schema generation
  ([`558ee5a`](https://github.com/prakharsingh/audit-packs/commit/558ee5a3af1a3cc495ab352c63277d9588c7a630))

- Implement unified diff parser to resolve changed line ranges
  ([#3](https://github.com/prakharsingh/audit-packs/pull/3),
  [`a57357d`](https://github.com/prakharsingh/audit-packs/commit/a57357d6fa5a15dee28bd642b388472f66dd3754))

- Integrate debate pipeline, confidence gating, and coverage reporting
  ([`955b236`](https://github.com/prakharsingh/audit-packs/commit/955b236b8956f08bb3af624f200a705a8b73c7db))

- Normalize SARIF engine reports into standard Finding models
  ([#4](https://github.com/prakharsingh/audit-packs/pull/4),
  [`ff6b4b0`](https://github.com/prakharsingh/audit-packs/commit/ff6b4b033e72696215adc6e61e36d6896bb0050e))

- Package orchestrator as a Docker GitHub Action
  ([#9](https://github.com/prakharsingh/audit-packs/pull/9),
  [`184ec29`](https://github.com/prakharsingh/audit-packs/commit/184ec292d9fec3a8a4d147021e51eff09d96b1c5))

- Scaffold project metadata and define Finding/ControlFinding models for control mapping
  ([#2](https://github.com/prakharsingh/audit-packs/pull/2),
  [`fc7c860`](https://github.com/prakharsingh/audit-packs/commit/fc7c8600d5cb45a762834100757c1f3b059332bf))
