# Design: Multi-Language Rule Coverage

Date: 2026-07-05
Status: Approved
Source: docs/enhancements/2026-07-05-feature-backlog.md, item 9
Related specs: [trust framework](2026-07-05-trust-framework-design.md)
(redaction covers new-language evidence), [baseline/suppression](2026-07-05-baseline-suppression-design.md)

## Goal

Catch the named gaps — `rejectUnauthorized: false` (JS/TS),
`InsecureSkipVerify: true` (Go), wildcard IAM (Terraform/JSON) — mapped to
controls and evidenced, using the already-integrated Semgrep engine. A
content wave, not an engine project. All three language groups ship together.

## Context

audit-packs' own rules are Python-only: the 7 Semgrep rules in `rules/` all
declare `languages: [python]`; the AST engine (`engines.py:320`) uses
Python's `ast` module and walks only `*.py`. Language detection is
extension-based (`cli.py:470`, allowlist `cli.py:542`); `dataflow.py` has
Python and HCL pattern sets only.

## Decisions made

- **Mechanism:** Semgrep-first. Rejected: tree-sitter AST engine (months of
  engine work before any coverage ships, larger trust surface — remains the
  documented Phase-2 path, per `action.yml`); per-language native scanners
  (gosec, eslint-plugin-security — heavy dependency/normalization burden for
  pattern-shaped gaps; still available piecemeal via the declarative-plugin
  mechanism).

## 1. Rule organization

Rules stay **concern-based, not language-based**: `rules/no-tls-verify.yaml`
gains sibling rules `no-tls-verify-js` and `no-tls-verify-go` next to the
existing Python rule (one Semgrep YAML file holds multiple rules, each with
its own `languages:`). Check-ID naming convention: `<concern>-<lang>`.

First wave:

| Language | Rules |
|---|---|
| JS/TS | `rejectUnauthorized: false`; `NODE_TLS_REJECT_UNAUTHORIZED=0`; weak crypto (`createCipher`, md5/sha1); hardcoded credentials |
| Go | `InsecureSkipVerify: true`; weak crypto imports (`crypto/md5`, `crypto/des`, `crypto/rc4`); hardcoded credentials |
| Terraform / JSON IAM | wildcard `Action` / `Resource` / `Principal` in IAM policies — both `aws_iam_policy` JSON and `aws_iam_policy_document` HCL — extending the existing `overpermissive-iam` concern |

## 2. Pack mappings — canonical only

New `(semgrep, check_id)` pairs are mapped **once, in the canonical
NIST 800-53 pack** (`packs/nist-800-53/controls.yaml`): SC-8/SC-13 for
TLS/crypto, IA-5 for credentials, AC-6 for IAM. Crosswalk packs (SOC 2,
PCI-DSS, ISO 27001, HIPAA, GDPR, FedRAMP) inherit through their existing
`maps_to` crosswalks (`packs.py:71-156`) — zero per-framework work.

## 3. Plumbing — small, bounded changes

- Extension→language map (`cli.py:470,680`) and `_read_all_files` allowlist
  (`cli.py:542`) gain `.js .jsx .ts .tsx .go`.
- `dataflow.py` gains `_JS_*` and `_GO_*` pattern sets alongside Python/HCL,
  so the flow-proximity component (20% of the composite score) works for the
  new languages instead of defaulting.
- AST engine: **untouched**; stays Python-only.
- README gains a language-support matrix making the coverage claim explicit.

## 4. Fixtures and testing — the bulk of the work

TDD per rule. Under `real_world_fixtures/<language>/`, each rule ships:

- one vulnerable file (must fire), and
- one clean near-miss file (must NOT fire — e.g. `rejectUnauthorized: false`
  in a comment; `InsecureSkipVerify` set to `false`).

A parametrized pytest harness runs Semgrep over the fixtures and asserts
exactly the expected check IDs fire on vulnerable files and none on clean
ones. Plus one mapping test per language asserting new check IDs resolve to
controls through the canonical pack and at least one crosswalk.

## Error handling

Nothing new: Semgrep failures flow through existing engine error paths; an
unmapped check ID falls through `map_findings` harmlessly (and the mapping
tests prevent shipping one).

## Interactions with the other designs

- New-rule evidence (e.g. hardcoded credentials in JS/Go) flows through the
  trust framework's redaction chokepoint.
- Findings are fingerprintable and baselinable with zero extra work.

## Out of scope

- Tree-sitter multi-language AST engine (Phase 2, per `action.yml`).
- Native per-language scanners as bundled engines.
- Languages beyond JS/TS, Go, Terraform/JSON in this wave.
