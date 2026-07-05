# audit-packs — Enhancement & Feature Backlog (Part 3)

> Status: BRAINSTORM SEEDS. Do not implement directly. Each item feeds a future
> `superpowers:brainstorming` session, then `superpowers:writing-plans`.
> Source: exhaustive code & tech review, 2026-07-05.

## Trust & safety (differentiators for a compliance tool)
1. **Unified trust model + `--allow-repo-config` gate.** One documented flag governing
   repo-supplied AST rules, scanner plugins, and `audit-models.yaml`. Turns three
   RCE/exfil criticals into an explicit, auditable opt-in. (Batch A ships the safe
   default; this item is the productized, documented trust framework around it.)
2. **Evidence redaction layer.** A single chokepoint that masks secret-bearing evidence
   before ANY sink (PR / Slack / Jira / OSCAL / console), configurable per engine.
3. **Prompt-injection hardening + adversarial fixture suite.** A "hostile repo" fixture
   under real_world_fixtures/ with injection payloads; assert findings survive adjudication.

## Product features
4. **False-positive feedback loop.** Wire PR-comment reactions or a `/audit dismiss`
   command to the missing `beta` increment in confidence.py:update_precision — activates
   the Bayesian scoring already built. This is the data flywheel.
5. **OSCAL schema validation in CI** (beyond the Batch C shape fix) + a README control-matrix
   generator from pack YAML, wired to CI to kill drift permanently.
6. **Baseline / suppression file** (`.audit-packs-baseline.json`) so teams adopt on a
   brownfield repo without a wall of red. Biggest adoption blocker today.
7. **Pack content versioning & provenance** (`standard_edition`, `last_reviewed`, `source`).
   Would have prevented the PCI/ISO mislabeling. (Batch D fixes the current mislabel;
   this productizes edition metadata + a validation gate.)
8. **Prebuilt GHCR image for the Action** (minutes saved per consumer job) + a floating
   `v1`/`v0` tag so the documented quick-start resolves. (Batch B ships the tag; the
   prebuilt image is the larger perf project.)
9. **Multi-language rule coverage.** Rules are Python-only; add JS/TS (`rejectUnauthorized:
   false`), Go (`InsecureSkipVerify: true`), Terraform/JSON IAM policies.
10. **Adjudication budget & determinism.** Max findings adjudicated per run, `temperature=0`
    for deterministic ENFORCE verdicts, per-run token cap. Trust prerequisites for `enforce`.

## Suggested brainstorm order
Trust framework (1-3) → feedback flywheel (4) → adoption (6) → coverage (9) → the rest.
