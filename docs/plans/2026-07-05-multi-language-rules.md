# Multi-Language Rule Coverage Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** JS/TS, Go, and Terraform/JSON-IAM detection rules (TLS bypass, weak crypto, hardcoded credentials, wildcard IAM) as Semgrep YAML, mapped to controls through the canonical NIST pack, with per-rule vulnerable/clean fixtures.

**Architecture:** Content wave on the existing Semgrep engine — no new engine. Rules live in the existing concern-based files under `rules/` (one YAML file holds multiple per-language rules). Pack mappings go ONLY in `packs/nist-800-53/controls.yaml`; crosswalk packs inherit via `maps_to`. Small plumbing: file-extension allowlist, language detection, and JS/Go dataflow pattern sets.

**Tech Stack:** Semgrep YAML rules, Python 3.11+, pytest with a parametrized fixture harness invoking the `semgrep` CLI (guard with `shutil.which`).

**Spec:** `docs/specs/2026-07-05-multi-language-rules-design.md`

**Execution order note:** Independent of the other three plans. Can run in parallel with any of them.

## Global Constraints

- Check-ID naming: `<concern>-<lang>` (e.g. `no-tls-verify-js`, `weak-cipher-go`).
- Every rule ships with BOTH a vulnerable fixture (must fire) and a clean near-miss fixture (must NOT fire) under `real_world_fixtures/<language>/`.
- Pack mappings only in `packs/nist-800-53/controls.yaml` (engine `semgrep`); never edit crosswalk packs for this.
- AST engine (`engines.py:320`) is untouched.
- Semgrep rule `severity` uses Semgrep's own vocabulary (`ERROR`/`WARNING`), matching the existing rules.
- Fixture tests skip cleanly when `semgrep` is not installed: `pytest.mark.skipif(shutil.which("semgrep") is None, ...)`.
- Conventional commits. Run tests with `uv run pytest`.

---

### Task 1: Fixture harness

**Files:**
- Create: `tests/test_multilang_rules.py` (harness + parametrization table; cases added per task)
- Create: `real_world_fixtures/javascript/`, `real_world_fixtures/go/`, `real_world_fixtures/iam/` (directories, populated in Tasks 2–5)

**Interfaces:**
- Produces: `run_semgrep(paths: list[str]) -> dict[str, set[str]]` — maps relative fixture path → set of check IDs that fired; `CASES` table each row `(fixture_relpath, must_fire: set[str], must_not_fire: set[str])`.

- [ ] **Step 1: Write the harness (no cases yet — one sanity case against an EXISTING rule proves the harness itself)**

```python
# tests/test_multilang_rules.py
"""Fixture-driven proof for the multi-language Semgrep rules.

Each case pins: this fixture file fires exactly these check IDs (and
explicitly NOT these near-miss IDs). Add a row per rule, per language.
"""
import json
import os
import shutil
import subprocess

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RULES = os.path.join(REPO, "rules")
FIXTURES = os.path.join(REPO, "real_world_fixtures")

semgrep_missing = shutil.which("semgrep") is None


def run_semgrep(paths):
    """Run semgrep with the repo rules over fixture paths → {relpath: {check_ids}}."""
    proc = subprocess.run(
        ["semgrep", "scan", "--config", RULES, "--json", "--quiet",
         "--metrics", "off", *paths],
        capture_output=True, text=True, timeout=300, cwd=REPO,
    )
    assert proc.returncode in (0, 1), f"semgrep failed: {proc.stderr}"
    fired: dict[str, set] = {}
    for result in json.loads(proc.stdout)["results"]:
        rel = os.path.relpath(result["path"], REPO)
        # semgrep prefixes check_id with the rules path; keep the last segment
        check = result["check_id"].split(".")[-1]
        fired.setdefault(rel, set()).add(check)
    return fired


# (fixture_relpath, must_fire, must_not_fire)
CASES = [
    # harness sanity: the existing python rule still fires on a python fixture
    # (pick any existing fixture that test_e4_detector_accuracy relies on, or
    #  add real_world_fixtures/python/tls_bypass.py with ssl._create_unverified_context)
]


@pytest.mark.skipif(semgrep_missing, reason="semgrep CLI not installed")
@pytest.mark.parametrize("relpath,must_fire,must_not_fire", CASES,
                         ids=[c[0] for c in CASES])
def test_rule_fires_exactly_as_pinned(relpath, must_fire, must_not_fire):
    fired = run_semgrep([os.path.join(REPO, relpath)]).get(relpath, set())
    missing = must_fire - fired
    unexpected = must_not_fire & fired
    assert not missing, f"{relpath}: expected {missing} to fire; got {fired}"
    assert not unexpected, f"{relpath}: {unexpected} must NOT fire; got {fired}"
```

Populate the sanity row: create `real_world_fixtures/python/tls_bypass.py`:

```python
import ssl

ctx = ssl._create_unverified_context()
```

and add to `CASES`:

```python
    ("real_world_fixtures/python/tls_bypass.py", {"no-tls-verify"}, set()),
```

- [ ] **Step 2: Run the harness**

Run: `uv run pytest tests/test_multilang_rules.py -v`
Expected: PASS (or SKIP if semgrep isn't installed locally — then run once in an env with semgrep before committing; CI has it via the Semgrep engine dependency)

- [ ] **Step 3: Commit**

```bash
git add tests/test_multilang_rules.py real_world_fixtures/python/tls_bypass.py
git commit -m "test(rules): parametrized semgrep fixture harness"
```

---

### Task 2: TLS-bypass rules — JS/TS and Go

**Files:**
- Modify: `rules/no-tls-verify.yaml` (append two rules)
- Create: `real_world_fixtures/javascript/tls_bypass.js`, `real_world_fixtures/javascript/tls_clean.js`
- Create: `real_world_fixtures/go/tls_bypass.go`, `real_world_fixtures/go/tls_clean.go`
- Modify: `tests/test_multilang_rules.py` (add 4 cases)

**Interfaces:**
- Produces: check IDs `no-tls-verify-js`, `no-tls-verify-go` (consumed by Task 6 mappings).

- [ ] **Step 1: Add the failing test cases**

Append to `CASES`:

```python
    ("real_world_fixtures/javascript/tls_bypass.js",
     {"no-tls-verify-js"}, set()),
    ("real_world_fixtures/javascript/tls_clean.js",
     set(), {"no-tls-verify-js"}),
    ("real_world_fixtures/go/tls_bypass.go",
     {"no-tls-verify-go"}, set()),
    ("real_world_fixtures/go/tls_clean.go",
     set(), {"no-tls-verify-go"}),
```

Create the fixtures.

`real_world_fixtures/javascript/tls_bypass.js`:

```javascript
const https = require("https");

// vulnerable: certificate validation disabled
const agent = new https.Agent({ rejectUnauthorized: false });

process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

https.get("https://internal.example.com", { agent }, (res) => res.resume());
```

`real_world_fixtures/javascript/tls_clean.js`:

```javascript
const https = require("https");

// near-miss: the string appears only in a comment — rejectUnauthorized: false
// and the real option is true
const agent = new https.Agent({ rejectUnauthorized: true });

const note = "docs say never set rejectUnauthorized to false";
https.get("https://internal.example.com", { agent }, (res) => res.resume());
```

`real_world_fixtures/go/tls_bypass.go`:

```go
package main

import (
	"crypto/tls"
	"net/http"
)

func insecureClient() *http.Client {
	// vulnerable: certificate validation disabled
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	return &http.Client{Transport: tr}
}
```

`real_world_fixtures/go/tls_clean.go`:

```go
package main

import (
	"crypto/tls"
	"net/http"
)

func secureClient() *http.Client {
	// near-miss: explicit false, and a comment mentioning InsecureSkipVerify: true
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: false},
	}
	return &http.Client{Transport: tr}
}
```

- [ ] **Step 2: Run to verify failure**

Run: `uv run pytest tests/test_multilang_rules.py -v`
Expected: the 2 `tls_bypass` cases FAIL (`no-tls-verify-js`/`-go` never fire — rules don't exist); the 2 clean cases PASS vacuously.

- [ ] **Step 3: Append the rules**

In `rules/no-tls-verify.yaml`, append to the `rules:` list (semgrep syntactic patterns, not regex, so comments and strings do NOT match — that's what makes the clean fixtures pass):

```yaml
  - id: no-tls-verify-js
    languages: [javascript, typescript]
    severity: ERROR
    message: >
      TLS certificate verification is disabled (rejectUnauthorized: false or
      NODE_TLS_REJECT_UNAUTHORIZED=0). This allows man-in-the-middle attacks
      and violates transmission confidentiality controls (NIST SC-8).
    patterns:
      - pattern-either:
          - pattern: |
              { ..., rejectUnauthorized: false, ... }
          - pattern: process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"
          - pattern: process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'
  - id: no-tls-verify-go
    languages: [go]
    severity: ERROR
    message: >
      TLS certificate verification is disabled (InsecureSkipVerify: true).
      This allows man-in-the-middle attacks and violates transmission
      confidentiality controls (NIST SC-8).
    patterns:
      - pattern: |
          tls.Config{..., InsecureSkipVerify: true, ...}
```

- [ ] **Step 4: Run tests**

Run: `uv run pytest tests/test_multilang_rules.py -v`
Expected: all cases PASS. If the object-pattern for JS or the composite-literal pattern for Go doesn't match with your semgrep version, verify against `semgrep --validate --config rules/no-tls-verify.yaml` and adjust the pattern (NOT the fixture) until the vulnerable fixture fires and the clean one doesn't.

- [ ] **Step 5: Commit**

```bash
git add rules/no-tls-verify.yaml real_world_fixtures/javascript/ real_world_fixtures/go/ tests/test_multilang_rules.py
git commit -m "feat(rules): TLS-bypass detection for JS/TS and Go"
```

---

### Task 3: Weak-crypto rules — JS/TS and Go

**Files:**
- Modify: `rules/weak-cipher.yaml` (append two rules)
- Create: `real_world_fixtures/javascript/weak_crypto.js`, `real_world_fixtures/javascript/crypto_clean.js`
- Create: `real_world_fixtures/go/weak_crypto.go`, `real_world_fixtures/go/crypto_clean.go`
- Modify: `tests/test_multilang_rules.py` (add 4 cases)

**Interfaces:**
- Produces: check IDs `weak-cipher-js`, `weak-cipher-go` (consumed by Task 6).

- [ ] **Step 1: Add the failing test cases and fixtures**

Append to `CASES`:

```python
    ("real_world_fixtures/javascript/weak_crypto.js", {"weak-cipher-js"}, set()),
    ("real_world_fixtures/javascript/crypto_clean.js", set(), {"weak-cipher-js"}),
    ("real_world_fixtures/go/weak_crypto.go", {"weak-cipher-go"}, set()),
    ("real_world_fixtures/go/crypto_clean.go", set(), {"weak-cipher-go"}),
```

`real_world_fixtures/javascript/weak_crypto.js`:

```javascript
const crypto = require("crypto");

// vulnerable: deprecated createCipher + weak digests
const cipher = crypto.createCipher("aes-256-cbc", "passphrase");
const h1 = crypto.createHash("md5").update("data").digest("hex");
const h2 = crypto.createHash("sha1").update("data").digest("hex");
```

`real_world_fixtures/javascript/crypto_clean.js`:

```javascript
const crypto = require("crypto");

// clean: createCipheriv with explicit iv, sha256 digest
const iv = crypto.randomBytes(16);
const key = crypto.randomBytes(32);
const cipher = crypto.createCipheriv("aes-256-cbc", key, iv);
const h = crypto.createHash("sha256").update("data").digest("hex");
```

`real_world_fixtures/go/weak_crypto.go`:

```go
package main

import (
	"crypto/des"
	"crypto/md5"
	"crypto/rc4"
)

func weak(data, key []byte) {
	_ = md5.Sum(data)
	_, _ = des.NewCipher(key)
	_, _ = rc4.NewCipher(key)
}
```

`real_world_fixtures/go/crypto_clean.go`:

```go
package main

import (
	"crypto/aes"
	"crypto/sha256"
)

func strong(data, key []byte) {
	_ = sha256.Sum256(data)
	_, _ = aes.NewCipher(key)
}
```

- [ ] **Step 2: Run to verify failure**

Run: `uv run pytest tests/test_multilang_rules.py -v`
Expected: the two `weak_crypto` cases FAIL.

- [ ] **Step 3: Append the rules to `rules/weak-cipher.yaml`**

```yaml
  - id: weak-cipher-js
    languages: [javascript, typescript]
    severity: WARNING
    message: >
      Weak or deprecated cryptography (createCipher, MD5, SHA-1). Use
      createCipheriv with a modern algorithm and SHA-256+ digests
      (NIST SC-13 — Cryptographic Protection).
    patterns:
      - pattern-either:
          - pattern: crypto.createCipher(...)
          - pattern: crypto.createHash("md5")
          - pattern: crypto.createHash("sha1")
          - pattern: crypto.createHash('md5')
          - pattern: crypto.createHash('sha1')
  - id: weak-cipher-go
    languages: [go]
    severity: WARNING
    message: >
      Weak cryptographic primitive (MD5, DES, RC4). Use crypto/aes and
      crypto/sha256 or better (NIST SC-13 — Cryptographic Protection).
    patterns:
      - pattern-either:
          - pattern: md5.Sum(...)
          - pattern: md5.New(...)
          - pattern: des.NewCipher(...)
          - pattern: des.NewTripleDESCipher(...)
          - pattern: rc4.NewCipher(...)
```

- [ ] **Step 4: Run tests**

Run: `uv run pytest tests/test_multilang_rules.py -v`
Expected: all PASS

- [ ] **Step 5: Commit**

```bash
git add rules/weak-cipher.yaml real_world_fixtures/javascript/ real_world_fixtures/go/ tests/test_multilang_rules.py
git commit -m "feat(rules): weak-crypto detection for JS/TS and Go"
```

---

### Task 4: Hardcoded-credential rules — JS/TS and Go

**Files:**
- Modify: `rules/hardcoded-credential.yaml` (append two rules)
- Create: `real_world_fixtures/javascript/hardcoded_creds.js`, `real_world_fixtures/javascript/creds_clean.js`
- Create: `real_world_fixtures/go/hardcoded_creds.go`, `real_world_fixtures/go/creds_clean.go`
- Modify: `tests/test_multilang_rules.py` (add 4 cases)

**Interfaces:**
- Produces: check IDs `hardcoded-credential-js`, `hardcoded-credential-go` (consumed by Task 6).

- [ ] **Step 1: Add the failing test cases and fixtures**

Append to `CASES`:

```python
    ("real_world_fixtures/javascript/hardcoded_creds.js",
     {"hardcoded-credential-js"}, set()),
    ("real_world_fixtures/javascript/creds_clean.js",
     set(), {"hardcoded-credential-js"}),
    ("real_world_fixtures/go/hardcoded_creds.go",
     {"hardcoded-credential-go"}, set()),
    ("real_world_fixtures/go/creds_clean.go",
     set(), {"hardcoded-credential-go"}),
```

`real_world_fixtures/javascript/hardcoded_creds.js`:

```javascript
// vulnerable: literal secrets assigned to credential-named variables
const password = "hunter2hunter2";
const apiKey = "sk_live_51HxTestTestTestTest";
const config = { secret: "super-secret-value-123" };
```

`real_world_fixtures/javascript/creds_clean.js`:

```javascript
// clean: credentials from the environment
const password = process.env.DB_PASSWORD;
const apiKey = process.env.STRIPE_KEY;
const config = { secret: process.env.APP_SECRET };
```

`real_world_fixtures/go/hardcoded_creds.go`:

```go
package main

// vulnerable: literal secrets in credential-named variables
var password = "hunter2hunter2"
var apiKey = "sk_live_51HxTestTestTestTest"

const dbSecret = "super-secret-value-123"
```

`real_world_fixtures/go/creds_clean.go`:

```go
package main

import "os"

// clean: credentials from the environment
var password = os.Getenv("DB_PASSWORD")
var apiKey = os.Getenv("STRIPE_KEY")
```

- [ ] **Step 2: Run to verify failure**

Run: `uv run pytest tests/test_multilang_rules.py -v`
Expected: the two `hardcoded_creds` cases FAIL.

- [ ] **Step 3: Append the rules to `rules/hardcoded-credential.yaml`**

Use metavariable-regex so only credential-NAMED targets with literal string values fire (env reads don't match `"..."` string-literal patterns):

```yaml
  - id: hardcoded-credential-js
    languages: [javascript, typescript]
    severity: ERROR
    message: >
      Hardcoded credential assigned to a secret-named variable. Load secrets
      from the environment or a secret manager (NIST IA-5 — Authenticator
      Management).
    patterns:
      - pattern-either:
          - pattern: $NAME = "$VALUE"
          - pattern: const $NAME = "$VALUE"
          - pattern: let $NAME = "$VALUE"
          - pattern: var $NAME = "$VALUE"
          - pattern: "{ ..., $NAME: \"$VALUE\", ... }"
      - metavariable-regex:
          metavariable: $NAME
          regex: (?i)^(password|passwd|secret|api_?key|access_?token|auth_?token)$
      - metavariable-regex:
          metavariable: $VALUE
          regex: .{8,}
  - id: hardcoded-credential-go
    languages: [go]
    severity: ERROR
    message: >
      Hardcoded credential assigned to a secret-named variable. Load secrets
      from the environment or a secret manager (NIST IA-5 — Authenticator
      Management).
    patterns:
      - pattern-either:
          - pattern: var $NAME = "$VALUE"
          - pattern: const $NAME = "$VALUE"
          - pattern: $NAME := "$VALUE"
      - metavariable-regex:
          metavariable: $NAME
          regex: (?i)^(password|passwd|secret|api_?key|access_?token|auth_?token|dbsecret|db_secret)$
      - metavariable-regex:
          metavariable: $VALUE
          regex: .{8,}
```

- [ ] **Step 4: Run tests + validate rule syntax**

Run: `semgrep --validate --config rules/hardcoded-credential.yaml && uv run pytest tests/test_multilang_rules.py -v`
Expected: validation OK, all cases PASS. Iterate on the patterns (not fixtures) if semgrep's string-metavariable syntax differs in the installed version.

- [ ] **Step 5: Commit**

```bash
git add rules/hardcoded-credential.yaml real_world_fixtures/javascript/ real_world_fixtures/go/ tests/test_multilang_rules.py
git commit -m "feat(rules): hardcoded-credential detection for JS/TS and Go"
```

---

### Task 5: Over-permissive IAM rules — Terraform HCL and JSON

**Files:**
- Modify: `rules/overpermissive-iam.yaml` (append two rules)
- Create: `real_world_fixtures/iam/wildcard_policy.tf`, `real_world_fixtures/iam/scoped_policy.tf`
- Create: `real_world_fixtures/iam/wildcard_policy.json`, `real_world_fixtures/iam/scoped_policy.json`
- Modify: `tests/test_multilang_rules.py` (add 4 cases)

**Interfaces:**
- Produces: check IDs `overpermissive-iam-hcl`, `overpermissive-iam-json` (consumed by Task 6).

- [ ] **Step 1: Add the failing test cases and fixtures**

Append to `CASES`:

```python
    ("real_world_fixtures/iam/wildcard_policy.tf", {"overpermissive-iam-hcl"}, set()),
    ("real_world_fixtures/iam/scoped_policy.tf", set(), {"overpermissive-iam-hcl"}),
    ("real_world_fixtures/iam/wildcard_policy.json", {"overpermissive-iam-json"}, set()),
    ("real_world_fixtures/iam/scoped_policy.json", set(), {"overpermissive-iam-json"}),
```

`real_world_fixtures/iam/wildcard_policy.tf`:

```hcl
data "aws_iam_policy_document" "bad" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}
```

`real_world_fixtures/iam/scoped_policy.tf`:

```hcl
data "aws_iam_policy_document" "good" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::my-bucket/*"]
  }
}
```

(Note the scoped resource ends in `/*` — an ARN path wildcard, which must NOT fire; the rule targets bare `"*"`.)

`real_world_fixtures/iam/wildcard_policy.json`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": "*", "Resource": "*",
     "Principal": {"AWS": "*"}}
  ]
}
```

`real_world_fixtures/iam/scoped_policy.json`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": "s3:GetObject",
     "Resource": "arn:aws:s3:::my-bucket/*"}
  ]
}
```

- [ ] **Step 2: Run to verify failure**

Run: `uv run pytest tests/test_multilang_rules.py -v`
Expected: the two `wildcard_policy` cases FAIL.

- [ ] **Step 3: Append the rules to `rules/overpermissive-iam.yaml`**

```yaml
  - id: overpermissive-iam-hcl
    languages: [hcl]
    severity: ERROR
    message: >
      IAM policy grants wildcard actions or resources ("*"). Scope permissions
      to specific actions and ARNs (NIST AC-6 — Least Privilege).
    patterns:
      - pattern-either:
          - pattern: actions = ["*"]
          - pattern: resources = ["*"]
  - id: overpermissive-iam-json
    languages: [json]
    severity: ERROR
    message: >
      IAM policy grants wildcard Action, Resource, or Principal ("*"). Scope
      permissions to specific actions and ARNs (NIST AC-6 — Least Privilege).
    patterns:
      - pattern-either:
          - pattern: '"Action": "*"'
          - pattern: '"Resource": "*"'
          - pattern: '"AWS": "*"'
          - pattern: '"Action": ["*"]'
          - pattern: '"Resource": ["*"]'
```

- [ ] **Step 4: Run tests + validate**

Run: `semgrep --validate --config rules/overpermissive-iam.yaml && uv run pytest tests/test_multilang_rules.py -v`
Expected: all PASS. The bare-`"*"` patterns must not match the `arn:...:/*` scoped fixture (they won't — pattern matches the whole string literal).

- [ ] **Step 5: Commit**

```bash
git add rules/overpermissive-iam.yaml real_world_fixtures/iam/ tests/test_multilang_rules.py
git commit -m "feat(rules): wildcard-IAM detection for Terraform HCL and JSON policies"
```

---

### Task 6: Canonical pack mappings

**Files:**
- Modify: `packs/nist-800-53/controls.yaml`
- Test: `tests/test_multilang_mappings.py` (create)

**Interfaces:**
- Consumes: check IDs from Tasks 2–5; `map_findings` from `audit_packs_mapping.packs` (`packs.py:115`).
- Produces: control mappings — `no-tls-verify-js`/`-go` → SC-8; `weak-cipher-js`/`-go` → SC-13; `hardcoded-credential-js`/`-go` → IA-5; `overpermissive-iam-hcl`/`-json` → AC-6.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_multilang_mappings.py
import os

import pytest

from audit_packs_core.models import Finding
from audit_packs_mapping.packs import map_findings

PACKS_DIR = os.path.join(os.path.dirname(__file__), "..", "packs")

NEW_CHECKS = [
    ("no-tls-verify-js", "SC-8"),
    ("no-tls-verify-go", "SC-8"),
    ("weak-cipher-js", "SC-13"),
    ("weak-cipher-go", "SC-13"),
    ("hardcoded-credential-js", "IA-5"),
    ("hardcoded-credential-go", "IA-5"),
    ("overpermissive-iam-hcl", "AC-6"),
    ("overpermissive-iam-json", "AC-6"),
]


def _finding(check_id):
    return Finding(check_id=check_id, engine="semgrep", file="x", line=1,
                   severity="high", message="m", evidence="e")


@pytest.mark.parametrize("check_id,control_id", NEW_CHECKS)
def test_new_check_maps_to_canonical_control(check_id, control_id):
    cfs = map_findings([_finding(check_id)], PACKS_DIR, ["nist-800-53"])
    assert any(cf.control_id == control_id for cf in cfs), (
        f"{check_id} did not map to {control_id}"
    )


@pytest.mark.parametrize("check_id,_control", NEW_CHECKS[:2])
def test_new_check_inherits_through_a_crosswalk(check_id, _control):
    cfs = map_findings([_finding(check_id)], PACKS_DIR, ["soc2"])
    assert cfs, f"{check_id} produced no soc2 control findings via crosswalk"
```

- [ ] **Step 2: Run to verify failure**

Run: `uv run pytest tests/test_multilang_mappings.py -v`
Expected: all FAIL (no mappings yet)

- [ ] **Step 3: Add the mappings**

In `packs/nist-800-53/controls.yaml`, extend the `mappings:` list of each target control (find the control by `id:`; if a control lacks `semgrep` in `supported_scanners`, add it):

Under `- id: SC-8`:

```yaml
  - engine: semgrep
    check_id: no-tls-verify-js
  - engine: semgrep
    check_id: no-tls-verify-go
```

Under `- id: SC-13`:

```yaml
  - engine: semgrep
    check_id: weak-cipher-js
  - engine: semgrep
    check_id: weak-cipher-go
```

Under `- id: IA-5`:

```yaml
  - engine: semgrep
    check_id: hardcoded-credential-js
  - engine: semgrep
    check_id: hardcoded-credential-go
```

Under `- id: AC-6`:

```yaml
  - engine: semgrep
    check_id: overpermissive-iam-hcl
  - engine: semgrep
    check_id: overpermissive-iam-json
```

If any of SC-8/SC-13/IA-5/AC-6 does not exist in the pack yet, add the control with `title` from NIST 800-53 Rev 5 (SC-8 "Transmission Confidentiality and Integrity", SC-13 "Cryptographic Protection", IA-5 "Authenticator Management", AC-6 "Least Privilege"), `supported_scanners: [semgrep]`, `evidence_requirements: []`. If the crosswalk test fails because soc2's `maps_to` doesn't cover one of these NIST controls, that's expected inheritance behavior — pick a crosswalked control that exists (check `packs/soc2/controls.yaml`) and adjust the test's target control, NOT the crosswalk pack.

- [ ] **Step 4: Run tests**

Run: `uv run pytest tests/test_multilang_mappings.py tests/test_matrix_generator.py -v`
Expected: all PASS

- [ ] **Step 5: Commit**

```bash
git add packs/nist-800-53/controls.yaml tests/test_multilang_mappings.py
git commit -m "feat(packs): map JS/Go/IAM rules to canonical NIST controls"
```

---

### Task 7: Plumbing — extensions, language detection, dataflow patterns

**Files:**
- Modify: `packages/action/src/audit_packs_action/cli.py:470-476` and `cli.py:680-686` (extension→language map), `cli.py:542` (`_read_all_files` allowlist)
- Modify: `packages/core/src/audit_packs_core/dataflow.py` (JS/Go pattern sets + dispatch)
- Test: `tests/test_dataflow.py` (extend), `tests/test_cli_helpers.py` (extend)

**Interfaces:**
- Produces: `extract_data_flows(text, "javascript")` and `extract_data_flows(text, "go")` return flows; `_detect_language(path: str) -> str` helper replacing the two inline conditionals.

- [ ] **Step 1: Write the failing tests**

```python
# append to tests/test_dataflow.py
def test_js_flow_env_to_http():
    from audit_packs_core.dataflow import extract_data_flows

    text = (
        "const token = process.env.API_TOKEN;\n"
        "fetch('https://api.example.com', {headers: {auth: token}});\n"
    )
    flows = extract_data_flows(text, "javascript")
    assert flows, "expected at least one js flow (env_var → http_call)"


def test_go_flow_env_to_exec():
    from audit_packs_core.dataflow import extract_data_flows

    text = (
        'cmd := os.Getenv("USER_CMD")\n'
        "exec.Command(cmd).Run()\n"
    )
    flows = extract_data_flows(text, "go")
    assert flows, "expected at least one go flow (env_var → subprocess)"
```

```python
# append to tests/test_cli_helpers.py
def test_detect_language_extensions():
    from audit_packs_action.cli import _detect_language

    assert _detect_language("a.py") == "python"
    assert _detect_language("a.tf") == "hcl"
    assert _detect_language("a.js") == "javascript"
    assert _detect_language("a.tsx") == "javascript"
    assert _detect_language("a.go") == "go"
    assert _detect_language("a.yaml") == "yaml"
```

- [ ] **Step 2: Run to verify failure**

Run: `uv run pytest tests/test_dataflow.py tests/test_cli_helpers.py -v`
Expected: new tests FAIL

- [ ] **Step 3: Implement**

In `dataflow.py`, add pattern sets next to the Python ones (`dataflow.py:16-42`), mirroring their structure:

```python
_JS_SOURCE_PATTERNS = [
    (re.compile(r"\bprocess\.env\b"), "env_var"),
    (re.compile(r"\breq\.(body|query|params)\b"), "user_input"),
]

_JS_SINK_PATTERNS = [
    (re.compile(r"\bfetch\s*\("), "http_call"),
    (re.compile(r"\baxios\.(get|post|put|delete)\s*\("), "http_call"),
    (re.compile(r"\b(console\.log|logger\.\w+)\s*\("), "log_write"),
    (re.compile(r"\.(query|execute)\s*\("), "db_write"),
]

_GO_SOURCE_PATTERNS = [
    (re.compile(r"\bos\.Getenv\s*\("), "env_var"),
    (re.compile(r"\br\.(FormValue|URL\.Query)\b"), "user_input"),
]

_GO_SINK_PATTERNS = [
    (re.compile(r"\bexec\.Command\s*\("), "subprocess"),
    (re.compile(r"\bhttp\.(Get|Post)\s*\("), "http_call"),
    (re.compile(r"\b(log\.Print\w*|fmt\.Print\w*)\s*\("), "log_write"),
    (re.compile(r"\bdb\.(Exec|Query)\s*\("), "db_write"),
]
```

Add `_extract_js_flows(text)` and `_extract_go_flows(text)` functions with the SAME line-pairing logic as `_extract_python_flows` (read that function first and mirror it — same transform handling, same DataFlow construction; the transform-name set can be shared). Extend the `extract_data_flows` dispatch:

```python
    if language == "javascript":
        return _extract_js_flows(file_text)
    if language == "go":
        return _extract_go_flows(file_text)
```

In `cli.py`, add the helper and replace both inline conditionals (`cli.py:470-476`, `cli.py:680-686`):

```python
_EXT_LANG = {
    ".py": "python", ".tf": "hcl",
    ".js": "javascript", ".jsx": "javascript",
    ".ts": "javascript", ".tsx": "javascript",
    ".go": "go",
}


def _detect_language(path: str) -> str:
    for ext, lang in _EXT_LANG.items():
        if path.endswith(ext):
            return lang
    return "yaml"
```

Both call sites become `data_flows[rel_path] = extract_data_flows(file_text, _detect_language(rel_path))`.

In `_read_all_files` (`cli.py:542`), extend the extension allowlist tuple with `".js", ".jsx", ".ts", ".tsx", ".go"`.

- [ ] **Step 4: Run tests**

Run: `uv run pytest tests/test_dataflow.py tests/test_cli_helpers.py -v && uv run pytest tests/ -q`
Expected: all PASS

- [ ] **Step 5: Commit**

```bash
git add packages/core/src/audit_packs_core/dataflow.py packages/action/src/audit_packs_action/cli.py tests/test_dataflow.py tests/test_cli_helpers.py
git commit -m "feat(dataflow): JS/Go language detection and flow patterns"
```

---

### Task 8: README language matrix + changelog

**Files:**
- Modify: `README.md`, `CHANGELOG.md`

- [ ] **Step 1: Add the language-support matrix to README**

Near the Supported Scanners table:

```markdown
## Language coverage (built-in rules)

Detection via external scanners (Checkov, Trivy, gitleaks, …) is
language-agnostic. audit-packs' own Semgrep rule set covers:

| Language | TLS bypass | Weak crypto | Hardcoded creds | Wildcard IAM | PII / audit-log rules |
|---|---|---|---|---|---|
| Python | ✅ | ✅ | ✅ | — | ✅ |
| JavaScript / TypeScript | ✅ | ✅ | ✅ | — | Phase 2 |
| Go | ✅ | ✅ | ✅ | — | Phase 2 |
| Terraform (HCL) | — | — | — | ✅ | — |
| IAM policy JSON | — | — | — | ✅ | — |

Custom AST rules (`ast-rules/`) remain Python-only; multi-language AST
analysis (tree-sitter) is the planned Phase 2.
```

- [ ] **Step 2: CHANGELOG entry**

```markdown
### Added
- Multi-language detection rules: TLS bypass, weak crypto, and hardcoded
  credentials for JavaScript/TypeScript and Go; wildcard-IAM detection for
  Terraform HCL and IAM policy JSON. Mapped to NIST SC-8/SC-13/IA-5/AC-6
  (all crosswalked frameworks inherit).
```

- [ ] **Step 3: Full suite + commit**

Run: `uv run pytest tests/ -q`
Expected: all PASS

```bash
git add README.md CHANGELOG.md
git commit -m "docs(rules): language coverage matrix"
```
