import pytest
import audit_packs_core.redact as _redact_mod
from audit_packs_core.redact import redact_evidence, add_masked_engine


@pytest.fixture(autouse=True)
def _reset_secret_engines():
    """Restore _SECRET_ENGINES to its initial state after each test."""
    original = set(_redact_mod._SECRET_ENGINES)
    yield
    _redact_mod._SECRET_ENGINES.clear()
    _redact_mod._SECRET_ENGINES.update(original)


def test_gitleaks_fully_masked():
    out = redact_evidence("gitleaks", "AKIAIOSFODNN7EXAMPLE")
    assert out.startswith("[secret redacted — fingerprint ")
    assert "AKIA" not in out


def test_aws_key_scrubbed_from_other_engines():
    out = redact_evidence("semgrep", 'aws_key = "AKIAIOSFODNN7EXAMPLE"')
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "fingerprint" in out
    assert "aws_key" in out  # surrounding context preserved


def test_pem_block_scrubbed():
    evidence = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----"
    out = redact_evidence("checkov", evidence)
    assert "MIIEow" not in out


def test_bearer_token_scrubbed():
    out = redact_evidence(
        "semgrep", "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.x.y"
    )
    assert "eyJhbGci" not in out


def test_connection_string_password_scrubbed():
    out = redact_evidence("trivy", "postgres://admin:s3cretpw@db.internal:5432/app")
    assert "s3cretpw" not in out
    assert "db.internal" in out


def test_clean_evidence_unchanged():
    assert redact_evidence("semgrep", "verify=False") == "verify=False"


def test_redaction_fails_closed(monkeypatch):
    import audit_packs_core.redact as redact_mod

    monkeypatch.setattr(
        redact_mod, "_SECRET_PATTERNS", [(None, None)]
    )  # force a TypeError inside
    out = redact_mod.redact_evidence("semgrep", "anything sensitive")
    assert "anything sensitive" not in out
    assert "fingerprint" in out


def test_add_masked_engine_widens_full_masking():
    add_masked_engine("my-scanner")
    out = redact_evidence("my-scanner", "some raw evidence")
    assert "some raw evidence" not in out


def test_mask_evidence_alias_still_works():
    from audit_packs_core.redact import mask_evidence

    assert mask_evidence("gitleaks", "topsecret").startswith("[secret redacted")
    assert mask_evidence("semgrep", "verify=False") == "verify=False"


def test_github_token_scrubbed():
    """C4: GitHub PATs (ghp_, gho_, ghs_, ghu_, github_pat_) must be redacted."""
    # Use "XXXX…" body — not a real token, avoids triggering secret scanning on test data.
    for prefix in ("ghp_", "gho_", "ghs_", "ghu_", "github_pat_"):
        token = prefix + "X" * 20
        out = redact_evidence("semgrep", f"token: {token}")
        assert token not in out, f"GitHub token with prefix {prefix!r} leaked"


def test_slack_token_scrubbed():
    """C4: Slack API tokens (xoxb-) must be redacted."""
    out = redact_evidence("semgrep", "slack_token = xoxb-1234-5678-ABCDEFGHIJKLMN")
    assert "xoxb-1234" not in out


def test_google_api_key_scrubbed():
    """C4: Google API keys (AIza…35 chars) must be redacted."""
    key = "AIzaSyD-1234567890abcdefghijklmnopqrstu"
    out = redact_evidence("trivy", f"GOOGLE_API_KEY={key}")
    assert key not in out


def test_stripe_key_scrubbed():
    """C4: Stripe live/test keys must be redacted."""
    for kind in ("live", "test"):
        key = f"sk_{kind}_abcdefghijklmnopqrstuvwx"
        out = redact_evidence("semgrep", f"stripe_key = {key!r}")
        assert key not in out, f"Stripe {kind!r} key leaked"


def test_jwt_scrubbed():
    """C4: Bare JWTs (no 'bearer' prefix) must be redacted."""
    jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0In0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    out = redact_evidence("semgrep", f"token={jwt}")
    assert jwt not in out


def test_url_credential_with_slash_in_password_scrubbed():
    """C4: URL passwords containing '/' (e.g. path separators) must be scrubbed."""
    url = "mongodb://user:p/w0rd@db.internal/app"
    out = redact_evidence("trivy", url)
    # The password segment 'p/w0rd' must be gone
    assert "p/w0rd" not in out


def test_unquoted_assignment_scrubbed():
    """C4: Unquoted password assignments (YAML/env format) must be redacted."""
    evidence = "DATABASE_PASSWORD=supersecret123"
    out = redact_evidence("semgrep", evidence)
    assert "supersecret123" not in out



def test_env_config_widens_masked_engines(monkeypatch):
    monkeypatch.setenv("AUDIT_REDACT_ENGINES", "my-scanner, other-scanner")
    from audit_packs_core.redact import apply_engine_config, redact_evidence

    apply_engine_config()
    assert "raw" not in redact_evidence("my-scanner", "raw evidence text")
    assert "raw" not in redact_evidence("other-scanner", "raw evidence text")
