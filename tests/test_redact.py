from audit_packs_core.redact import redact_evidence, add_masked_engine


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


def test_env_config_widens_masked_engines(monkeypatch):
    monkeypatch.setenv("AUDIT_REDACT_ENGINES", "my-scanner, other-scanner")
    from audit_packs_core.redact import apply_engine_config, redact_evidence

    apply_engine_config()
    assert "raw" not in redact_evidence("my-scanner", "raw evidence text")
    assert "raw" not in redact_evidence("other-scanner", "raw evidence text")
