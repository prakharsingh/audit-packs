"""Tests for small CLI helper functions that don't need a full engine stack."""

from audit_packs_action.cli import _write_github_output


def test_write_github_output(tmp_path, monkeypatch):
    out = tmp_path / "gh_out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    _write_github_output(
        {"oscal-path": "oscal.json", "sarif-path": "audit-packs.sarif"}
    )
    content = out.read_text()
    assert "oscal-path=oscal.json" in content
    assert "sarif-path=audit-packs.sarif" in content


def test_write_github_output_noop_without_env(monkeypatch):
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    _write_github_output({"x": "y"})  # must not raise
