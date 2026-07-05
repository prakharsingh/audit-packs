"""Integration tests: verify tfsec_enabled/gitleaks_enabled route engines into the pipeline."""

from unittest.mock import patch


_EMPTY_SARIF = {"runs": []}


def test_analyze_signature_accepts_tfsec_gitleaks_params():
    import inspect

    from audit_packs_action.cli import analyze

    sig = inspect.signature(analyze)
    assert "tfsec_enabled" in sig.parameters
    assert "gitleaks_enabled" in sig.parameters
    assert sig.parameters["tfsec_enabled"].default is False
    assert sig.parameters["gitleaks_enabled"].default is False


def test_assess_signature_accepts_tfsec_gitleaks_params():
    import inspect

    from audit_packs_action.cli import assess

    sig = inspect.signature(assess)
    assert "tfsec_enabled" in sig.parameters
    assert "gitleaks_enabled" in sig.parameters
    assert sig.parameters["tfsec_enabled"].default is False
    assert sig.parameters["gitleaks_enabled"].default is False


def test_analyze_tfsec_engine_invoked_when_enabled(tmp_path):
    """TfsecEngine.run_scan_async must be called in the parallel gather when tfsec_enabled=True."""
    from audit_packs_action.cli import analyze
    from audit_packs_action.engines import (
        CheckovEngine,
        SemgrepEngine,
        TfsecEngine,
        ASTEngine,
        GitleaksEngine,
    )

    tfsec_called = []

    async def _mock_tfsec(self, target, options):
        tfsec_called.append(target)
        return _EMPTY_SARIF

    async def _noop(self, *a, **kw):
        return _EMPTY_SARIF

    with (
        patch.object(CheckovEngine, "run_scan_async", _noop),
        patch.object(SemgrepEngine, "run_scan_async", _noop),
        patch.object(TfsecEngine, "run_scan_async", _mock_tfsec),
        patch.object(ASTEngine, "run_scan_async", _noop),
        patch.object(GitleaksEngine, "run_scan_async", _noop),
    ):
        try:
            analyze(
                str(tmp_path),
                {},
                str(tmp_path),
                "",
                ["nist-800-53"],
                tfsec_enabled=True,
            )
        except Exception:
            pass

    assert tfsec_called, (
        "TfsecEngine.run_scan_async was not called despite tfsec_enabled=True"
    )


def test_analyze_tfsec_engine_not_invoked_when_disabled(tmp_path):
    """TfsecEngine.run_scan_async must NOT be called when tfsec_enabled=False (the default)."""
    from audit_packs_action.cli import analyze
    from audit_packs_action.engines import (
        CheckovEngine,
        SemgrepEngine,
        TfsecEngine,
        ASTEngine,
        GitleaksEngine,
    )

    tfsec_called = []

    async def _mock_tfsec(self, target, options):
        tfsec_called.append(target)
        return _EMPTY_SARIF

    async def _noop(self, *a, **kw):
        return _EMPTY_SARIF

    with (
        patch.object(CheckovEngine, "run_scan_async", _noop),
        patch.object(SemgrepEngine, "run_scan_async", _noop),
        patch.object(TfsecEngine, "run_scan_async", _mock_tfsec),
        patch.object(ASTEngine, "run_scan_async", _noop),
        patch.object(GitleaksEngine, "run_scan_async", _noop),
    ):
        try:
            analyze(
                str(tmp_path),
                {},
                str(tmp_path),
                "",
                ["nist-800-53"],
                tfsec_enabled=False,
            )
        except Exception:
            pass

    assert not tfsec_called, (
        "TfsecEngine.run_scan_async was called despite tfsec_enabled=False"
    )
