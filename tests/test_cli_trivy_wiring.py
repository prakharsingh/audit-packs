"""Integration tests: verify trivy_enabled=True actually routes TrivyEngine into the pipeline."""

from unittest.mock import patch


_EMPTY_SARIF = {"runs": []}


def test_analyze_signature_accepts_trivy_params():
    import inspect

    from audit_packs_action.cli import analyze

    sig = inspect.signature(analyze)
    assert "trivy_enabled" in sig.parameters
    assert "trivy_image" in sig.parameters
    assert sig.parameters["trivy_enabled"].default is False
    assert sig.parameters["trivy_image"].default == ""


def test_assess_signature_accepts_trivy_params():
    import inspect

    from audit_packs_action.cli import assess

    sig = inspect.signature(assess)
    assert "trivy_enabled" in sig.parameters
    assert "trivy_image" in sig.parameters
    assert sig.parameters["trivy_enabled"].default is False
    assert sig.parameters["trivy_image"].default == ""


def test_analyze_trivy_engine_invoked_when_enabled(tmp_path):
    """TrivyEngine.run_scan_async must be called in the parallel gather when trivy_enabled=True."""
    from audit_packs_action.cli import analyze
    from audit_packs_action.engines import (
        CheckovEngine,
        SemgrepEngine,
        TrivyEngine,
        ASTEngine,
        TfsecEngine,
        GitleaksEngine,
    )

    trivy_called = []

    async def _mock_trivy(self, target, options):
        trivy_called.append(target)
        return _EMPTY_SARIF

    async def _noop(self, *a, **kw):
        return _EMPTY_SARIF

    with (
        patch.object(CheckovEngine, "run_scan_async", _noop),
        patch.object(SemgrepEngine, "run_scan_async", _noop),
        patch.object(TrivyEngine, "run_scan_async", _mock_trivy),
        patch.object(ASTEngine, "run_scan_async", _noop),
        patch.object(TfsecEngine, "run_scan_async", _noop),
        patch.object(GitleaksEngine, "run_scan_async", _noop),
    ):
        try:
            analyze(
                str(tmp_path),
                {},
                str(tmp_path),
                "",
                ["nist-800-53"],
                trivy_enabled=True,
            )
        except Exception:
            pass

    assert trivy_called, (
        "TrivyEngine.run_scan_async was not called despite trivy_enabled=True"
    )


def test_analyze_trivy_engine_not_invoked_when_disabled(tmp_path):
    """TrivyEngine.run_scan_async must NOT be called when trivy_enabled=False (the default)."""
    from audit_packs_action.cli import analyze
    from audit_packs_action.engines import (
        CheckovEngine,
        SemgrepEngine,
        TrivyEngine,
        ASTEngine,
        TfsecEngine,
        GitleaksEngine,
    )

    trivy_called = []

    async def _mock_trivy(self, target, options):
        trivy_called.append(target)
        return _EMPTY_SARIF

    async def _noop(self, *a, **kw):
        return _EMPTY_SARIF

    with (
        patch.object(CheckovEngine, "run_scan_async", _noop),
        patch.object(SemgrepEngine, "run_scan_async", _noop),
        patch.object(TrivyEngine, "run_scan_async", _mock_trivy),
        patch.object(ASTEngine, "run_scan_async", _noop),
        patch.object(TfsecEngine, "run_scan_async", _noop),
        patch.object(GitleaksEngine, "run_scan_async", _noop),
    ):
        try:
            analyze(
                str(tmp_path),
                {},
                str(tmp_path),
                "",
                ["nist-800-53"],
                trivy_enabled=False,
            )
        except Exception:
            pass

    assert not trivy_called, (
        "TrivyEngine.run_scan_async was called despite trivy_enabled=False"
    )


def test_assess_trivy_engine_invoked_when_enabled(tmp_path):
    """TrivyEngine.run_scan_async must be called in assess() parallel gather when trivy_enabled=True."""
    from audit_packs_action.cli import assess
    from audit_packs_action.engines import (
        CheckovEngine,
        SemgrepEngine,
        TrivyEngine,
        ASTEngine,
        TfsecEngine,
        GitleaksEngine,
    )

    trivy_called = []

    async def _mock_trivy(self, target, options):
        trivy_called.append(target)
        return _EMPTY_SARIF

    async def _noop(self, *a, **kw):
        return _EMPTY_SARIF

    with (
        patch.object(CheckovEngine, "run_scan_async", _noop),
        patch.object(SemgrepEngine, "run_scan_async", _noop),
        patch.object(TrivyEngine, "run_scan_async", _mock_trivy),
        patch.object(ASTEngine, "run_scan_async", _noop),
        patch.object(TfsecEngine, "run_scan_async", _noop),
        patch.object(GitleaksEngine, "run_scan_async", _noop),
    ):
        try:
            assess(
                str(tmp_path), str(tmp_path), "", ["nist-800-53"], trivy_enabled=True
            )
        except Exception:
            pass

    assert trivy_called, (
        "TrivyEngine.run_scan_async was not called in assess() despite trivy_enabled=True"
    )
