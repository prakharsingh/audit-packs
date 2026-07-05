"""C.8 regression: engines must run once via _run_engines_parallel + precomputed_sarif."""

from unittest.mock import patch


_EMPTY_SARIF = {"runs": []}
_PRECOMPUTED = {
    "checkov": _EMPTY_SARIF,
    "semgrep": _EMPTY_SARIF,
    "codeql": _EMPTY_SARIF,
    "ast": _EMPTY_SARIF,
    "trivy_fs": _EMPTY_SARIF,
    "trivy_img": _EMPTY_SARIF,
    "tfsec": _EMPTY_SARIF,
    "gitleaks": _EMPTY_SARIF,
    "plugins": {},
}


def test_run_engines_parallel_is_importable():
    from audit_packs_action.cli import _run_engines_parallel

    assert callable(_run_engines_parallel)


def test_run_engines_parallel_returns_expected_keys(tmp_path):
    from audit_packs_action.cli import _run_engines_parallel
    from audit_packs_action.engines import (
        ASTEngine,
        CheckovEngine,
        GitleaksEngine,
        SemgrepEngine,
        TfsecEngine,
    )

    async def _noop(self, *a, **kw):
        return _EMPTY_SARIF

    with (
        patch.object(CheckovEngine, "run_scan_async", _noop),
        patch.object(SemgrepEngine, "run_scan_async", _noop),
        patch.object(ASTEngine, "run_scan_async", _noop),
        patch.object(TfsecEngine, "run_scan_async", _noop),
        patch.object(GitleaksEngine, "run_scan_async", _noop),
    ):
        result = _run_engines_parallel(str(tmp_path), "")

    assert set(result.keys()) == {
        "checkov",
        "semgrep",
        "codeql",
        "ast",
        "trivy_fs",
        "trivy_img",
        "tfsec",
        "gitleaks",
        "plugins",
    }


def test_analyze_skips_engines_when_precomputed(tmp_path):
    """When precomputed_sarif is provided, analyze() must not invoke any engine."""
    from audit_packs_action.cli import analyze
    from audit_packs_action.engines import CheckovEngine

    engine_calls = []

    async def _spy(self, target, options):
        engine_calls.append(target)
        return _EMPTY_SARIF

    with patch.object(CheckovEngine, "run_scan_async", _spy):
        try:
            analyze(
                str(tmp_path),
                {},
                str(tmp_path),
                "",
                ["nist-800-53"],
                precomputed_sarif=_PRECOMPUTED,
            )
        except Exception:
            pass

    assert not engine_calls, (
        "analyze() called CheckovEngine.run_scan_async despite precomputed_sarif being provided"
    )


def test_assess_skips_engines_when_precomputed(tmp_path):
    """When precomputed_sarif is provided, assess() must not invoke any engine."""
    from audit_packs_action.cli import assess
    from audit_packs_action.engines import CheckovEngine

    engine_calls = []

    async def _spy(self, target, options):
        engine_calls.append(target)
        return _EMPTY_SARIF

    with patch.object(CheckovEngine, "run_scan_async", _spy):
        try:
            assess(
                str(tmp_path),
                str(tmp_path),
                "",
                ["nist-800-53"],
                precomputed_sarif=_PRECOMPUTED,
            )
        except Exception:
            pass

    assert not engine_calls, (
        "assess() called CheckovEngine.run_scan_async despite precomputed_sarif being provided"
    )
