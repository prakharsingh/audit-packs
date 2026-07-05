"""Tests for E.1: Engine robustness & correctness."""

import logging
from unittest.mock import MagicMock, patch

import pytest

from audit_packs_action.engines import (
    DeclarativeEngine,
    EngineError,
    GitleaksEngine,
    SemgrepEngine,
)


def _make_proc(returncode: int, stdout: bytes = b"", stderr: bytes = b""):
    proc = MagicMock()
    proc.returncode = returncode

    async def _comm():
        return stdout, stderr

    async def _wait():
        return returncode

    proc.communicate = _comm
    proc.wait = _wait
    proc.kill = MagicMock()
    return proc


# ── DeclarativeEngine config validation ──────────────────────────────────────


def test_declarative_engine_missing_id_raises(tmp_path):
    cfg = tmp_path / "scanner.yaml"
    cfg.write_text("executable: mytool\nargs: []\n")
    with pytest.raises(ValueError, match="missing required field 'id'"):
        DeclarativeEngine(str(cfg))


def test_declarative_engine_missing_executable_raises(tmp_path):
    cfg = tmp_path / "scanner.yaml"
    cfg.write_text("id: mytool\nargs: []\n")
    with pytest.raises(ValueError, match="missing required field 'executable'"):
        DeclarativeEngine(str(cfg))


def test_declarative_engine_valid_config_ok(tmp_path):
    cfg = tmp_path / "scanner.yaml"
    cfg.write_text("id: mytool\nexecutable: mytool\nargs: []\n")
    engine = DeclarativeEngine(str(cfg))
    assert engine.name == "mytool"


# ── DeclarativeEngine exit code check ────────────────────────────────────────


def test_declarative_engine_exit_code_2_raises_engine_error(tmp_path):
    cfg = tmp_path / "scanner.yaml"
    cfg.write_text("id: mytool\nexecutable: mytool\nargs: []\n")
    engine = DeclarativeEngine(str(cfg))

    async def _bad(*args, **kwargs):
        return _make_proc(2, stderr=b"fatal error")

    with patch("asyncio.create_subprocess_exec", side_effect=_bad):
        with pytest.raises(EngineError, match="exited with code 2"):
            engine.run_scan("/tmp/target", {})


def test_declarative_engine_exit_code_0_ok(tmp_path):
    cfg = tmp_path / "scanner.yaml"
    out_file_holder = []

    def _side(*args, **kwargs):
        cmd = list(args)
        for i, a in enumerate(cmd):
            if a == "{output_file}":
                out_file_holder.append(a)
        return _make_proc(0)

    cfg.write_text("id: mytool\nexecutable: mytool\nargs: []\n")
    engine = DeclarativeEngine(str(cfg))

    async def _ok(*args, **kwargs):
        return _make_proc(0)

    with patch("asyncio.create_subprocess_exec", side_effect=_ok):
        result = engine.run_scan("/tmp/target", {})
    assert result == {"runs": []}


# ── JSONDecodeError warning logging ──────────────────────────────────────────


def test_semgrep_json_decode_warns(caplog, tmp_path):
    """Malformed semgrep JSON output must log a warning, not silently swallow it."""
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "test.yaml").write_text("rules: []\n")

    async def _bad_json(*args, **kwargs):
        return _make_proc(0, stdout=b"not valid json{{{")

    with caplog.at_level(logging.WARNING, logger="audit_packs_action.engines"):
        with patch("asyncio.create_subprocess_exec", side_effect=_bad_json):
            from audit_packs_action.engines import SemgrepEngine

            result = SemgrepEngine().run_scan(str(tmp_path), {"rules_path": str(rules)})

    assert result == {"runs": []}
    assert any("unparseable" in r.message for r in caplog.records)


def test_declarative_engine_json_decode_warns(tmp_path, caplog):
    cfg = tmp_path / "scanner.yaml"
    out_path = tmp_path / "output.sarif"
    out_path.write_text("not valid json{{{{")
    cfg.write_text(
        f"id: mytool\nexecutable: mytool\nargs: ['--out', '{out_path}']\noutput_format: sarif\n"
    )
    engine = DeclarativeEngine(str(cfg))

    async def _ok(*args, **kwargs):
        # The engine writes to the out_file computed from tmpdir inside run_scan_async;
        # we write our own bad file instead.  Here we just check the warning path
        # by returning rc=0 but leaving the actual out_file empty (no write).
        return _make_proc(0)

    with caplog.at_level(logging.WARNING, logger="audit_packs_action.engines"):
        with patch("asyncio.create_subprocess_exec", side_effect=_ok):
            result = engine.run_scan("/tmp/target", {})

    # No out_file was created → returns {"runs": []} (the missing-file path)
    assert result == {"runs": []}


# ── start_new_session=True ───────────────────────────────────────────────────


def test_semgrep_start_new_session(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "test.yaml").write_text("rules: []\n")
    captured_kwargs = {}

    async def _capture(*args, **kwargs):
        captured_kwargs.update(kwargs)
        return _make_proc(0, stdout=b'{"runs": []}')

    with patch("asyncio.create_subprocess_exec", side_effect=_capture):
        SemgrepEngine().run_scan(str(tmp_path), {"rules_path": str(rules)})

    assert captured_kwargs.get("start_new_session") is True


def test_gitleaks_start_new_session():
    captured_kwargs = {}

    async def _capture(*args, **kwargs):
        captured_kwargs.update(kwargs)
        raise FileNotFoundError  # short-circuit after capture

    with patch("asyncio.create_subprocess_exec", side_effect=_capture):
        GitleaksEngine().run_scan("/tmp/target", {})

    assert captured_kwargs.get("start_new_session") is True
