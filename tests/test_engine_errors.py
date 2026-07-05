import asyncio
import pytest
from audit_packs_action.engines import BaseEngine, EngineError


class _AlwaysFailEngine(BaseEngine):
    @property
    def name(self):
        return "always-fail"

    async def run_scan_async(self, target, options):
        raise EngineError("stubbed engine failure")


def test_engine_error_is_importable():
    assert EngineError is not None


def test_engine_error_is_not_runtime_error():
    """EngineError must not be a subclass of RuntimeError so asyncio-loop catches don't swallow it."""
    assert not issubclass(EngineError, RuntimeError)


def test_engine_error_is_exception():
    assert issubclass(EngineError, Exception)


def test_engine_error_propagates_from_run_scan():
    """run_scan() must propagate EngineError rather than silently using the thread-pool fallback."""
    engine = _AlwaysFailEngine()
    with pytest.raises(EngineError, match="stubbed engine failure"):
        engine.run_scan("/tmp", {})


def test_engine_error_propagates_through_asyncio_run():
    """EngineError raised inside run_scan_async must reach the caller of asyncio.run()."""
    engine = _AlwaysFailEngine()
    with pytest.raises(EngineError):
        asyncio.run(engine.run_scan_async("/tmp", {}))
