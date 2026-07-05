import asyncio
import glob
import json
import logging
import os
import tempfile
from abc import ABC, abstractmethod

log = logging.getLogger(__name__)

_DEFAULT_TIMEOUT = int(os.environ.get("SUBPROCESS_TIMEOUT", "300"))


class EngineError(Exception):
    """Raised when a scan engine fails (timeout, non-zero exit code, or spawn error)."""


def _resolve_executable(name: str) -> str:
    import sys
    import shutil

    venv_bin = os.path.dirname(sys.executable)
    local_path = os.path.join(venv_bin, name)
    if os.path.isfile(local_path) and os.access(local_path, os.X_OK):
        return local_path
    resolved = shutil.which(name)
    if resolved:
        return resolved
    return name


class BaseEngine(ABC):
    @property
    @abstractmethod
    def name(self) -> str:
        """The identifier of the engine (e.g. 'checkov', 'semgrep', 'codeql')."""
        pass

    @abstractmethod
    async def run_scan_async(self, target: str, options: dict) -> dict:
        """Asynchronously execute the scan engine on the target and return a SARIF dict."""
        pass

    def run_scan(self, target: str, options: dict) -> dict:
        """Synchronously execute the scan engine on the target and return a SARIF dict."""
        try:
            asyncio.get_running_loop()
            _has_loop = True
        except RuntimeError:
            _has_loop = False

        if _has_loop:
            # Event loop already running — offload to a thread (e.g. under pytest-asyncio)
            import concurrent.futures

            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                future = executor.submit(
                    lambda: asyncio.run(self.run_scan_async(target, options))
                )
                return future.result()
        return asyncio.run(self.run_scan_async(target, options))


class CheckovEngine(BaseEngine):
    @property
    def name(self) -> str:
        return "checkov"

    async def run_scan_async(self, target: str, options: dict) -> dict:
        with tempfile.TemporaryDirectory() as tmpdir:
            try:
                cmd = [
                    _resolve_executable("checkov"),
                    "-d",
                    target,
                    "--output",
                    "sarif",
                    "--output-file-path",
                    tmpdir,
                ]
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    start_new_session=True,
                )
                try:
                    stdout, stderr = await asyncio.wait_for(
                        proc.communicate(), timeout=_DEFAULT_TIMEOUT
                    )
                except asyncio.TimeoutError as exc:
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                    await proc.wait()
                    raise EngineError(
                        f"checkov execution timed out after {_DEFAULT_TIMEOUT} seconds"
                    ) from exc

                returncode = proc.returncode
            except FileNotFoundError:
                import sys

                print(
                    "⚠️  checkov not found on PATH — skipping Checkov engine.\n"
                    "   Install it with: pipx inject audit-packs checkov",
                    file=sys.stderr,
                )
                return {"runs": []}
            except Exception as exc:
                if not isinstance(exc, EngineError):
                    raise EngineError(
                        f"Failed to spawn checkov subprocess: {exc}"
                    ) from exc
                raise

            if returncode is not None and returncode >= 2:
                raise EngineError(
                    f"checkov exited with code {returncode}: {stderr.decode(errors='replace').strip()}"
                )

            sarif_file = os.path.join(tmpdir, "results_sarif.sarif")
            if os.path.exists(sarif_file):
                try:
                    with open(sarif_file) as fh:
                        return json.load(fh)
                except json.JSONDecodeError:
                    log.warning(
                        "checkov produced unparseable JSON output; returning empty SARIF"
                    )
            return {"runs": []}


class SemgrepEngine(BaseEngine):
    @property
    def name(self) -> str:
        return "semgrep"

    async def run_scan_async(self, target: str, options: dict) -> dict:
        rules_path = options.get("rules_path")
        if rules_path is None:
            raise ValueError("semgrep requires 'rules_path' in options")

        # Validate rules path before invoking semgrep to give a clear message.
        if not rules_path or not os.path.exists(rules_path):
            import sys

            print(
                f"\n⚠️  semgrep rules path not found: {rules_path!r} — skipping Semgrep engine.\n"
                "   Pass --rules-path <dir> or set RULES_PATH to a directory of .yaml rules.",
                file=sys.stderr,
            )
            return {"runs": []}

        try:
            cmd = [
                _resolve_executable("semgrep"),
                "scan",
                "--config",
                rules_path,
                "--sarif",
                target,
            ]
            env = os.environ.copy()
            env["SEMGREP_SEND_METRICS"] = "off"
            env["SEMGREP_DISABLE_VERSION_CHECK"] = "true"
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
                start_new_session=True,
            )
            try:
                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(), timeout=_DEFAULT_TIMEOUT
                )
            except asyncio.TimeoutError as exc:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await proc.wait()
                raise EngineError(
                    f"semgrep execution timed out after {_DEFAULT_TIMEOUT} seconds"
                ) from exc

            returncode = proc.returncode
        except FileNotFoundError:
            import sys

            print(
                "⚠️  semgrep not found on PATH — skipping Semgrep engine.\n"
                "   Install it with: pipx inject audit-packs semgrep",
                file=sys.stderr,
            )
            return {"runs": []}
        except Exception as exc:
            if not isinstance(exc, EngineError):
                raise EngineError(f"Failed to spawn semgrep subprocess: {exc}") from exc
            raise

        # Exit code 7 means semgrep found no rules to run (e.g. empty dir,
        # no .yaml files matching the config pattern).  Treat as a non-fatal
        # skip rather than a hard error.
        if returncode == 7:
            import sys

            print(
                f"\n⚠️  semgrep found no rules in {rules_path!r} (exit 7) — skipping Semgrep engine.",
                file=sys.stderr,
            )
            return {"runs": []}

        if returncode is not None and returncode >= 2:
            raise EngineError(
                f"semgrep exited with code {returncode}: {stderr.decode(errors='replace').strip()}"
            )

        try:
            return json.loads(stdout.decode(errors="replace"))
        except json.JSONDecodeError:
            log.warning(
                "semgrep produced unparseable JSON output; returning empty SARIF"
            )
            return {"runs": []}


class CodeQLEngine(BaseEngine):
    @property
    def name(self) -> str:
        return "codeql"

    async def run_scan_async(self, target: str, options: dict) -> dict:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self._read_codeql_sarif_sync, target)

    def _read_codeql_sarif_sync(self, sarif_dir: str) -> dict:
        if not os.path.isdir(sarif_dir):
            return {"runs": []}
        runs = []
        for path in glob.glob(os.path.join(sarif_dir, "*.sarif")):
            try:
                with open(path) as fh:
                    data = json.load(fh)
                runs.extend(data.get("runs", []))
            except (json.JSONDecodeError, OSError):
                pass
        return {"runs": runs}


async def run_git_diff_async(workspace: str, base_ref: str) -> str:
    try:
        proc = await asyncio.create_subprocess_exec(
            "git",
            "diff",
            "--unified=0",
            f"{base_ref}...HEAD",
            cwd=workspace,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=_DEFAULT_TIMEOUT
            )
        except asyncio.TimeoutError as exc:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.wait()
            raise EngineError(
                f"git diff execution timed out after {_DEFAULT_TIMEOUT} seconds"
            ) from exc

        if proc.returncode != 0:
            raise EngineError(
                f"git diff failed with code {proc.returncode}: {stderr.decode(errors='replace').strip()}"
            )
        return stdout.decode(errors="replace")
    except Exception as exc:
        if not isinstance(exc, EngineError):
            raise EngineError(f"Failed to run git diff: {exc}") from exc
        raise


def run_git_diff(workspace: str, base_ref: str) -> str:
    try:
        asyncio.get_running_loop()
        _has_loop = True
    except RuntimeError:
        _has_loop = False

    if _has_loop:
        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(
                lambda: asyncio.run(run_git_diff_async(workspace, base_ref))
            )
            return future.result()
    return asyncio.run(run_git_diff_async(workspace, base_ref))


def run_checkov(target_dir: str) -> dict:
    return CheckovEngine().run_scan(target_dir, {})


def run_semgrep(target_dir: str, rules_path: str) -> dict:
    return SemgrepEngine().run_scan(target_dir, {"rules_path": rules_path})


def read_codeql_sarif(sarif_dir: str) -> dict:
    return CodeQLEngine().run_scan(sarif_dir, {})


class ASTEngine(BaseEngine):
    @property
    def name(self) -> str:
        return "ast"

    def run_scan(self, target: str, options: dict) -> dict:
        rules_dir = options.get("rules_dir", "ast-rules")
        return self._run_ast_rules_sync(target, rules_dir)

    async def run_scan_async(self, target: str, options: dict) -> dict:
        rules_dir = options.get("rules_dir", "ast-rules")
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None, self._run_ast_rules_sync, target, rules_dir
        )

    def _run_ast_rules_sync(self, target_dir: str, rules_dir: str | None) -> dict:
        import importlib.util
        import sys
        import ast

        if not rules_dir or not os.path.exists(rules_dir):
            return {"runs": []}

        rule_files = glob.glob(os.path.join(rules_dir, "*.py"))
        rules = []
        for rf in rule_files:
            try:
                name = os.path.basename(rf)[:-3]
                # Use a namespaced key to avoid clobbering stdlib modules (e.g. ast, os, re)
                module_key = f"audit_packs.ast_rules.{name}"
                if module_key in sys.modules:
                    module = sys.modules[module_key]
                else:
                    spec = importlib.util.spec_from_file_location(module_key, rf)
                    if not (spec and spec.loader):
                        continue
                    module = importlib.util.module_from_spec(spec)
                    # Register before exec so circular imports within rules resolve,
                    # but remove on failure to avoid leaving a broken module cached.
                    sys.modules[module_key] = module
                    try:
                        spec.loader.exec_module(module)
                    except Exception:
                        del sys.modules[module_key]
                        raise
                if hasattr(module, "RULE_ID") and hasattr(module, "detect"):
                    rules.append(module)
            except Exception as exc:
                log.warning(f"Failed to load AST rule from {rf}: {exc}")

        if not rules:
            return {"runs": []}

        tool_rules = []
        for r in rules:
            tool_rules.append(
                {
                    "id": getattr(r, "RULE_ID", "AST-UNKNOWN"),
                    "shortDescription": {"text": getattr(r, "DESCRIPTION", "")},
                    "properties": {"confidence": getattr(r, "CONFIDENCE", "HIGH")},
                }
            )

        all_results = []
        # Walk target_dir recursively
        for root, dirs, files in os.walk(target_dir):
            dirs[:] = [
                d
                for d in dirs
                if not d.startswith(".")
                and d not in ("venv", ".venv", "env", "node_modules", "build", "dist")
            ]
            for file in files:
                if file.endswith(".py"):
                    file_path = os.path.join(root, file)
                    try:
                        with open(
                            file_path, "r", encoding="utf-8", errors="ignore"
                        ) as fh:
                            source_text = fh.read()
                        tree = ast.parse(source_text, filename=file_path)
                        for r in rules:
                            try:
                                results = r.detect(tree, source_text, file_path)
                                for res in results:
                                    # Normalize uri to target_dir relative path or absolute path
                                    all_results.append(res)
                            except Exception as exc:
                                log.warning(
                                    f"Error executing AST rule {getattr(r, 'RULE_ID', 'AST-UNKNOWN')} on {file_path}: {exc}"
                                )
                    except Exception as exc:
                        log.debug(f"Failed to parse AST for {file_path}: {exc}")

        return {
            "runs": [
                {
                    "tool": {"driver": {"name": "ast-engine", "rules": tool_rules}},
                    "results": all_results,
                }
            ]
        }


def run_ast_rules(target_dir: str, rules_dir: str) -> dict:
    return ASTEngine().run_scan(target_dir, {"rules_dir": rules_dir})


class TrivyEngine(BaseEngine):
    @property
    def name(self) -> str:
        return "trivy"

    async def run_scan_async(self, target: str, options: dict) -> dict:
        image = options.get("image")
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = os.path.join(tmpdir, "trivy.sarif")
            if image:
                cmd = [
                    _resolve_executable("trivy"),
                    "image",
                    "--format",
                    "sarif",
                    "--output",
                    out_file,
                    image,
                ]
            else:
                cmd = [
                    _resolve_executable("trivy"),
                    "fs",
                    "--format",
                    "sarif",
                    "--output",
                    out_file,
                    target,
                ]
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    start_new_session=True,
                )
            except FileNotFoundError:
                log.warning(f"trivy executable not found: {cmd[0]}. Skipping scan.")
                return {"runs": []}
            try:
                _, stderr = await asyncio.wait_for(
                    proc.communicate(), timeout=_DEFAULT_TIMEOUT
                )
            except asyncio.TimeoutError as exc:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await proc.wait()
                raise EngineError(
                    f"trivy execution timed out after {_DEFAULT_TIMEOUT} seconds"
                ) from exc
            if proc.returncode is not None and proc.returncode >= 2:
                raise EngineError(
                    f"trivy exited with code {proc.returncode}: "
                    f"{stderr.decode(errors='replace').strip()}"
                )
            if os.path.exists(out_file):
                try:
                    with open(out_file) as fh:
                        return json.load(fh)
                except json.JSONDecodeError:
                    log.warning(
                        "trivy produced unparseable JSON output; returning empty SARIF"
                    )
            return {"runs": []}


def run_trivy_fs(target_dir: str) -> dict:
    return TrivyEngine().run_scan(target_dir, {})


def run_trivy_image(image: str) -> dict:
    return TrivyEngine().run_scan("", {"image": image})


class TfsecEngine(BaseEngine):
    @property
    def name(self) -> str:
        return "tfsec"

    async def run_scan_async(self, target: str, options: dict) -> dict:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = os.path.join(tmpdir, "tfsec.sarif")
            cmd = [
                _resolve_executable("tfsec"),
                "--format",
                "sarif",
                "--out",
                out_file,
                target,
            ]
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    start_new_session=True,
                )
            except FileNotFoundError:
                log.warning(f"tfsec executable not found: {cmd[0]}. Skipping scan.")
                return {"runs": []}
            try:
                _, stderr = await asyncio.wait_for(
                    proc.communicate(), timeout=_DEFAULT_TIMEOUT
                )
            except asyncio.TimeoutError as exc:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await proc.wait()
                raise EngineError(
                    f"tfsec execution timed out after {_DEFAULT_TIMEOUT} seconds"
                ) from exc
            if proc.returncode is not None and proc.returncode >= 2:
                raise EngineError(
                    f"tfsec exited with code {proc.returncode}: "
                    f"{stderr.decode(errors='replace').strip()}"
                )
            if os.path.exists(out_file):
                try:
                    with open(out_file) as fh:
                        return json.load(fh)
                except json.JSONDecodeError:
                    log.warning(
                        "tfsec produced unparseable JSON output; returning empty SARIF"
                    )
            return {"runs": []}


def run_tfsec(target_dir: str) -> dict:
    return TfsecEngine().run_scan(target_dir, {})


class GitleaksEngine(BaseEngine):
    @property
    def name(self) -> str:
        return "gitleaks"

    async def run_scan_async(self, target: str, options: dict) -> dict:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = os.path.join(tmpdir, "gitleaks.sarif")
            cmd = [
                _resolve_executable("gitleaks"),
                "detect",
                "--report-format",
                "sarif",
                "--report-path",
                out_file,
                "--source",
                target,
                "--no-git",
                "--redact",
            ]
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    start_new_session=True,
                )
            except FileNotFoundError:
                log.warning(f"gitleaks executable not found: {cmd[0]}. Skipping scan.")
                return {"runs": []}
            try:
                _, stderr = await asyncio.wait_for(
                    proc.communicate(), timeout=_DEFAULT_TIMEOUT
                )
            except asyncio.TimeoutError as exc:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await proc.wait()
                raise EngineError(
                    f"gitleaks execution timed out after {_DEFAULT_TIMEOUT} seconds"
                ) from exc
            if proc.returncode is not None and proc.returncode not in (0, 1):
                raise EngineError(
                    f"gitleaks exited with code {proc.returncode}: "
                    f"{stderr.decode(errors='replace').strip()}"
                )
            if os.path.exists(out_file):
                try:
                    with open(out_file) as fh:
                        return json.load(fh)
                except json.JSONDecodeError:
                    log.warning(
                        "gitleaks produced unparseable JSON output; returning empty SARIF"
                    )
            return {"runs": []}


def run_gitleaks(target_dir: str) -> dict:
    return GitleaksEngine().run_scan(target_dir, {})


class DeclarativeEngine(BaseEngine):
    def __init__(self, config_path: str):
        import yaml

        with open(config_path, "r") as fh:
            self.cfg = yaml.safe_load(fh)
        self._name = self.cfg.get("id")
        self.executable = self.cfg.get("executable")
        if not self._name:
            raise ValueError(
                f"Declarative scanner config {config_path!r} is missing required field 'id'"
            )
        if not self.executable:
            raise ValueError(
                f"Declarative scanner config {config_path!r} is missing required field 'executable'"
            )
        self.args_template = self.cfg.get("args", [])
        self.output_format = self.cfg.get("output_format", "sarif")
        self.timeout = int(self.cfg.get("timeout", _DEFAULT_TIMEOUT))
        self.env_override = self.cfg.get("env", {})

    @property
    def name(self) -> str:
        return self._name

    async def run_scan_async(self, target: str, options: dict) -> dict:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = os.path.join(
                tmpdir,
                "output.sarif" if self.output_format == "sarif" else "output.json",
            )
            cmd_args = []
            for arg in self.args_template:
                arg_fmt = arg.replace("{target_dir}", target).replace(
                    "{output_file}", out_file
                )
                cmd_args.append(arg_fmt)

            cmd = [_resolve_executable(self.executable)] + cmd_args
            env = os.environ.copy()
            for k, v in self.env_override.items():
                env[k] = str(v)

            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=env,
                    start_new_session=True,
                )
            except FileNotFoundError:
                log.warning(
                    f"Declarative scanner executable not found: {cmd[0]}. Skipping scan."
                )
                return {"runs": []}

            try:
                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(), timeout=self.timeout
                )
            except asyncio.TimeoutError as exc:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await proc.wait()
                raise EngineError(
                    f"Declarative engine {self.name!r} execution timed out after {self.timeout} seconds"
                ) from exc

            if proc.returncode is not None and proc.returncode >= 2:
                raise EngineError(
                    f"Declarative engine {self.name!r} exited with code {proc.returncode}: "
                    f"{stderr.decode(errors='replace').strip()}"
                )
            if os.path.exists(out_file):
                try:
                    with open(out_file) as fh:
                        return json.load(fh)
                except json.JSONDecodeError:
                    log.warning(
                        "Declarative engine %r produced unparseable JSON output; returning empty SARIF",
                        self.name,
                    )
            return {"runs": []}


def load_plugins(scanners_dir: str = None) -> list[BaseEngine]:
    engines = []
    if scanners_dir and os.path.isdir(scanners_dir):
        for ext in ("*.yaml", "*.yml", "*.json"):
            for config_path in glob.glob(os.path.join(scanners_dir, ext)):
                try:
                    engines.append(DeclarativeEngine(config_path))
                except Exception as exc:
                    log.warning(
                        f"Failed to load declarative scanner plugin from {config_path}: {exc}"
                    )

    try:
        import importlib.metadata

        entry_points = importlib.metadata.entry_points(group="audit_packs.scanners")
        for ep in entry_points:
            try:
                engine_cls = ep.load()
                engine_inst = engine_cls()
                engines.append(engine_inst)
            except Exception as exc:
                log.error(f"Failed to load external scanner plugin {ep.name}: {exc}")
    except Exception:
        pass

    return engines
