#!/usr/bin/env python3
"""Generate a code knowledge graph for the audit-packs workspace.

Usage:
    python3 scripts/generate_knowledge_graph.py
Output: docs/code_knowledge_graph.md
"""

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT_MD = ROOT / "docs" / "code_knowledge_graph.md"

INTERNAL_PREFIX = "audit_packs"


def _find_package_sources() -> dict[str, Path]:
    """Return {module_dotted_name: Path} for all .py files under packages/*/src/."""
    result: dict[str, Path] = {}
    for src_dir in sorted(ROOT.glob("packages/*/src")):
        for py_file in sorted(src_dir.rglob("*.py")):
            # packages/foo/src/audit_packs_foo/bar.py -> audit_packs_foo.bar
            rel = py_file.relative_to(src_dir)
            parts = list(rel.with_suffix("").parts)
            mod_name = ".".join(parts)
            result[mod_name] = py_file
    return result


def _src_dir_for(py_file: Path) -> Path:
    """Return the packages/*/src root for a given file."""
    for parent in py_file.parents:
        if (
            parent.name == "src"
            and (parent.parent.parent / "packages") == parent.parent.parent
        ):
            return parent
    # Fallback: find the 'src' ancestor
    for parent in py_file.parents:
        if parent.name == "src":
            return parent
    return py_file.parent


def parse_module_ast(file_path: Path, src_dir: Path) -> dict | None:
    try:
        content = file_path.read_text(encoding="utf-8")
    except OSError as e:
        print(f"Cannot read {file_path}: {e}", file=sys.stderr)
        return None
    try:
        tree = ast.parse(content)
    except SyntaxError as e:
        print(f"Error parsing {file_path}: {e}", file=sys.stderr)
        return None

    module_doc = ast.get_docstring(tree) or ""

    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith(INTERNAL_PREFIX):
                    imports.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            level = node.level
            mod = node.module or ""
            if level > 0:
                # relative import — resolve against the file's package
                try:
                    rel = file_path.relative_to(src_dir).with_suffix("").parts
                    base = list(rel[:-level]) if level <= len(rel) else []
                    resolved = ".".join(base + (mod.split(".") if mod else []))
                    if resolved.startswith(INTERNAL_PREFIX):
                        imports.add(resolved)
                except ValueError:
                    pass
            elif mod.startswith(INTERNAL_PREFIX):
                imports.add(mod)

    classes = []
    functions = []

    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            class_doc = ast.get_docstring(node) or ""
            methods = []
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    method_doc = ast.get_docstring(sub) or ""
                    methods.append(
                        {
                            "name": sub.name,
                            "line": sub.lineno,
                            "docstring": method_doc.split("\n")[0]
                            if method_doc
                            else "",
                        }
                    )
            bases = []
            for base in node.bases:
                if isinstance(base, ast.Name):
                    bases.append(base.id)
                elif isinstance(base, ast.Attribute):
                    val = base.value
                    prefix = val.id if isinstance(val, ast.Name) else "?"
                    bases.append(f"{prefix}.{base.attr}")
            classes.append(
                {
                    "name": node.name,
                    "line": node.lineno,
                    "docstring": class_doc,
                    "bases": bases,
                    "methods": methods,
                }
            )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func_doc = ast.get_docstring(node) or ""
            functions.append(
                {
                    "name": node.name,
                    "line": node.lineno,
                    "docstring": func_doc,
                    "is_async": isinstance(node, ast.AsyncFunctionDef),
                }
            )

    return {
        "docstring": module_doc,
        "imports": sorted(imports),
        "classes": classes,
        "functions": functions,
        "path": file_path,
    }


def _generate_mermaid_imports(modules_data: dict) -> str:
    lines = [
        "graph TD",
        "    classDef default fill:#1f2937,stroke:#374151,stroke-width:1px,color:#f3f4f6;",
        "    classDef orchestrator fill:#1e3a8a,stroke:#3b82f6,stroke-width:2px,color:#eff6ff;",
        "    classDef model fill:#064e3b,stroke:#10b981,stroke-width:1px,color:#ecfdf5;",
        "    classDef core fill:#701a75,stroke:#d946ef,stroke-width:1px,color:#fdf4ff;",
    ]
    for mod_name in sorted(modules_data):
        base = mod_name.split(".")[-1]
        if base in ("__init__", "__pycache__"):
            continue
        if base == "cli":
            lines.append(f"    {base}[/{base}.py — Orchestrator/]:::orchestrator")
        elif base == "models":
            lines.append(f"    {base}[({base}.py — Core Models)]:::model")
        else:
            lines.append(f"    {base}[{base}.py]:::core")

    edges: set[tuple[str, str]] = set()
    for mod_name, data in modules_data.items():
        caller = mod_name.split(".")[-1]
        for imp in data["imports"]:
            callee = imp.split(".")[-1]
            if callee not in ("__init__", caller):
                edges.add((caller, callee))
    for caller, callee in sorted(edges):
        lines.append(f"    {caller} --> {callee}")

    return "\n".join(lines)


def generate_markdown(modules_data: dict) -> str:
    md: list[str] = []
    md.append("# Code Knowledge Graph — audit-packs")
    md.append("")
    md.append("> This file is auto-generated by `scripts/generate_knowledge_graph.py`.")
    md.append("> Re-run the script to refresh it after significant structural changes.")
    md.append("")

    md.append("## Module Import Dependencies")
    md.append("```mermaid")
    md.append(_generate_mermaid_imports(modules_data))
    md.append("```")
    md.append("")

    md.append("## Module Directory")
    md.append("| Module | Package | Description |")
    md.append("|---|---|---|")
    for mod_name in sorted(modules_data):
        base = mod_name.split(".")[-1]
        if base == "__init__":
            continue
        data = modules_data[mod_name]
        rel = data["path"].relative_to(ROOT)
        doc = (
            data["docstring"].split("\n")[0]
            if data["docstring"]
            else "*No description*"
        )
        md.append(f"| **{base}** | [{rel}](../{rel}) | {doc} |")
    md.append("")

    md.append("## Detailed Module Metadata")
    md.append("")
    for mod_name in sorted(modules_data):
        base = mod_name.split(".")[-1]
        if base == "__init__":
            continue
        data = modules_data[mod_name]
        rel = data["path"].relative_to(ROOT)
        md.append(f"### {mod_name}")
        md.append(f"**Path:** `{rel}`")
        if data["docstring"]:
            md.append(f"*{data['docstring'].strip()}*")
        md.append("")

        if data["classes"]:
            md.append("#### Classes")
            md.append("| Class | Line | Inherits | Methods |")
            md.append("|---|---|---|---|")
            for c in data["classes"]:
                bases_str = ", ".join(c["bases"]) if c["bases"] else "—"
                methods_str = (
                    ", ".join(f"`{m['name']}`" for m in c["methods"])
                    if c["methods"]
                    else "—"
                )
                md.append(
                    f"| `{c['name']}` | L{c['line']} | {bases_str} | {methods_str} |"
                )
            md.append("")

        if data["functions"]:
            md.append("#### Functions")
            md.append("| Function | Line | Async | Description |")
            md.append("|---|---|---|---|")
            for f in data["functions"]:
                async_marker = "✓" if f.get("is_async") else ""
                doc = f["docstring"].split("\n")[0] if f["docstring"] else "—"
                md.append(f"| `{f['name']}` | L{f['line']} | {async_marker} | {doc} |")
            md.append("")

        internal = [i for i in data["imports"] if i.startswith(INTERNAL_PREFIX)]
        if internal:
            md.append("**Internal imports:** " + ", ".join(f"`{i}`" for i in internal))
            md.append("")

        md.append("---")
        md.append("")

    return "\n".join(md)


def main() -> None:
    sources = _find_package_sources()
    if not sources:
        print(f"No Python sources found under {ROOT / 'packages'}", file=sys.stderr)
        sys.exit(1)

    modules_data: dict = {}
    for mod_name, py_file in sources.items():
        src_dir = _src_dir_for(py_file)
        data = parse_module_ast(py_file, src_dir)
        if data:
            modules_data[mod_name] = data

    content = generate_markdown(modules_data)
    OUTPUT_MD.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_MD.write_text(content, encoding="utf-8")
    print(f"Generated {OUTPUT_MD} ({len(modules_data)} modules)")


if __name__ == "__main__":
    main()
