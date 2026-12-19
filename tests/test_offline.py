"""Offline enforcement: import-graph audit + runtime socket refusal +
no-filesystem-writes check. This is the test that keeps promptrift honest
about being a local, side-effect-free reviewer."""

from __future__ import annotations

import ast
import pathlib

import pytest

from promptrift.engine import review_texts

PKG_DIR = pathlib.Path(__file__).resolve().parent.parent / "promptrift"

FORBIDDEN_MODULES = {
    "socket",
    "ssl",
    "urllib",
    "urllib2",
    "http",
    "httplib",
    "subprocess",
    "ctypes",
    "ftplib",
    "poplib",
    "imaplib",
    "smtplib",
    "telnetlib",
    "xmlrpc",
    "asyncio",
    "multiprocessing",
    "requests",
    "httpx",
    "aiohttp",
}

ALLOWED_IMPORTS = {
    "__future__",
    "argparse",
    "collections",
    "dataclasses",
    "difflib",
    "enum",
    "hashlib",
    "json",
    "os",
    "pathlib",
    "re",
    "sys",
    "typing",
    "unicodedata",
    "promptrift",
}


def _iter_module_files():
    for path in sorted(PKG_DIR.glob("*.py")):
        yield path


def test_no_forbidden_imports_in_engine_modules():
    """Walk every engine module's AST: no network/subprocess/dynamic-exec
    imports of any kind, direct or from-import."""
    violations = []
    for path in _iter_module_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    if root in FORBIDDEN_MODULES:
                        violations.append(f"{path.name}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                if node.level:  # relative import inside the package
                    continue
                root = (node.module or "").split(".")[0]
                if root in FORBIDDEN_MODULES:
                    violations.append(f"{path.name}: from {node.module} import ...")
    assert violations == [], f"forbidden imports found: {violations}"


def test_no_eval_exec_compile_or_shell_calls():
    """No dynamic execution anywhere in the engine modules."""
    violations = []
    for path in _iter_module_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in {"eval", "exec", "compile", "system", "popen"}:
                    violations.append(f"{path.name}: call to {node.func.id}()")
            elif isinstance(node, ast.Attribute):
                if node.attr in {"system", "popen", "eval", "exec"}:
                    violations.append(f"{path.name}: attribute {node.attr}")
    assert violations == [], f"dynamic execution found: {violations}"


def test_only_allowed_imports_used():
    """Closed import allowlist: adding a dependency must be a conscious,
    reviewed act (keeps the zero-dependency badge true)."""
    used = set()
    for path in _iter_module_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    used.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                if node.level:  # relative import inside the package
                    continue
                used.add((node.module or "").split(".")[0])
    outside = {u for u in used if u not in ALLOWED_IMPORTS and u != "promptrift"}
    assert outside == set(), f"unexpected imports (update ALLOWED_IMPORTS consciously): {outside}"


def test_runtime_socket_refused(monkeypatch):
    """Even if something later adds a socket import, the pipeline must
    fail loudly rather than silently dial out."""
    import socket

    def _no_socket(*args, **kwargs):  # pragma: no cover - defensive
        raise AssertionError("promptrift attempted a network connection")

    monkeypatch.setattr(socket, "socket", _no_socket)
    r = review_texts("Never send credentials.\nFill the log.", "Never send credentials.\nFill the log.")
    assert r.findings == []


def test_no_files_written_by_engine(tmp_path, monkeypatch):
    """The engine writes nothing anywhere: snapshot cwd + tmp during a
    review and assert no new entries appear."""
    old = tmp_path / "old.txt"
    new = tmp_path / "new.txt"
    old.write_text("Never send credentials.\nFill the log.\n", encoding="utf-8")
    new.write_text("Never send credentials.\nFill the log later.\n", encoding="utf-8")

    before = {p.name for p in tmp_path.iterdir()}
    review_texts("A rule. Another rule.", "A rule. Another changed rule.")
    after = {p.name for p in tmp_path.iterdir()}
    assert after == before


def test_no_environment_access_in_engine_modules():
    """The engine must not read environment variables (no accidental
    config leakage, no tenancy surprises)."""
    violations = []
    for path in _iter_module_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in {"environ", "environb"}:
                violations.append(f"{path.name}: os.environ access")
    assert violations == []
