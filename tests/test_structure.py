"""Structural checks of the read/write separation, from the source code itself (AST, no imports).

* The read-only package (``proton_bridge_mcp``) never imports the triage package, in any form.
* In the read-only package, every IMAP command is sent with a literal command name from the read-only
  allowlist (and UID with SEARCH or FETCH), and nothing else calls imaplib's command machinery.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

import proton_bridge_mcp
from proton_bridge_mcp.guard import READ_ONLY_COMMANDS, READ_UID_SUBCOMMANDS

READ_PKG = Path(proton_bridge_mcp.__file__).parent
READ_FILES = sorted(READ_PKG.rglob("*.py"))
SEND_METHODS = {"_simple_command", "_command", "send", "uid", "xatom"}
RAW_SOCKET = {"sendall", "sendmsg", "sendto", "socket", "makefile"}
# The one place that talks to a raw socket: the trust-on-first-use certificate read (a fixed STARTTLS only).
RAW_SOCKET_ALLOWED = {("tls.py", "fetch_presented_cert")}


def _rel(path: Path) -> str:
    return path.relative_to(READ_PKG).as_posix()


def _tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def test_read_package_files_found() -> None:
    names = {p.name for p in READ_FILES}
    assert {"guard.py", "client.py", "tools.py", "server.py", "cli.py"} <= names


@pytest.mark.parametrize("path", READ_FILES, ids=lambda p: p.name)
def test_read_package_never_imports_triage(path: Path) -> None:
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Import):
            mods = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            mods = [node.module or ""]
        elif isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", "")) in (
            "import_module",
            "__import__",
        ):
            pytest.fail(f"{path.name}:{node.lineno}: dynamic import in the read-only package")
        else:
            continue
        assert not any("triage" in m for m in mods), f"{path.name}:{node.lineno} imports {mods}"
    assert "proton_bridge_mcp_triage" not in path.read_text(encoding="utf-8"), path.name


def _functions(tree: ast.Module) -> dict[ast.AST, str]:
    """Map every node to the name of the top-level function it sits in ("" at module level)."""
    owner: dict[ast.AST, str] = {}
    for top in tree.body:
        name = top.name if isinstance(top, (ast.FunctionDef, ast.AsyncFunctionDef)) else ""
        for node in ast.walk(top):
            owner[node] = name
    return owner


@pytest.mark.parametrize("path", [p for p in READ_FILES if _rel(p) != "guard.py"], ids=_rel)
def test_read_package_has_no_other_way_to_the_socket(path: Path) -> None:
    """No raw socket writes, and no references to imaplib's command machinery other than direct calls."""
    tree = _tree(path)
    owner = _functions(tree)
    called = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Attribute):
            continue
        where = f"{path.name}:{node.lineno}"
        if node.attr in RAW_SOCKET and id(node) in called and (_rel(path), owner[node]) not in RAW_SOCKET_ALLOWED:
            pytest.fail(f"{where}: raw socket access .{node.attr}()")
        if node.attr in {"_simple_command", "_command", "xatom"} and id(node) not in called:
            pytest.fail(f"{where}: .{node.attr} referenced without being called (aliasing)")


@pytest.mark.parametrize("path", [p for p in READ_FILES if _rel(p) != "guard.py"], ids=_rel)
def test_read_package_sends_only_read_commands(path: Path) -> None:
    for node in ast.walk(_tree(path)):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        if node.func.attr not in SEND_METHODS:
            continue
        where = f"{path.name}:{node.lineno}"
        assert node.func.attr == "_simple_command", f"{where}: calls {node.func.attr}()"
        first = node.args[0] if node.args else None
        assert isinstance(first, ast.Constant) and isinstance(first.value, str), f"{where}: non-literal command"
        assert first.value in READ_ONLY_COMMANDS, f"{where}: sends {first.value}"
        if first.value == "UID":
            sub = node.args[1] if len(node.args) > 1 else None
            assert isinstance(sub, ast.Constant) and sub.value in READ_UID_SUBCOMMANDS, f"{where}: UID subcommand"
