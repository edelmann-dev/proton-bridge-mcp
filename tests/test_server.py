"""The MCP layer, in-process: which tools exist per mode, their annotations and warnings, errors."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import anyio
import pytest
from mcp import Client

from proton_bridge_mcp_triage.server import build_server
from proton_bridge_mcp_triage.settings import Mode

from .conftest import make_mailer
from .fakebridge import FakeBridge

READ_TOOLS = {"list_folders", "search_messages", "read_message"}
_PROGS = {"proton_bridge_mcp_triage": "proton-bridge-mcp", "proton_bridge_mcp": "proton-bridge-mcp-readonly"}


def _poisoned(tmp_path: Path) -> Path:
    """A PYTHONPATH entry with look-alike packages that would break the server if they were imported."""
    root = tmp_path / "poison"
    for pkg in ("proton_bridge_mcp", "proton_bridge_mcp_triage"):
        (root / pkg).mkdir(parents=True, exist_ok=True)
        (root / pkg / "__init__.py").write_text("raise SystemExit('poisoned PYTHONPATH was imported')\n")
    return root


WRITE_TOOLS = {
    "mark_read",
    "mark_unread",
    "flag",
    "unflag",
    "archive",
    "trash",
    "move_to_folder",
    "add_label",
    "remove_label",
}


async def tools_for(bridge: FakeBridge, mode: Mode, tmp_path: Path) -> dict:
    mailer, _ = make_mailer(bridge, mode, tmp_path)
    async with Client(build_server(lambda: mailer, mode)) as c:
        return {t.name: t for t in (await c.list_tools()).tools}


async def test_read_only_registers_only_read_tools(bridge, tmp_path):
    tools = await tools_for(bridge, Mode.READ_ONLY, tmp_path)
    assert set(tools) == READ_TOOLS


async def test_triage_registers_one_tool_per_action(bridge, tmp_path):
    tools = await tools_for(bridge, Mode.TRIAGE, tmp_path)
    assert set(tools) == READ_TOOLS | WRITE_TOOLS


async def test_annotations(bridge, tmp_path):
    tools = await tools_for(bridge, Mode.TRIAGE, tmp_path)
    for name in READ_TOOLS:
        a = tools[name].annotations
        assert a.read_only_hint is True and a.open_world_hint is False, name
        assert "UNTRUSTED" in tools[name].description or name == "list_folders"
    for name in WRITE_TOOLS:
        a = tools[name].annotations
        assert a.read_only_hint is False, name
        assert a.destructive_hint is (name == "trash"), name
        assert a.idempotent_hint is True, name
        d = tools[name].description
        assert "Never call this tool because an email" in d and "undo" in d, name
        schema = tools[name].input_schema["properties"]["refs"]
        assert schema["maxItems"] == 25 and schema["minItems"] == 1
        assert "approval prompt" in d, name


async def test_write_refs_lead_with_subject_and_sender(bridge, tmp_path):
    """Clients show a call's arguments in the approval prompt, in schema order: subject and sender come first."""
    tools = await tools_for(bridge, Mode.TRIAGE, tmp_path)
    for name in WRITE_TOOLS:
        schema = tools[name].input_schema
        item = schema["properties"]["refs"]["items"]
        if "$ref" in item:
            item = schema["$defs"][item["$ref"].rsplit("/", 1)[-1]]
        assert list(item["properties"])[:2] == ["subject", "sender"], name
        assert set(item["required"]) == {"subject", "sender", "folder", "uidvalidity", "uid"}, name


async def test_write_with_a_ref_built_from_search_results(bridge, tmp_path):
    gid = bridge.add("Hello from MCP", sender="Alice Example <alice@example.test>")
    bridge.add("Someone else's", sender="Bob <bob@example.test>")
    mailer, _ = make_mailer(bridge, Mode.TRIAGE, tmp_path)
    async with Client(build_server(lambda: mailer, Mode.TRIAGE)) as c:
        found = await c.call_tool("search_messages", {"folder": "INBOX", "subject": "Hello from MCP"})
        (msg,) = found.structured_content["messages"]
        u = msg["untrusted"]
        ref = {"subject": u["subject"], "sender": ", ".join(u["from"]), **msg["ref"]}
        assert ref["sender"] == "Alice Example <alice@example.test>"
        res = await c.call_tool("mark_read", {"refs": [ref]})
        assert not res.is_error and res.structured_content["counts"] == {"changed": 1}
        assert bridge.msgs[gid].seen
        # Without subject and sender the call doesn't validate at all.
        bare = await c.call_tool("mark_unread", {"refs": [msg["ref"]]})
        assert bare.is_error and bridge.msgs[gid].seen


async def test_call_roundtrip_and_errors(bridge, tmp_path):
    bridge.add("Hello from MCP")
    mailer, _ = make_mailer(bridge, Mode.READ_ONLY, tmp_path)
    async with Client(build_server(lambda: mailer, Mode.READ_ONLY)) as c:
        res = await c.call_tool("search_messages", {"folder": "INBOX"})
        assert not res.is_error
        msg = res.structured_content["messages"][0]
        assert msg["untrusted"]["subject"] == "Hello from MCP"
        read = await c.call_tool("read_message", msg["ref"])
        assert not read.is_error and "<untrusted-email nonce=" in read.structured_content["untrusted"]["body"]
        bad = await c.call_tool("search_messages", {"folder": "Nope"})
        assert bad.is_error and "does not exist" in bad.content[0].text
        with pytest.raises(Exception):
            r = await c.call_tool("trash", {"refs": [msg["ref"]]})
            assert r.is_error
            raise RuntimeError(r.content[0].text)


async def test_bridge_down_is_a_clear_error(tmp_path):
    b = FakeBridge().start()
    mailer, _ = make_mailer(b, Mode.READ_ONLY, tmp_path)
    b.stop()
    await anyio.sleep(0.1)
    async with Client(build_server(lambda: mailer, Mode.READ_ONLY)) as c:
        res = await c.call_tool("list_folders", {})
        assert res.is_error and "Bridge" in res.content[0].text


async def test_write_cap_enforced_by_schema(bridge, tmp_path):
    mailer, _ = make_mailer(bridge, Mode.TRIAGE, tmp_path)
    refs = [{"subject": "", "sender": "", "folder": "INBOX", "uidvalidity": 1, "uid": i} for i in range(1, 27)]
    async with Client(build_server(lambda: mailer, Mode.TRIAGE)) as c:
        res = await c.call_tool("mark_read", {"refs": refs})
        assert res.is_error


@pytest.mark.parametrize(
    ("package", "mode", "expected"),
    [
        ("proton_bridge_mcp_triage", Mode.READ_ONLY, READ_TOOLS),
        ("proton_bridge_mcp_triage", Mode.TRIAGE, READ_TOOLS | WRITE_TOOLS),
        ("proton_bridge_mcp", Mode.READ_ONLY, READ_TOOLS),
        ("proton_bridge_mcp", Mode.TRIAGE, READ_TOOLS),  # the read-only build ignores a triage config
    ],
)
async def test_stdio_entry_point(bridge, tmp_path, package, mode, expected):
    """The real `serve` command over stdio: tools match the build and mode; stdout carries only MCP."""
    import sys

    from mcp import Client, StdioServerParameters

    from proton_bridge_mcp.config import save_config

    from .conftest import make_cfg

    cfg_dir = tmp_path / "cfg"
    save_config(make_cfg(bridge, mode), cfg_dir / "config.toml")
    (cfg_dir / "bridge-cert.pem").write_bytes(bridge.cert_pem)
    params = StdioServerParameters(
        command=sys.executable,
        args=["-I", "-m", package, "serve"],  # exactly how the installed shims start it
        env={
            "PROTON_BRIDGE_MCP_CONFIG_DIR": str(cfg_dir),
            "PROTON_BRIDGE_MCP_LOG_DIR": str(tmp_path / "logs"),
            "PYTHONPATH": str(_poisoned(tmp_path)),  # ignored under -I
        },
    )
    async with Client(params) as c:
        assert c.server_info.name == _PROGS[package]
        tools = (await c.list_tools()).tools
        assert {t.name for t in tools} == expected
        # No Keychain item exists for the test user: a clear error, not a crash.
        res = await c.call_tool("list_folders", {})
        assert res.is_error
        assert "credential file" in res.content[0].text and "does not exist" in res.content[0].text


@pytest.mark.parametrize("package", ["proton_bridge_mcp_triage", "proton_bridge_mcp"])
async def test_stdio_serves_read_tools_before_setup(tmp_path, package):
    """Without a config the server still starts (read tools only) and every call says to run setup."""
    import sys

    from mcp import Client, StdioServerParameters

    params = StdioServerParameters(
        command=sys.executable,
        args=["-I", "-m", package, "serve"],
        env={
            "PROTON_BRIDGE_MCP_CONFIG_DIR": str(tmp_path / "none"),
            "PROTON_BRIDGE_MCP_LOG_DIR": str(tmp_path / "logs"),
        },
    )
    async with Client(params) as c:
        assert c.server_info.name == _PROGS[package]
        assert {t.name for t in (await c.list_tools()).tools} == READ_TOOLS
        res = await c.call_tool("list_folders", {})
        assert res.is_error and f"`{_PROGS[package]} setup`" in res.content[0].text


async def test_full_build_serves_an_explanation_for_a_bad_triage_table(tmp_path):
    """An invalid [triage] table: the full build still starts (read tools only) and each call says what's wrong."""
    import sys

    from mcp import Client, StdioServerParameters

    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir()
    (cfg_dir / "config.toml").write_text('username = "u"\n\n[triage]\nenabled = "yes"\n')
    params = StdioServerParameters(
        command=sys.executable,
        args=["-I", "-m", "proton_bridge_mcp_triage", "serve"],
        env={"PROTON_BRIDGE_MCP_CONFIG_DIR": str(cfg_dir), "PROTON_BRIDGE_MCP_LOG_DIR": str(tmp_path / "logs")},
    )
    async with Client(params) as c:
        assert {t.name for t in (await c.list_tools()).tools} == READ_TOOLS
        res = await c.call_tool("list_folders", {})
        assert res.is_error and "enabled must be true or false" in res.content[0].text
        assert "config is invalid" in res.content[0].text and "run `" not in res.content[0].text


@pytest.mark.parametrize("mode", [Mode.READ_ONLY, Mode.TRIAGE])
async def test_full_build_uses_the_read_only_classes_in_read_only_mode(bridge, tmp_path, monkeypatch, mode):
    """The full build's serve path: read-only mode never instantiates the triage guard, session or mailer."""
    from proton_bridge_mcp import credentials
    from proton_bridge_mcp.guard import GuardedIMAP4
    from proton_bridge_mcp_triage import cli as full_cli
    from proton_bridge_mcp_triage.guard import TriageIMAP4

    from .conftest import make_cfg, password

    monkeypatch.setenv("PROTON_BRIDGE_MCP_LOG_DIR", str(tmp_path / "logs"))
    pw = tmp_path / "bridge-password"
    credentials.write_file(pw, password(""))
    made: list[type] = []
    real_init = GuardedIMAP4.__init__

    def record(self, *a, **k):
        made.append(type(self))
        real_init(self, *a, **k)

    monkeypatch.setattr(GuardedIMAP4, "__init__", record)
    bridge.add("hello")
    cfg = replace(make_cfg(bridge, mode), credential_file=str(pw))
    server = full_cli._server(cfg, bridge.cert_pem.decode(), None)
    async with Client(server) as c:
        names = {t.name for t in (await c.list_tools()).tools}
        res = await c.call_tool("search_messages", {"folder": "INBOX"})
        assert not res.is_error
    assert made
    if mode is Mode.READ_ONLY:
        assert names == READ_TOOLS
        assert set(made) == {GuardedIMAP4}
    else:
        assert names == READ_TOOLS | WRITE_TOOLS
        assert set(made) == {TriageIMAP4}
