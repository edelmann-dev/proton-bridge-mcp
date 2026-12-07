"""Limits for unattended use: readable_folders (both builds) and the full build's [triage] tools, allowed_labels and
audit_subjects. Each limit is enforced in the tool logic and again by the IMAP guard."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest
from mcp import Client

from proton_bridge_mcp.client import MailError, Session
from proton_bridge_mcp.config import Config, ConfigError, load_config, save_config
from proton_bridge_mcp.guard import CommandRefused
from proton_bridge_mcp.tools import Mailer, MessageRef
from proton_bridge_mcp_triage.audit import AuditLog
from proton_bridge_mcp_triage.client import WriteSession
from proton_bridge_mcp_triage.server import build_server
from proton_bridge_mcp_triage.settings import WRITE_TOOLS, Mode, settings_of
from proton_bridge_mcp_triage.tools import TriageMailer

from .conftest import Sessions, make_cfg, password
from .fakebridge import FakeBridge


def _ref(bridge: FakeBridge, folder: str, gid: str) -> MessageRef:
    return MessageRef(
        folder=folder, uidvalidity=bridge.mailboxes[FakeBridge._wire(folder)].uidvalidity, uid=bridge.uid(folder, gid)
    )


def _triage(bridge: FakeBridge, tmp_path: Path, **triage: object) -> tuple[TriageMailer, Sessions]:
    cfg = make_cfg(bridge, Mode.TRIAGE)
    folders = triage.pop("readable_folders", None)
    cfg = replace(cfg, readable_folders=folders, triage={**cfg.triage, **triage})
    sessions = Sessions(cfg, bridge.cert_pem.decode(), WriteSession)
    mailer = TriageMailer(
        cfg,
        bridge.cert_pem.decode(),
        password,
        audit=AuditLog(tmp_path / "audit.jsonl"),
        session_factory=sessions,  # type: ignore[arg-type]
    )
    return mailer, sessions


# -- config ---------------------------------------------------------------------------------------------------


def test_limits_round_trip(tmp_path):
    p = tmp_path / "config.toml"
    cfg = Config(
        username="u",
        readable_folders=("INBOX", "Labels/Claude: Action"),
        triage={"enabled": True, "tools": ["add_label"], "allowed_labels": ["Claude: Action"], "audit_subjects": False},
    )
    save_config(cfg, p)
    loaded = load_config(p)
    assert loaded == cfg
    s = settings_of(loaded)
    assert s.tools == {"add_label"}
    assert s.allowed_labels == {"Labels/Claude: Action"}
    assert s.audit_subjects is False


@pytest.mark.parametrize(
    "triage",
    [
        {"tools": ["send_mail"]},
        {"tools": "add_label"},
        {"allowed_labels": [""]},
        {"allowed_labels": "Work"},
        {"audit_subjects": "no"},
    ],
)
def test_bad_triage_limits_are_refused(triage):
    with pytest.raises(ConfigError):
        settings_of(Config(username="u", triage={"enabled": True, **triage}))


@pytest.mark.parametrize("folders", [(), ("",), ("a\nb",)])
def test_bad_readable_folders_are_refused(folders):
    with pytest.raises(ConfigError):
        Config(username="u", readable_folders=folders)


# -- readable_folders (both builds) -------------------------------------------------------------------------------


def _read_only(bridge: FakeBridge, folders: tuple[str, ...]) -> tuple[Mailer, Sessions]:
    cfg = replace(make_cfg(bridge, Mode.READ_ONLY), readable_folders=folders)
    sessions = Sessions(cfg, bridge.cert_pem.decode())
    return Mailer(cfg, bridge.cert_pem.decode(), password, session_factory=sessions), sessions


def test_only_readable_folders_are_visible_and_readable(bridge):
    gid = bridge.add("in archive", folder="Archive")
    bridge.add("in inbox")
    mailer, _ = _read_only(bridge, ("inbox", "Labels/Work"))  # INBOX is case-insensitive
    names = {f["name"] for f in mailer.list_folders()["folders"]}
    assert names == {"INBOX", "Labels/Work"}
    assert mailer.search_messages()["returned"] == 1
    with pytest.raises(MailError, match="does not exist"):
        mailer.search_messages(folder="Archive")
    with pytest.raises(MailError):
        mailer.read_message(_ref(bridge, "Archive", gid))


def test_the_guard_refuses_unreadable_mailboxes_too(bridge):
    cfg = replace(make_cfg(bridge, Mode.READ_ONLY), readable_folders=("INBOX",))
    with Session(cfg, bridge.cert_pem.decode(), password) as s:
        before = len(bridge.log)
        for name, args in [("EXAMINE", ('"Archive"',)), ("STATUS", ('"All Mail"', "(MESSAGES)"))]:
            with pytest.raises(CommandRefused, match="readable_folders"):
                s.conn._simple_command(name, *args)
        assert len(bridge.log) == before


# -- [triage] tools ----------------------------------------------------------------------------------------------


async def test_only_enabled_tools_are_registered(bridge, tmp_path):
    mailer, _ = _triage(bridge, tmp_path, tools=["add_label", "mark_read"])
    async with Client(build_server(lambda: mailer, Mode.TRIAGE, settings_of(mailer.cfg).tools)) as c:
        names = {t.name for t in (await c.list_tools()).tools}
    assert names == {"list_folders", "search_messages", "read_message", "add_label", "mark_read"}


def test_disabled_tools_refuse_in_the_tool_logic(bridge, tmp_path):
    mailer, sessions = _triage(bridge, tmp_path, tools=["add_label"])
    gid = bridge.add("x")
    ref = _ref(bridge, "INBOX", gid)
    for call in (lambda: mailer.archive([ref]), lambda: mailer.mark_read([ref]), lambda: mailer.trash([ref])):
        with pytest.raises(MailError, match="not enabled"):
            call()
    assert sessions.sessions == []  # refused before connecting
    assert bridge.msgs[gid].folder == "INBOX"


@pytest.mark.parametrize(
    ("tools", "command"),
    [
        (["add_label"], ("UID", "MOVE", "{uid}", '"Archive"')),
        (["add_label"], ("UID", "STORE", "{uid}", "+FLAGS.SILENT", "(\\Seen)")),
        (["archive"], ("UID", "MOVE", "{uid}", '"Trash"')),  # archive may move only into Archive
        (["mark_read"], ("UID", "STORE", "{uid}", "-FLAGS.SILENT", "(\\Seen)")),  # only +\\Seen
        (["mark_read"], ("UID", "COPY", "{uid}", '"Labels/Work"')),
    ],
)
def test_the_guard_allows_only_what_the_enabled_tools_need(bridge, tmp_path, tools, command):
    gid = bridge.add("x")
    mailer, _ = _triage(bridge, tmp_path, tools=tools)
    with mailer.session() as s:
        inbox = s.folder("INBOX")
        uv = s.open(inbox, writable=True)
        uid = bridge.uid("INBOX", gid)
        with s.conn.authorize(inbox.wire, uv, {uid}), pytest.raises(CommandRefused, match="enabled tools"):
            s.conn._simple_command(*(a.format(uid=uid) for a in command))
    assert bridge.msgs[gid].folder == "INBOX" and not bridge.msgs[gid].seen


# -- allowed_labels -------------------------------------------------------------------------------------------------


def test_allowed_labels_limit_add_and_remove(bridge, tmp_path):
    gid = bridge.add("x", labels=("Labels/Ünïcode",))
    mailer, sessions = _triage(bridge, tmp_path, allowed_labels=["Work"])
    with pytest.raises(MailError, match="not in allowed_labels"):
        mailer.add_label([_ref(bridge, "INBOX", gid)], "Ünïcode")
    assert sessions.sessions == []  # refused before connecting
    res = mailer.add_label([_ref(bridge, "INBOX", gid)], "Work")
    assert res["results"][0]["outcome"] == "labelled"
    (skipped,) = mailer.remove_label([_ref(bridge, "Labels/Ünïcode", gid)])["results"]
    assert skipped["outcome"] == "skipped" and "allowed_labels" in skipped["reason"]
    assert FakeBridge._wire("Labels/Ünïcode") in bridge.msgs[gid].labels


def test_the_guard_refuses_labels_outside_allowed_labels(bridge, tmp_path):
    gid = bridge.add("x", labels=("Labels/Ünïcode",))
    mailer, _ = _triage(bridge, tmp_path, allowed_labels=["Work"])
    with mailer.session() as s:
        inbox = s.folder("INBOX")
        uv = s.open(inbox, writable=True)
        uid = bridge.uid("INBOX", gid)
        other = s.folder("Labels/Ünïcode")
        with s.conn.authorize(inbox.wire, uv, {uid}), pytest.raises(CommandRefused, match="allowed_labels"):
            s.conn._simple_command("UID", "COPY", str(uid), f'"{other.wire}"')
        luv = s.open(other, writable=True)
        luid = bridge.uid("Labels/Ünïcode", gid)
        with s.conn.authorize(other.wire, luv, {luid}):
            for args in (("STORE", str(luid), "+FLAGS.SILENT", "(\\Deleted)"), ("EXPUNGE", str(luid))):
                with pytest.raises(CommandRefused, match="allowed_labels"):
                    s.conn._simple_command("UID", *args)
    assert FakeBridge._wire("Labels/Ünïcode") in bridge.msgs[gid].labels


def test_allowed_labels_are_implicitly_readable(bridge, tmp_path):
    """readable_folders = INBOX plus the allowed labels: labelling works, moving to Archive can't."""
    gid = bridge.add("x")
    mailer, _ = _triage(bridge, tmp_path, readable_folders=("INBOX",), allowed_labels=["Work"])
    assert {f["name"] for f in mailer.list_folders()["folders"]} == {"INBOX", "Labels/Work"}
    assert mailer.add_label([_ref(bridge, "INBOX", gid)], "Work")["results"][0]["outcome"] == "labelled"
    with pytest.raises(MailError, match="readable_folders"):
        mailer.archive([_ref(bridge, "INBOX", gid)])
    assert bridge.msgs[gid].folder == "INBOX"


# -- audit_subjects ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("keep", [True, False])
def test_audit_subjects_switch(bridge, tmp_path, keep):
    gid = bridge.add("Private subject")
    mailer, _ = _triage(bridge, tmp_path, audit_subjects=keep)
    mailer.mark_read([_ref(bridge, "INBOX", gid)])
    (entry,) = [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert ("subject" in entry) is keep
    assert "Private subject" not in json.dumps(entry) or keep


def test_all_write_tools_by_default(bridge):
    assert settings_of(make_cfg(bridge, Mode.TRIAGE)).tools == set(WRITE_TOOLS)


# -- review round 1 -------------------------------------------------------------------------------------------


def _messages_for(bridge: FakeBridge, tool: str) -> tuple[str, str]:
    """(folder of the ref, gid) for a message the tool can act on."""
    if tool == "mark_unread":
        return "INBOX", bridge.add("x", seen=True)
    if tool == "unflag":
        return "INBOX", bridge.add("x", flagged=True)
    if tool == "remove_label":
        return "Labels/Work", bridge.add("x", labels=("Labels/Work",))
    return "INBOX", bridge.add("x")


@pytest.mark.parametrize("tool", WRITE_TOOLS)
def test_each_tool_works_alone(bridge, tmp_path, tool):
    """With only this tool enabled, the guard policy still allows everything it needs."""
    folder, gid = _messages_for(bridge, tool)
    mailer, _ = _triage(bridge, tmp_path, tools=[tool])
    args = {"move_to_folder": ("Folders/Projects",), "add_label": ("Work",)}.get(tool, ())
    res = getattr(mailer, tool)([_ref(bridge, folder, gid)], *args)
    assert [r["outcome"] for r in res["results"]] in (["changed"], ["moved"], ["labelled"], ["label removed"]), res


def test_label_removal_ops_are_refused_without_remove_label(bridge, tmp_path):
    gid = bridge.add("x", labels=("Labels/Work",))
    mailer, _ = _triage(bridge, tmp_path, tools=["add_label", "mark_read"])
    with mailer.session() as s:
        lf = s.folder("Labels/Work")
        uv = s.open(lf, writable=True)
        uid = bridge.uid("Labels/Work", gid)
        with s.conn.authorize(lf.wire, uv, {uid}):
            for args in (("STORE", str(uid), "+FLAGS.SILENT", "(\\Deleted)"), ("EXPUNGE", str(uid))):
                with pytest.raises(CommandRefused, match="enabled tools"):
                    s.conn._simple_command("UID", *args)
    assert FakeBridge._wire("Labels/Work") in bridge.msgs[gid].labels


@pytest.mark.parametrize("configured", ["Ünïcode", "Labels/Ünïcode", "Labels/U\u0308ni\u0308code"])  # incl. NFD
def test_a_non_ascii_allowed_label_works_end_to_end(bridge, tmp_path, configured):
    gid = bridge.add("x")
    mailer, _ = _triage(bridge, tmp_path, readable_folders=("INBOX",), allowed_labels=[configured])
    assert {f["name"] for f in mailer.list_folders()["folders"]} == {"INBOX", "Labels/Ünïcode"}
    assert mailer.add_label([_ref(bridge, "INBOX", gid)], configured)["results"][0]["outcome"] == "labelled"
    removed = mailer.remove_label([_ref(bridge, "Labels/Ünïcode", gid)])["results"][0]
    assert removed["outcome"] == "label removed"


def test_allowed_labels_are_readable_only_with_a_label_tool(bridge, tmp_path):
    mailer, _ = _triage(bridge, tmp_path, readable_folders=("INBOX",), allowed_labels=["Work"], tools=["mark_read"])
    assert {f["name"] for f in mailer.list_folders()["folders"]} == {"INBOX"}


def test_the_read_only_build_never_widens_readable_folders(bridge):
    cfg = replace(
        make_cfg(bridge, Mode.TRIAGE), readable_folders=("INBOX",), triage={"enabled": True, "allowed_labels": ["Work"]}
    )
    sessions = Sessions(cfg, bridge.cert_pem.decode())
    mailer = Mailer(cfg, bridge.cert_pem.decode(), password, session_factory=sessions)
    assert {f["name"] for f in mailer.list_folders()["folders"]} == {"INBOX"}


def test_undo_lookups_without_all_mail(bridge, tmp_path):
    """unflag from Starred and remove_label look the message up in All Mail for the undo; unreadable, they skip it."""
    starred = bridge.add("starred", flagged=True)
    labelled = bridge.add("labelled", labels=("Labels/Work",))
    mailer, _ = _triage(bridge, tmp_path, readable_folders=("INBOX", "Starred", "Labels/Work"))
    r1 = mailer.unflag([_ref(bridge, "Starred", starred)])["results"][0]
    r2 = mailer.remove_label([_ref(bridge, "Labels/Work", labelled)])["results"][0]
    assert r1["outcome"] == "changed" and isinstance(r1["undo"], str)
    assert r2["outcome"] == "label removed" and isinstance(r2["undo"], str)


def test_select_only_where_the_enabled_tools_need_it(bridge, tmp_path):
    mailer, _ = _triage(bridge, tmp_path, tools=["remove_label"], allowed_labels=["Work"])
    with mailer.session() as s:
        for name, match in (("INBOX", "not needed"), ("Labels/Ünïcode", "allowed_labels")):
            with pytest.raises(CommandRefused, match=match):
                s.conn._simple_command("SELECT", f'"{s.folder(name).wire}"')


async def test_no_enabled_tools_means_the_read_only_server(bridge):
    from proton_bridge_mcp_triage import cli as full_cli
    from proton_bridge_mcp_triage.rules import NO_WRITES

    cfg = replace(make_cfg(bridge, Mode.TRIAGE), triage={"enabled": True, "tools": []})
    async with Client(full_cli._server(cfg, bridge.cert_pem.decode(), None)) as c:
        assert {t.name for t in (await c.list_tools()).tools} == {"list_folders", "search_messages", "read_message"}
    assert not NO_WRITES.select_kinds and not NO_WRITES.store and not NO_WRITES.move_targets


def test_misplaced_top_level_keys_are_refused(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text('username = "u"\n\n[triage]\nenabled = true\nreadable_folders = ["INBOX"]\n')
    with pytest.raises(ConfigError, match="above the \\[triage\\] line"):
        load_config(p)


def test_setup_keeps_every_limit(bridge, tmp_path, monkeypatch):
    from proton_bridge_mcp import credentials
    from proton_bridge_mcp_triage import cli as full_cli

    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path / "cfg"))
    pw = tmp_path / "pw"
    credentials.write_file(pw, FakeBridge.PASSWORD)
    triage = {"enabled": True, "tools": ["add_label"], "allowed_labels": ["Work"], "audit_subjects": False}
    before = replace(make_cfg(bridge, Mode.TRIAGE), credential_file=str(pw), readable_folders=("INBOX",), triage=triage)
    save_config(before)
    cert = tmp_path / "cert.pem"
    cert.write_bytes(bridge.cert_pem)
    argv = ["setup", "--non-interactive", "--username", FakeBridge.USER, "--port", str(bridge.port)]
    assert full_cli.main([*argv, "--cert-file", str(cert)]) == 0
    after = load_config()
    assert after.readable_folders == ("INBOX",) and dict(after.triage) == triage
    assert full_cli.main(["mode", "triage"]) == 0
    assert load_config().readable_folders == ("INBOX",)


def test_setup_refuses_an_invalid_limit_instead_of_dropping_it(bridge, tmp_path, monkeypatch, capsys):
    from proton_bridge_mcp_triage import cli as full_cli

    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path))
    (tmp_path / "config.toml").write_text('username = "u"\n\n[triage]\nenabled = true\ntools = ["add_labels"]\n')
    before = (tmp_path / "config.toml").read_bytes()
    cert = tmp_path / "cert.pem"
    cert.write_bytes(bridge.cert_pem)
    argv = ["setup", "--non-interactive", "--username", "u", "--cert-file", str(cert), "--no-check"]
    assert full_cli.main([*argv, "--credential-source", "systemd-credential"]) == 1
    assert "invalid" in capsys.readouterr().err
    assert (tmp_path / "config.toml").read_bytes() == before


def test_status_shows_the_limits(tmp_path, monkeypatch, capsys):
    from proton_bridge_mcp_triage import cli as full_cli

    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path))
    save_config(
        Config(
            username="u",
            readable_folders=("INBOX",),
            credential_source="file",
            credential_file="/x/pw",
            triage={"enabled": True, "tools": ["add_label"], "allowed_labels": ["Work"]},
        )
    )
    full_cli.main(["status"])
    out = capsys.readouterr().out
    assert "readable:  only INBOX" in out and "tools:     add_label" in out and "labels:    only Labels/Work" in out


# -- review round 2 ------------------------------------------------------------------------------------------


def test_a_label_that_bridge_names_in_nfd_can_be_used(bridge, tmp_path):
    import unicodedata

    from .fakebridge import Mbox

    nfd = unicodedata.normalize("NFD", "Labels/Ünïcode")
    wire = FakeBridge._wire(nfd)
    with bridge.lock:
        bridge.mailboxes[wire] = Mbox(name=wire, attrs=("\\HasNoChildren",), uidvalidity=4242)
        del bridge.mailboxes[FakeBridge._wire("Labels/Ünïcode")]
    gid = bridge.add("x")
    mailer, _ = _triage(bridge, tmp_path, allowed_labels=["Ünïcode"])
    names = {f["name"] for f in mailer.list_folders()["folders"]}
    assert nfd in names
    for given in (nfd, "Ünïcode"):  # the exact name from list_folders, or the NFC spelling
        res = mailer.add_label([_ref(bridge, "INBOX", gid)], given)["results"][0]
        assert res["outcome"] in ("labelled", "unchanged"), res
    assert wire in bridge.msgs[gid].labels


def test_no_tools_logs_its_own_line(bridge, caplog):
    import logging

    from proton_bridge_mcp_triage import cli as full_cli

    cfg = replace(make_cfg(bridge, Mode.TRIAGE), triage={"enabled": True, "tools": []})
    with caplog.at_level(logging.INFO):
        full_cli._server(cfg, bridge.cert_pem.decode(), None)
    assert "no write tools enabled" in caplog.text
    assert "this read-only build" not in caplog.text


def test_undo_never_names_a_disabled_tool(bridge, tmp_path):
    gid = bridge.add("x")
    mailer, _ = _triage(bridge, tmp_path, tools=["add_label", "mark_read"])
    added = mailer.add_label([_ref(bridge, "INBOX", gid)], "Work")["results"][0]
    read = mailer.mark_read([_ref(bridge, "INBOX", gid)])["results"][0]
    assert isinstance(added["undo"], str) and "Proton Mail" in added["undo"]
    assert isinstance(read["undo"], str) and "unread" in read["undo"]


@pytest.mark.parametrize("name", ["Labels/", "a\x7fb", "a\u2028b", "a\x85b"])
def test_bad_label_names_are_refused(name):
    with pytest.raises(ConfigError):
        settings_of(Config(username="u", triage={"enabled": True, "allowed_labels": [name]}))


@pytest.mark.parametrize("name", ["👨\u200d👩\u200d👧", "a\u00a0b", "✔\ufe0f done"])
def test_emoji_and_nbsp_names_are_fine(name):
    Config(username="u", readable_folders=(name,))
    settings_of(Config(username="u", triage={"enabled": True, "allowed_labels": [name]}))


def test_status_names_empty_labels_and_unmatched_entries(bridge, tmp_path, monkeypatch, capsys):
    from proton_bridge_mcp import credentials
    from proton_bridge_mcp_triage import cli as full_cli

    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path))
    pw = tmp_path / "pw"
    credentials.write_file(pw, FakeBridge.PASSWORD)
    cfg = replace(
        make_cfg(bridge, Mode.TRIAGE),
        credential_file=str(pw),
        readable_folders=("INBOX", "Nope"),
        triage={"enabled": True, "allowed_labels": ["Work", "Missing"]},
    )
    save_config(cfg)
    (tmp_path / "bridge-cert.pem").write_bytes(bridge.cert_pem)
    assert full_cli.main(["status", "--check"]) == 0
    out = capsys.readouterr().out
    assert "readable_folders entries that match no folder: Nope" in out
    assert "allowed_labels entries that match no label: Labels/Missing" in out
    save_config(replace(cfg, triage={"enabled": True, "allowed_labels": []}))
    full_cli.main(["status"])
    assert "labels:    none" in capsys.readouterr().out


def test_a_hidden_allowed_label_is_not_reported_as_missing(bridge, tmp_path, monkeypatch, capsys):
    from proton_bridge_mcp import credentials
    from proton_bridge_mcp_triage import cli as full_cli

    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path))
    pw = tmp_path / "pw"
    credentials.write_file(pw, FakeBridge.PASSWORD)
    save_config(
        replace(
            make_cfg(bridge, Mode.TRIAGE),
            credential_file=str(pw),
            readable_folders=("INBOX",),
            triage={"enabled": True, "tools": ["mark_read"], "allowed_labels": ["Work"]},  # no label tool: hidden
        )
    )
    (tmp_path / "bridge-cert.pem").write_bytes(bridge.cert_pem)
    assert full_cli.main(["status", "--check"]) == 0
    assert "match no label" not in capsys.readouterr().out


def test_batch_accounting_with_an_nfd_folder_name(bridge, tmp_path):
    """A ref naming the folder in another Unicode form is one message, reported once."""
    import unicodedata

    from proton_bridge_mcp_triage.tools import _fkey

    assert _fkey(unicodedata.normalize("NFD", "Labels/Ünïcode")) == _fkey("Labels/Ünïcode")
    gid = bridge.add("x", labels=("Labels/Ünïcode",))
    mailer, _ = _triage(bridge, tmp_path)
    ref = _ref(bridge, "Labels/Ünïcode", gid)
    nfd_ref = MessageRef(folder=unicodedata.normalize("NFD", ref.folder), uidvalidity=ref.uidvalidity, uid=ref.uid)
    results = mailer.mark_read([nfd_ref, ref])["results"]
    assert len(results) == 1 and results[0]["outcome"] == "changed"


def test_a_non_selectable_label_container_does_not_count_as_a_label(bridge, tmp_path, monkeypatch, capsys):
    from proton_bridge_mcp import credentials
    from proton_bridge_mcp_triage import cli as full_cli

    from .fakebridge import Mbox

    wire = FakeBridge._wire("Labels/Ghost")
    with bridge.lock:
        bridge.mailboxes[wire] = Mbox(name=wire, attrs=("\\Noselect", "\\HasChildren"), uidvalidity=4343)
    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path))
    pw = tmp_path / "pw"
    credentials.write_file(pw, FakeBridge.PASSWORD)
    save_config(
        replace(
            make_cfg(bridge, Mode.TRIAGE),
            credential_file=str(pw),
            triage={"enabled": True, "tools": ["add_label"], "allowed_labels": ["Ghost", "Work"]},
        )
    )
    (tmp_path / "bridge-cert.pem").write_bytes(bridge.cert_pem)
    assert full_cli.main(["status", "--check"]) == 0
    assert "allowed_labels entries that match no label: Labels/Ghost" in capsys.readouterr().out
