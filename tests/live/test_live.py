"""Opt-in live tests against the real Proton Mail Bridge on this Mac.

Run after `proton-bridge-mcp setup`:

    PBM_LIVE=1 uv run pytest -m live tests/live -v                         # read-only checks
    PBM_LIVE=1 PBM_LIVE_SUBJECT=<token> uv run pytest -m live tests/live -v  # + triage on one test email

Triage tests act only on the single INBOX message whose subject contains the
unique token in PBM_LIVE_SUBJECT, and undo every action. They use the real
audit log. Nothing here sends mail or deletes anything permanently.
"""

from __future__ import annotations

import json
import os
import shutil
import time
from collections.abc import Callable
from typing import Any

import pytest

from proton_bridge_mcp import keychain
from proton_bridge_mcp.client import MailError, Session
from proton_bridge_mcp.config import audit_log_path, cert_path, load_config
from proton_bridge_mcp.guard import CommandRefused
from proton_bridge_mcp.tools import Mailer, MessageRef
from proton_bridge_mcp_triage.settings import Mode, with_mode
from proton_bridge_mcp_triage.tools import TriageMailer, WriteRef

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(os.environ.get("PBM_LIVE") != "1", reason="live tests need PBM_LIVE=1 and a set-up Bridge"),
]

SUBJECT = os.environ.get("PBM_LIVE_SUBJECT", "")


def mailer(mode: Mode) -> Any:
    """Read-only: the read-only build's Mailer. Triage: the full build's TriageMailer."""
    cfg = with_mode(load_config(), mode)
    cls = TriageMailer if mode is Mode.TRIAGE else Mailer
    return cls(cfg, cert_path().read_text(encoding="ascii"), keychain.get_password)


def audit_tail(n: int = 1) -> list[dict[str, Any]]:
    lines = audit_log_path().read_text(encoding="utf-8").splitlines() if audit_log_path().exists() else []
    return [json.loads(x) for x in lines[-n:]]


# -- read-only ------------------------------------------------------------------


def test_ro_list_folders() -> None:
    folders = {f["name"]: f for f in mailer(Mode.READ_ONLY).list_folders()["folders"]}
    kinds = {f["kind"] for f in folders.values()}
    assert {"inbox", "archive", "trash", "spam", "sent", "drafts"} <= kinds
    print("\nfolders:", ", ".join(f"{n} ({f['kind']})" for n, f in folders.items()))


def test_ro_read_keeps_message_unread() -> None:
    m = mailer(Mode.READ_ONLY)
    found = m.search_messages(folder="INBOX", subject=SUBJECT or None, unread_only=True, limit=1)
    if not found["messages"]:
        pytest.skip("no unread message in INBOX to check against")
    ref = MessageRef(**found["messages"][0]["ref"])
    msg = m.read_message(ref, max_body_chars=500)
    assert msg["unread"] is True
    assert "<untrusted-email nonce=" in msg["untrusted"]["body"]
    again = m.search_messages(folder="INBOX", subject=SUBJECT or None, unread_only=True, limit=25)
    assert ref.uid in {x["ref"]["uid"] for x in again["messages"]}, "reading marked the message as read"


def test_ro_mode_cannot_write() -> None:
    m = mailer(Mode.READ_ONLY)
    assert not hasattr(m, "mark_read")  # the read-only Mailer has no write tools at all
    ref = WriteRef(subject="", sender="", folder="INBOX", uidvalidity=1, uid=1)
    with pytest.raises(MailError, match="triage"):  # the full build refuses writes in read-only mode
        TriageMailer(m.cfg, cert_path().read_text(encoding="ascii"), keychain.get_password).mark_read([ref])
    with Session(m.cfg, cert_path().read_text(encoding="ascii"), keychain.get_password) as s:
        with pytest.raises(CommandRefused):
            s.conn._simple_command("SELECT", '"INBOX"')
        with pytest.raises(CommandRefused):
            s.conn._simple_command("UID", "STORE", "1", "+FLAGS.SILENT", "(\\Seen)")


async def test_installed_server_registers_tools_for_configured_mode() -> None:
    from mcp import Client, StdioServerParameters

    exe = shutil.which("proton-bridge-mcp")
    if exe is None:
        pytest.skip("proton-bridge-mcp is not installed on PATH")
    async with Client(StdioServerParameters(command=exe, args=["serve"])) as c:
        names = {t.name for t in (await c.list_tools()).tools}
    expected = {"list_folders", "search_messages", "read_message"}
    if load_config().mode is Mode.TRIAGE:
        assert names > expected and "trash" in names and len(names) == 12
    else:
        assert names == expected


# -- triage, on the one test email ----------------------------------------------


@pytest.fixture
def test_email() -> tuple[TriageMailer, WriteRef, str]:
    if len(SUBJECT) < 8:
        pytest.skip("set PBM_LIVE_SUBJECT to the unique token in the test email's subject")
    m = mailer(Mode.TRIAGE)
    found = m.search_messages(folder="INBOX", subject=SUBJECT, limit=5)
    if found["total_matches"] != 1:
        pytest.fail(
            f"expected exactly one INBOX message with {SUBJECT!r} in the subject, found {found['total_matches']}"
        )
    hit = found["messages"][0]
    return m, write_ref(hit), hit["untrusted"]["message_id"]


def write_ref(hit: dict[str, Any]) -> WriteRef:
    """A write tool ref from a search_messages result, with its subject and sender as an agent passes them."""
    u = hit["untrusted"]
    return WriteRef(subject=u["subject"], sender=", ".join(u["from"]), **hit["ref"])


def state(m: Mailer, folder: str) -> list[dict[str, Any]]:
    return m.search_messages(folder=folder, subject=SUBJECT, limit=5)["messages"]


def eventually(check: Callable[[], bool], what: str, timeout: float = 120.0) -> None:
    """Bridge updates derived mailboxes (e.g. Starred) when Proton's event arrives, seconds later."""
    deadline = time.monotonic() + timeout
    while not check():
        if time.monotonic() > deadline:
            pytest.fail(f"timed out after {timeout:.0f}s waiting for: {what}")
        time.sleep(2)


def check_audit(tool: str, message_id: str) -> None:
    last = audit_tail()[0]
    assert last["tool"] == tool and last["message_id"] == message_id, last
    assert "body" not in last


def test_triage_actions_and_undo(test_email: tuple[TriageMailer, WriteRef, str]) -> None:
    m, ref, mid = test_email
    start = state(m, "INBOX")[0]

    # read / unread
    r = m.mark_read([ref]) if start["unread"] else m.mark_unread([ref])
    assert r["results"][0]["outcome"] == "changed"
    check_audit(r["tool"], mid)
    assert state(m, "INBOX")[0]["unread"] is not start["unread"]
    undo = r["results"][0]["undo"]
    getattr(m, undo["tool"])([WriteRef(**x) for x in undo["refs"]])
    check_audit(undo["tool"], mid)
    assert state(m, "INBOX")[0]["unread"] is start["unread"]

    # star
    r = m.flag([ref])
    assert r["results"][0]["outcome"] == "changed"
    check_audit("flag", mid)
    assert state(m, "INBOX")[0]["flagged"] is True
    eventually(lambda: len(state(m, "Starred")) == 1, "the message to appear in Starred")
    m.unflag([ref])
    check_audit("unflag", mid)
    assert state(m, "INBOX")[0]["flagged"] is False
    eventually(lambda: state(m, "Starred") == [], "the message to leave Starred")

    # label
    labels = [f["name"] for f in m.list_folders()["folders"] if f["kind"] == "label"]
    if labels:
        label = os.environ.get("PBM_LIVE_LABEL") or labels[0]
        r = m.add_label([ref], label)
        res = r["results"][0]
        assert res["outcome"] == "labelled", res
        check_audit("add_label", mid)
        label_folder = label if label.startswith("Labels/") else f"Labels/{label}"
        eventually(lambda: len(state(m, label_folder)) == 1, f"the message to appear in {label_folder}")
        assert len(state(m, "INBOX")) == 1  # still in INBOX
        undo = res["undo"]
        rr = m.remove_label([WriteRef(**x) for x in undo["refs"]])
        assert rr["results"][0]["outcome"] == "label removed", rr
        check_audit("remove_label", mid)
        eventually(lambda: state(m, undo["refs"][0]["folder"]) == [], "the label to be removed")
        assert len(state(m, "INBOX")) == 1
    else:
        print("\nno labels exist; label add/remove not exercised live")

    # archive + undo
    r = m.archive([ref])
    res = r["results"][0]
    assert res["outcome"] == "moved", res
    check_audit("archive", mid)
    eventually(lambda: state(m, "INBOX") == [] and len(state(m, "Archive")) == 1, "the move to Archive")
    undo = res["undo"]
    back = m.move_to_folder([WriteRef(**x) for x in undo["refs"]], undo["target"])
    assert back["results"][0]["outcome"] == "moved"
    check_audit("move_to_folder", mid)
    eventually(lambda: len(state(m, "INBOX")) == 1 and state(m, "Archive") == [], "the move back to INBOX")
    inbox = state(m, "INBOX")
    ref = write_ref(inbox[0])

    # trash + undo: lands in Trash, still in All Mail (not deleted), comes back
    r = m.trash([ref])
    res = r["results"][0]
    assert res["outcome"] == "moved" and res["after"]["folder"] == "Trash", res
    check_audit("trash", mid)
    eventually(lambda: state(m, "INBOX") == [] and len(state(m, "Trash")) == 1, "the move to Trash")
    assert len(state(m, "All Mail")) == 1  # still exists: not deleted
    undo = res["undo"]
    back = m.move_to_folder([WriteRef(**x) for x in undo["refs"]], undo["target"])
    assert back["results"][0]["outcome"] == "moved"
    check_audit("move_to_folder", mid)
    eventually(lambda: len(state(m, "INBOX")) == 1 and state(m, "Trash") == [], "the move back from Trash")
    final = state(m, "INBOX")
    assert final[0]["unread"] is start["unread"] and final[0]["flagged"] is False
