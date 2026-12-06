"""Unit tests for the IMAP command allowlist. Nothing here touches a socket."""

from __future__ import annotations

import socket
import ssl

import pytest

from proton_bridge_mcp.bridge import Kind
from proton_bridge_mcp.config import Mode
from proton_bridge_mcp.guard import CommandRefused, GuardedIMAP4, check_fetch_items, parse_uidset

KINDS = {
    "INBOX": Kind.INBOX,
    "Archive": Kind.ARCHIVE,
    "Trash": Kind.TRASH,
    "Spam": Kind.SPAM,
    "Sent": Kind.SENT,
    "Drafts": Kind.DRAFTS,
    "Starred": Kind.STARRED,
    "All Mail": Kind.ALL_MAIL,
    "Folders/Projects": Kind.FOLDER,
    "Labels/Work": Kind.LABEL,
    "Folders": Kind.CONTAINER,
}


def guard(mode: Mode, selected: str | None = None, writable: bool = True, uidvalidity: int = 7) -> GuardedIMAP4:
    g = GuardedIMAP4.__new__(GuardedIMAP4)  # no connection
    g.mode = mode
    g.selected = selected
    g.selected_writable = writable
    g.selected_uidvalidity = uidvalidity if selected else None
    g.kinds = dict(KINDS)
    g._authorized = {}
    g.sent = []
    g.sock = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_socket(
        socket.socket(), server_hostname="127.0.0.1", do_handshake_on_connect=False
    )
    return g


NEVER = [
    "APPEND",
    "CREATE",
    "DELETE",
    "RENAME",
    "SUBSCRIBE",
    "UNSUBSCRIBE",
    "EXPUNGE",
    "CLOSE",
    "STORE",
    "COPY",
    "MOVE",
    "FETCH",
    "SEARCH",
    "AUTHENTICATE",
    "IDLE",
    "UNSELECT",
    "ENABLE",
    "SETACL",
    "XATOM",
]


@pytest.mark.parametrize("mode", list(Mode))
@pytest.mark.parametrize("name", NEVER)
def test_never_allowed_in_any_mode(mode: Mode, name: str) -> None:
    with pytest.raises(CommandRefused):
        guard(mode, "Labels/Work")._check(name, ("1",))


@pytest.mark.parametrize("sub", ["STORE", "COPY", "MOVE", "EXPUNGE"])
def test_read_only_refuses_every_uid_write(sub: str) -> None:
    g = guard(Mode.READ_ONLY, "Labels/Work")
    with g.authorize("Labels/Work", 7, {1}):
        with pytest.raises(CommandRefused):
            g._check("UID", (sub, "1", '"Labels/Work"'))


def test_read_only_refuses_select_but_allows_examine() -> None:
    g = guard(Mode.READ_ONLY)
    with pytest.raises(CommandRefused):
        g._check("SELECT", ('"INBOX"',))
    g._check("EXAMINE", ('"INBOX"',))


@pytest.mark.parametrize(
    "items",
    [
        "(BODY[])",
        "(BODY[TEXT])",
        "(RFC822)",
        "(RFC822.TEXT)",
        "(RFC822.HEADER)",
        "(BINARY[1])",
        "(UID BODY[HEADER])",
        "(FAST)",
        "(ALL)",
        "(FULL)",
    ],
)
def test_fetch_items_that_could_mark_read_are_refused(items: str) -> None:
    with pytest.raises(CommandRefused):
        check_fetch_items(items)


@pytest.mark.parametrize(
    "items",
    [
        "(UID FLAGS)",
        "(UID BODY.PEEK[])",
        "(BODY.PEEK[HEADER.FIELDS (FROM TO)])",
        "(BODY.PEEK[1]<0.100>)",
        "(RFC822.SIZE INTERNALDATE ENVELOPE BODYSTRUCTURE)",
    ],
)
def test_peek_fetch_items_allowed(items: str) -> None:
    check_fetch_items(items)


@pytest.mark.parametrize("uidset", ["1:5", "*", "1,*", "0", "1,,2", "1 2", "-1", "1:*"])
def test_uidsets_must_be_explicit(uidset: str) -> None:
    with pytest.raises(CommandRefused):
        parse_uidset(uidset)


def test_write_needs_authorized_uids() -> None:
    g = guard(Mode.TRIAGE, "INBOX")
    with pytest.raises(CommandRefused, match="not given"):
        g._check("UID", ("STORE", "5", "+FLAGS.SILENT", "(\\Seen)"))
    with g.authorize("INBOX", 7, {5}):
        g._check("UID", ("STORE", "5", "+FLAGS.SILENT", "(\\Seen)"))
        with pytest.raises(CommandRefused, match="not given"):
            g._check("UID", ("STORE", "5,6", "+FLAGS.SILENT", "(\\Seen)"))
    with pytest.raises(CommandRefused):
        g._check("UID", ("STORE", "5", "+FLAGS.SILENT", "(\\Seen)"))


def test_authorization_is_bound_to_uidvalidity_and_mailbox() -> None:
    g = guard(Mode.TRIAGE, "INBOX", uidvalidity=8)
    with g.authorize("INBOX", 7, {5}), pytest.raises(CommandRefused):
        g._check("UID", ("STORE", "5", "+FLAGS.SILENT", "(\\Seen)"))
    with g.authorize("Archive", 8, {5}), pytest.raises(CommandRefused):
        g._check("UID", ("STORE", "5", "+FLAGS.SILENT", "(\\Seen)"))


def test_write_needs_read_write_select() -> None:
    g = guard(Mode.TRIAGE, "INBOX", writable=False)
    with g.authorize("INBOX", 7, {5}), pytest.raises(CommandRefused, match="read-write"):
        g._check("UID", ("STORE", "5", "+FLAGS.SILENT", "(\\Seen)"))


@pytest.mark.parametrize(
    "op,flags",
    [
        ("FLAGS", "(\\Seen)"),
        ("+FLAGS", "(\\Seen)"),
        ("+FLAGS.SILENT", "(\\Answered)"),
        ("+FLAGS.SILENT", "(\\Seen \\Deleted)"),
        ("+FLAGS.SILENT", "($Junk)"),
    ],
)
def test_store_only_known_flags_silently(op: str, flags: str) -> None:
    g = guard(Mode.TRIAGE, "INBOX")
    with g.authorize("INBOX", 7, {1}), pytest.raises(CommandRefused):
        g._check("UID", ("STORE", "1", op, flags))


@pytest.mark.parametrize("mailbox", ["INBOX", "Trash", "Drafts", "Archive", "All Mail", "Folders/Projects", "Spam"])
def test_deleted_flag_and_uid_expunge_only_in_labels(mailbox: str) -> None:
    g = guard(Mode.TRIAGE, mailbox)
    with g.authorize(mailbox, 7, {1}):
        with pytest.raises(CommandRefused):
            g._check("UID", ("STORE", "1", "+FLAGS.SILENT", "(\\Deleted)"))
        with pytest.raises(CommandRefused):
            g._check("UID", ("EXPUNGE", "1"))


def test_deleted_and_expunge_allowed_in_label() -> None:
    g = guard(Mode.TRIAGE, "Labels/Work")
    with g.authorize("Labels/Work", 7, {1}):
        g._check("UID", ("STORE", "1", "+FLAGS.SILENT", "(\\Deleted)"))
        g._check("UID", ("EXPUNGE", "1"))


@pytest.mark.parametrize("target", ['"INBOX"', '"Archive"', '"Trash"', '"Folders/Projects"', '"Spam"'])
def test_copy_only_into_labels(target: str) -> None:
    g = guard(Mode.TRIAGE, "INBOX")
    with g.authorize("INBOX", 7, {1}), pytest.raises(CommandRefused):
        g._check("UID", ("COPY", "1", target))


def test_copy_into_label_allowed() -> None:
    g = guard(Mode.TRIAGE, "INBOX")
    with g.authorize("INBOX", 7, {1}):
        g._check("UID", ("COPY", "1", '"Labels/Work"'))


@pytest.mark.parametrize("source", ["Labels/Work", "Starred", "All Mail", "Sent"])
def test_move_sources_are_real_folders_only(source: str) -> None:
    g = guard(Mode.TRIAGE, source)
    with g.authorize(source, 7, {1}), pytest.raises(CommandRefused):
        g._check("UID", ("MOVE", "1", '"Archive"'))


@pytest.mark.parametrize(
    "target", ['"Spam"', '"All Mail"', '"Sent"', '"Drafts"', '"Starred"', '"Labels/Work"', '"Nope"', '"INBOX"']
)
def test_move_targets(target: str) -> None:
    g = guard(Mode.TRIAGE, "INBOX")
    with g.authorize("INBOX", 7, {1}), pytest.raises(CommandRefused):
        g._check("UID", ("MOVE", "1", target))


def test_move_trash_to_trash_refused() -> None:
    g = guard(Mode.TRIAGE, "Trash")
    with g.authorize("Trash", 7, {1}), pytest.raises(CommandRefused):
        g._check("UID", ("MOVE", "1", '"Trash"'))


def test_select_drafts_and_unknown_refused() -> None:
    g = guard(Mode.TRIAGE)
    for name in ('"Drafts"', '"Nope"', '"Folders"'):
        with pytest.raises(CommandRefused):
            g._check("SELECT", (name,))


def test_login_requires_tls() -> None:
    g = guard(Mode.READ_ONLY)
    g.sock = socket.socket()
    with pytest.raises(CommandRefused, match="STARTTLS"):
        g._check("LOGIN", ("u", "p"))


def test_select_other_kinds_refused() -> None:
    g = guard(Mode.TRIAGE)
    g.kinds["Scheduled"] = Kind.OTHER
    with pytest.raises(CommandRefused):
        g._check("SELECT", ('"Scheduled"',))
