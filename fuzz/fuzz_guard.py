"""Fuzz the IMAP allowlists (both ``guard.py`` files) with Atheris.

Builds IMAP commands from fuzzer input, mixing real command words, mailbox names and flags with arbitrary
strings, and runs them through the checks every command passes before imaplib may send it. The guards may
only refuse with ``CommandRefused``. When they accept a command, it must be one the build allows:

- the read-only guard: only read commands, UID only with SEARCH or FETCH, and FETCH never with an item
  that marks messages as read;
- the triage guard (all write tools enabled): additionally SELECT and UID STORE/COPY/MOVE/EXPUNGE, but
  only for UIDs the current tool call authorized, on a read-write mailbox, into allowed mailbox kinds;
- both: no argument can carry CR, LF or NUL (which would start a new IMAP command).

    uv sync --group fuzz
    uv run python fuzz/fuzz_guard.py -max_total_time=60
"""

from __future__ import annotations

import re
import socket
import ssl
import sys
from typing import Any

import atheris

with atheris.instrument_imports():
    from proton_bridge_mcp.bridge import Kind
    from proton_bridge_mcp.guard import READ_ONLY_COMMANDS, CommandRefused, GuardedIMAP4, parse_uidset
    from proton_bridge_mcp.imap_text import unquote
    from proton_bridge_mcp_triage.guard import WRITE_UID_SUBCOMMANDS, TriageIMAP4
    from proton_bridge_mcp_triage.rules import MOVE_SOURCES, MOVE_TARGETS, NOT_WRITABLE, guard_policy
    from proton_bridge_mcp_triage.settings import WRITE_TOOLS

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
MAILBOXES = [*KINDS, "Unknown"]
UIDVALIDITY = 7
AUTHORIZED_UIDS = frozenset({1, 2, 3})
STORE_OPS = ("+FLAGS.SILENT", "-FLAGS.SILENT")
STORE_FLAGS = ("(\\Seen)", "(\\Flagged)", "(\\Deleted)")
PEEK_RE = re.compile(r"BODY\.PEEK\[[^\[\]]*\]")

NAMES = sorted(
    READ_ONLY_COMMANDS
    | {"SELECT", "APPEND", "AUTHENTICATE", "CLOSE", "COPY", "CREATE", "DELETE", "EXPUNGE", "FETCH"}
    | {"IDLE", "MOVE", "RENAME", "SEARCH", "STORE", "SUBSCRIBE", "UNSELECT", "uid", "Uid"}
)
TOKENS = [
    *sorted(WRITE_UID_SUBCOMMANDS),
    "SEARCH",
    "FETCH",
    "fetch",
    *(f'"{m}"' for m in MAILBOXES),
    '""',
    '"*"',
    "1",
    "3",
    "4",
    "1,2",
    "1,4",
    "1:*",
    "*",
    "+FLAGS.SILENT",
    "-FLAGS.SILENT",
    "+FLAGS",
    "FLAGS",
    "(\\Seen)",
    "(\\Flagged)",
    "(\\Deleted)",
    "(\\Seen \\Deleted)",
    "(UID FLAGS)",
    "(BODY.PEEK[])",
    "(BODY[])",
    "(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)] RFC822.SIZE)",
    "(RFC822)",
    "(RFC822.TEXT)",
    "(MESSAGES UNSEEN)",
    "CHARSET",
    "UTF-8",
    "ALL",
    "UNSEEN",
    "FROM",
    "SUBJECT",
    "HEADER",
    "SINCE",
    "1-Jan-2026",
    '"x"',
    '"user"',
]


def _guard[G: GuardedIMAP4](cls: type[G]) -> G:
    """A guard without a connection (as in tests/test_guard.py); the socket is never connected."""
    g = cls.__new__(cls)
    g.kinds = dict(KINDS)
    g.readable = None
    g.sent = []
    g._sending = False
    g.literal = None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # as in tls.py, though this socket never connects
    g.sock = ctx.wrap_socket(socket.socket(), server_hostname="127.0.0.1", do_handshake_on_connect=False)
    return g


READ_ONLY = _guard(GuardedIMAP4)
TRIAGE = _guard(TriageIMAP4)
TRIAGE.policy = guard_policy(frozenset(WRITE_TOOLS), None)


def _arg(fdp: atheris.FuzzedDataProvider) -> Any:
    choice = fdp.ConsumeIntInRange(0, 9)
    if choice <= 5:
        return TOKENS[fdp.ConsumeIntInRange(0, len(TOKENS) - 1)]
    if choice <= 7:
        return fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 40))
    if choice == 8:
        return fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 40))
    return fdp.ConsumeInt(4)


def _accepted(guard: GuardedIMAP4, name: str, args: tuple[Any, ...]) -> bool:
    try:
        guard._check_args(name, args)
        guard._check(name, args)
    except CommandRefused:
        return False
    return True


def _check_wire_safe(name: str, args: tuple[Any, ...], literal: bytes | None) -> None:
    for arg in (name, *args):
        raw = arg if isinstance(arg, bytes) else str(arg).encode("utf-8", "surrogatepass")
        if any(c in raw for c in b"\r\n\x00"):
            raise AssertionError(f"accepted {name} {args!r}: an argument contains CR, LF or NUL")
    if literal is not None and any(c in literal for c in b"\r\n\x00"):
        raise AssertionError(f"accepted {name} {args!r} with a literal containing CR, LF or NUL")


def _check_read_command(name: str, args: tuple[Any, ...]) -> None:
    if name not in READ_ONLY_COMMANDS:
        raise AssertionError(f"accepted non-read command {name} {args!r}")
    if name != "UID":
        return
    sub = str(args[0]).upper()
    if sub not in ("SEARCH", "FETCH"):
        raise AssertionError(f"accepted UID {sub} {args!r} as a read")
    if sub == "FETCH":
        # Outside BODY.PEEK[...] sections (whose header-field lists may name any header, e.g. RFC822).
        items = PEEK_RE.sub("", str(args[2]).upper())
        if "BODY[" in items or "BINARY[" in items or "RFC822" in items.replace("RFC822.SIZE", ""):
            raise AssertionError(f"accepted UID FETCH {args!r}, which marks messages as read")


def _check_triage_write(guard: TriageIMAP4, sub: str, args: tuple[Any, ...]) -> None:
    selected = guard.selected
    if selected is None or not guard.selected_writable:
        raise AssertionError(f"accepted UID {sub} {args!r} without a read-write mailbox")
    if not parse_uidset(str(args[1])) <= AUTHORIZED_UIDS:
        raise AssertionError(f"accepted UID {sub} {args!r} for UIDs the tool call wasn't given")
    selected_kind = KINDS.get(selected)
    if sub == "STORE":
        if len(args) != 4 or str(args[2]).upper() not in STORE_OPS or str(args[3]) not in STORE_FLAGS:
            raise AssertionError(f"accepted UID STORE {args!r}")
        if str(args[3]) == "(\\Deleted)" and selected_kind is not Kind.LABEL:
            raise AssertionError(f"accepted UID STORE {args!r} outside a label")
    if sub == "COPY" and KINDS.get(unquote(str(args[2]))) is not Kind.LABEL:
        raise AssertionError(f"accepted UID COPY {args!r} into a non-label")
    if sub == "MOVE":
        target = unquote(str(args[2]))
        if (
            len(args) != 3
            or selected_kind not in MOVE_SOURCES
            or target == selected
            or KINDS.get(target) not in MOVE_TARGETS
        ):
            raise AssertionError(f"accepted UID MOVE {args!r} from {selected!r}")
    if sub == "EXPUNGE" and selected_kind is not Kind.LABEL:
        raise AssertionError(f"accepted UID EXPUNGE in {selected!r}")


def test_one_input(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    selected = MAILBOXES[fdp.ConsumeIntInRange(0, len(MAILBOXES) - 1)] if fdp.ConsumeBool() else None
    writable = fdp.ConsumeBool()
    literal = fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 64)) if fdp.ConsumeBool() else None
    name = NAMES[fdp.ConsumeIntInRange(0, len(NAMES) - 1)] if fdp.ConsumeBool() else _arg(fdp)
    args = tuple(_arg(fdp) for _ in range(fdp.ConsumeIntInRange(0, 6)))

    for guard in (READ_ONLY, TRIAGE):
        guard.selected = selected
        guard.selected_writable = writable and guard is TRIAGE
        guard.selected_uidvalidity = UIDVALIDITY if guard.selected else None
        guard.literal = literal
        if guard is TRIAGE:
            TRIAGE._authorized = {(guard.selected, UIDVALIDITY): AUTHORIZED_UIDS} if guard.selected else {}
        if not _accepted(guard, name, args):
            continue
        _check_wire_safe(name, args, literal)
        sub = str(args[0]).upper() if name == "UID" and args else ""
        if guard is TRIAGE and name == "SELECT":
            kind = KINDS.get(unquote(str(args[0]))) if len(args) == 1 else None
            if kind is None or kind in NOT_WRITABLE:
                raise AssertionError(f"accepted SELECT {args!r}")
            continue
        if guard is TRIAGE and sub in WRITE_UID_SUBCOMMANDS:
            _check_triage_write(TRIAGE, sub, args)
            continue
        _check_read_command(name, args)


def main() -> None:
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
