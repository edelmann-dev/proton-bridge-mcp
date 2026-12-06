"""The IMAP command allowlist. Every command this project sends passes through here.

``GuardedIMAP4`` overrides ``imaplib.IMAP4._command``, the single choke point all
imaplib commands go through, and refuses anything outside the allowlist for the
configured mode *before* it reaches the socket:

read-only
    CAPABILITY, STARTTLS, LOGIN (only after STARTTLS), LIST, EXAMINE, STATUS,
    NOOP, LOGOUT, UID SEARCH, UID FETCH (non-marking items only: BODY.PEEK,
    FLAGS, UID, RFC822.SIZE, INTERNALDATE, ENVELOPE, BODYSTRUCTURE).

triage
    the above, plus SELECT and, on the selected mailbox only and only for UIDs
    the current tool call was given: UID STORE (+/-FLAGS.SILENT of \\Seen,
    \\Flagged, or \\Deleted in a Labels/ mailbox), UID COPY (into Labels/ only),
    UID MOVE (between allowed folders), UID EXPUNGE (in a Labels/ mailbox only,
    which Bridge maps to "remove this label").

Never, in any mode: APPEND, CREATE, DELETE, RENAME, SUBSCRIBE, UNSUBSCRIBE,
EXPUNGE without UID, CLOSE (it expunges), sequence-number STORE/COPY/MOVE/FETCH,
AUTHENTICATE, IDLE, and anything else not listed.
"""

from __future__ import annotations

import imaplib
import re
import ssl
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from .bridge import MOVE_SOURCES, MOVE_TARGETS, Kind
from .config import Mode
from .imap_text import unquote


class CommandRefused(Exception):
    """A command was refused by the allowlist. Nothing was sent to the server."""


_UIDSET_RE = re.compile(r"^[1-9][0-9]*(,[1-9][0-9]*)*$")
_FETCH_PEEK_RE = re.compile(r"BODY\.PEEK\[[^\]]*\](<\d+(\.\d+)?>)?", re.IGNORECASE)
_FETCH_OK_ITEMS = frozenset({"UID", "FLAGS", "RFC822.SIZE", "INTERNALDATE", "ENVELOPE", "BODYSTRUCTURE"})
_STORE_FLAGS = frozenset({"(\\Seen)", "(\\Flagged)", "(\\Deleted)"})

READ_ONLY_COMMANDS = frozenset(
    {"CAPABILITY", "STARTTLS", "LOGIN", "LIST", "EXAMINE", "STATUS", "NOOP", "LOGOUT", "UID"}
)
TRIAGE_COMMANDS = READ_ONLY_COMMANDS | {"SELECT"}
READ_UID_SUBCOMMANDS = frozenset({"SEARCH", "FETCH"})
WRITE_UID_SUBCOMMANDS = frozenset({"STORE", "COPY", "MOVE", "EXPUNGE"})


def parse_uidset(uidset: str) -> set[int]:
    if not _UIDSET_RE.match(uidset):
        raise CommandRefused(f"UID set {uidset!r} must be an explicit comma-separated list of UIDs")
    return {int(u) for u in uidset.split(",")}


def check_fetch_items(items: str) -> None:
    inner = items.strip()
    if inner.startswith("(") and inner.endswith(")"):
        inner = inner[1:-1]
    rest = _FETCH_PEEK_RE.sub(" ", inner)
    for token in rest.split():
        if token.upper() not in _FETCH_OK_ITEMS:
            raise CommandRefused(f"FETCH item {token!r} is not allowed (it could mark messages as read)")


class GuardedIMAP4(imaplib.IMAP4):
    """imaplib client that enforces the per-mode command allowlist."""

    def __init__(self, host: str, port: int, *, mode: Mode, timeout: float = 30.0) -> None:
        self.mode = mode
        self.selected: str | None = None  # wire name of the selected mailbox
        self.selected_writable = False
        self.selected_uidvalidity: int | None = None  # set by the session after SELECT/EXAMINE
        self.kinds: dict[str, Kind] = {}  # wire name -> kind, filled in after LIST
        self._authorized: dict[tuple[str, int], frozenset[int]] = {}
        self.sent: list[tuple[str, ...]] = []  # command log (LOGIN arguments redacted)
        super().__init__(host, port, timeout=timeout)

    # -- policy --------------------------------------------------------------

    def set_kinds(self, kinds: Mapping[str, Kind]) -> None:
        self.kinds = dict(kinds)

    @contextmanager
    def authorize(self, mailbox_wire: str, uidvalidity: int, uids: Iterable[int]) -> Iterator[None]:
        """Allow write commands for exactly these UIDs of this mailbox generation, inside the block."""
        key = (mailbox_wire, uidvalidity)
        prev = self._authorized.get(key)
        self._authorized[key] = frozenset(uids)
        try:
            yield
        finally:
            if prev is None:
                self._authorized.pop(key, None)
            else:
                self._authorized[key] = prev

    def _kind(self, wire: str) -> Kind | None:
        return self.kinds.get(wire)

    def _check(self, name: str, args: tuple[Any, ...]) -> None:
        allowed = TRIAGE_COMMANDS if self.mode is Mode.TRIAGE else READ_ONLY_COMMANDS
        if name not in allowed:
            raise CommandRefused(f"IMAP command {name} is not allowed in {self.mode.value} mode")
        if name == "LOGIN" and not isinstance(self.sock, ssl.SSLSocket):
            raise CommandRefused("LOGIN before STARTTLS is not allowed")
        if name in ("SELECT", "EXAMINE"):
            if len(args) != 1 or not isinstance(args[0], str):
                raise CommandRefused(f"{name} takes exactly one mailbox name")
            if name == "SELECT" and self._kind(unquote(args[0])) in (None, Kind.DRAFTS, Kind.CONTAINER):
                raise CommandRefused("SELECT (read-write) is only allowed for known, non-Drafts mailboxes")
            return
        if name != "UID":
            return
        sub = str(args[0]).upper() if args else ""
        if sub in READ_UID_SUBCOMMANDS:
            if sub == "FETCH":
                if len(args) != 3:
                    raise CommandRefused("UID FETCH takes a UID set and an item list")
                parse_uidset(str(args[1]))
                check_fetch_items(str(args[2]))
            return
        if sub not in WRITE_UID_SUBCOMMANDS or self.mode is not Mode.TRIAGE:
            raise CommandRefused(f"UID {sub} is not allowed in {self.mode.value} mode")
        self._check_write(sub, args)

    def _check_write(self, sub: str, args: tuple[Any, ...]) -> None:
        if self.selected is None or not self.selected_writable:
            raise CommandRefused(f"UID {sub} needs a mailbox opened read-write with SELECT")
        selected_kind = self._kind(self.selected)
        if selected_kind is None:
            raise CommandRefused(f"UID {sub}: unknown mailbox {self.selected!r} (not in LIST)")
        if len(args) < 2:
            raise CommandRefused(f"UID {sub} needs a UID set")
        uids = parse_uidset(str(args[1]))
        if self.selected_uidvalidity is None:
            raise CommandRefused(f"UID {sub}: UIDVALIDITY of the selected mailbox is unknown")
        authorized = self._authorized.get((self.selected, self.selected_uidvalidity), frozenset())
        if not uids <= authorized:
            stray = sorted(uids - authorized)
            raise CommandRefused(f"UID {sub} touches UIDs {stray} that this tool call was not given")

        if sub == "STORE":
            if len(args) != 4:
                raise CommandRefused("UID STORE takes a UID set, an operation and a flag list")
            op, flags = str(args[2]).upper(), str(args[3])
            if op not in ("+FLAGS.SILENT", "-FLAGS.SILENT"):
                raise CommandRefused(f"UID STORE operation {op} is not allowed")
            if flags not in _STORE_FLAGS:
                raise CommandRefused(f"UID STORE flags {flags} are not allowed")
            if flags == "(\\Deleted)" and selected_kind is not Kind.LABEL:
                raise CommandRefused("\\Deleted may only be set in a Labels/ mailbox (it removes the label)")
        elif sub == "COPY":
            if len(args) != 3:
                raise CommandRefused("UID COPY takes a UID set and a target mailbox")
            target = unquote(str(args[2]))
            if self._kind(target) is not Kind.LABEL:
                raise CommandRefused("UID COPY may only target a Labels/ mailbox (it adds a label)")
        elif sub == "MOVE":
            if len(args) != 3:
                raise CommandRefused("UID MOVE takes a UID set and a target mailbox")
            target = unquote(str(args[2]))
            if target == self.selected:
                raise CommandRefused("UID MOVE into the same mailbox is not allowed")
            if selected_kind not in MOVE_SOURCES:
                raise CommandRefused(f"messages may not be moved out of a {selected_kind.value} mailbox")
            target_kind = self._kind(target)
            if target_kind not in MOVE_TARGETS:
                raise CommandRefused(f"messages may not be moved into {target!r}")
        elif sub == "EXPUNGE":
            if len(args) != 2:
                raise CommandRefused("UID EXPUNGE takes exactly a UID set")
            if selected_kind is not Kind.LABEL:
                raise CommandRefused("UID EXPUNGE is only allowed in a Labels/ mailbox (it removes the label)")

    # -- imaplib hooks -------------------------------------------------------

    def _command(self, name: str, *args: Any) -> bytes:
        try:
            self._check(name, args)
        except CommandRefused:
            self.literal = None
            raise
        if name in ("SELECT", "EXAMINE"):
            self.selected = unquote(str(args[0]))
            self.selected_writable = name == "SELECT"
            self.selected_uidvalidity = None
        self.sent.append((name,) if name == "LOGIN" else (name, *(str(a) for a in args if a is not None)))
        return super()._command(name, *args)  # type: ignore[misc, no-any-return]  # private imaplib API
