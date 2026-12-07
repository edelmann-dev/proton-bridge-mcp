"""The read-only IMAP command allowlist. Every command this program sends passes through here.

``GuardedIMAP4`` overrides ``imaplib.IMAP4._command``, the single choke point all imaplib commands go
through, and refuses anything outside the allowlist *before* it reaches the socket:

    CAPABILITY, STARTTLS, LOGIN (only after STARTTLS), LIST, EXAMINE, STATUS, NOOP, LOGOUT,
    UID SEARCH, UID FETCH (non-marking items only: BODY.PEEK, FLAGS, UID, RFC822.SIZE,
    INTERNALDATE, ENVELOPE, BODYSTRUCTURE).

Every argument is checked as well: no control characters anywhere (including LOGIN, which Python
3.12/3.13 send unquoted), zero-argument commands take no arguments, LIST/EXAMINE/STATUS/UID SEARCH/
UID FETCH arguments must match the exact shapes this program sends, and an IMAP literal is only
accepted as the search string of UID SEARCH (bytes, size-capped).

Defense in depth on top of ``_command``: ``send()`` refuses data that ``_command`` did not produce,
and every public ``imaplib.IMAP4`` method outside a short list of non-mutating ones is replaced by a
stub that raises (deny by default, so methods added to imaplib in later Python versions, such as
3.14's ``idle``, are refused too).

The write commands of triage mode live in a separate module that subclasses this one; nothing here
knows about them.
"""

from __future__ import annotations

import imaplib
import inspect
import re
import ssl
from collections.abc import Buffer, Mapping
from typing import Any, NoReturn

from .bridge import Kind
from .imap_text import unquote


class CommandRefused(Exception):
    """A command was refused by the allowlist. Nothing was sent to the server."""


READ_ONLY_COMMANDS = frozenset(
    {"CAPABILITY", "STARTTLS", "LOGIN", "LIST", "EXAMINE", "STATUS", "NOOP", "LOGOUT", "UID"}
)
ZERO_ARG_COMMANDS = frozenset({"CAPABILITY", "STARTTLS", "NOOP", "LOGOUT"})
READ_UID_SUBCOMMANDS = frozenset({"SEARCH", "FETCH"})

# Public imaplib.IMAP4 methods that stay callable. They either send only allowlisted commands
# (through ``_command``) or touch no mailbox state at all. Every other public method raises.
ALLOWED_METHODS = frozenset(
    {
        "capability",
        "login",
        "logout",
        "noop",
        "open",  # called by IMAP4.__init__ to connect; overridden below to refuse reconnecting
        "print_log",
        "read",
        "readline",
        "response",
        "send",  # overridden below: only data produced by _command
        "shutdown",
        "starttls",
    }
)

MAX_LITERAL_BYTES = 4096

_UIDSET_RE = re.compile(r"[1-9][0-9]*(,[1-9][0-9]*)*")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_CONTROL_BYTES_RE = re.compile(rb"[\x00-\x1f\x7f]")
# Every pattern below is used with fullmatch().
QUOTED_RE = re.compile(r'"(?:[\x20\x21\x23-\x5b\x5d-\x7e]|\\["\\])*"')  # printable 7-bit ASCII
_ATOM_RE = re.compile(r"[!#$&'+,\-./0-9:;<=>?@A-Z\[\^_`a-z|}~]+")  # atom chars: no ( ) { space CTL % * " \ ]
_DATE_RE = re.compile(r"(?:[1-9]|[0-3][0-9])-(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)-[0-9]{4}")
_HEADER_NAME_RE = re.compile(r"[A-Za-z0-9-]+")
_STATUS_ITEMS_RE = re.compile(
    r"\((?:MESSAGES|UNSEEN|UIDNEXT|UIDVALIDITY|RECENT)(?: (?:MESSAGES|UNSEEN|UIDNEXT|UIDVALIDITY|RECENT))*\)",
    re.IGNORECASE,
)

# FETCH items that never set \Seen. BODY.PEEK sections follow RFC 3501's grammar, nothing looser.
_FIELDS = r"\([A-Za-z0-9-]+(?: [A-Za-z0-9-]+)*\)"
_SECTION_TEXT = rf"(?:HEADER\.FIELDS(?:\.NOT)? {_FIELDS}|HEADER|TEXT)"
_SECTION = rf"(?:{_SECTION_TEXT}|[1-9][0-9]*(?:\.[1-9][0-9]*)*(?:\.(?:{_SECTION_TEXT}|MIME))?)?"
_PEEK = rf"BODY\.PEEK\[{_SECTION}\](?:<[0-9]+(?:\.[1-9][0-9]*)?>)?"
_SIMPLE_ITEM = r"(?:UID|FLAGS|RFC822\.SIZE|INTERNALDATE|ENVELOPE|BODYSTRUCTURE)"
_ITEM = rf"(?:{_SIMPLE_ITEM}|{_PEEK})"
_FETCH_ITEMS_RE = re.compile(rf"\({_ITEM}(?: {_ITEM})*\)", re.IGNORECASE)

# UID SEARCH keys and what follows each: "s" a string, "d" a date, "h" a header name then a string.
_SEARCH_KEYS: dict[str, str] = {
    "ALL": "",
    "UNSEEN": "",
    "SEEN": "",
    "FROM": "s",
    "TO": "s",
    "CC": "s",
    "SUBJECT": "s",
    "TEXT": "s",
    "BODY": "s",
    "HEADER": "hs",
    "SINCE": "d",
    "BEFORE": "d",
    "ON": "d",
}


def parse_uidset(uidset: str) -> set[int]:
    if not _UIDSET_RE.fullmatch(uidset):
        raise CommandRefused(f"UID set {uidset!r} must be an explicit comma-separated list of UIDs")
    return {int(u) for u in uidset.split(",")}


def check_fetch_items(items: str) -> None:
    if not _FETCH_ITEMS_RE.fullmatch(items):
        raise CommandRefused(
            f"FETCH items {items!r} are not allowed: only a parenthesized list of BODY.PEEK[...], UID, FLAGS, "
            "RFC822.SIZE, INTERNALDATE, ENVELOPE and BODYSTRUCTURE (anything else could mark messages as read)"
        )


def check_search(criteria: tuple[str, ...], has_literal: bool) -> None:
    """Check UID SEARCH criteria. With a literal, the last key's string is the literal."""
    toks = list(criteria)
    if toks[:1] == ["CHARSET"]:
        if toks[1:2] != ["UTF-8"]:
            raise CommandRefused("UID SEARCH supports only CHARSET UTF-8")
        toks = toks[2:]
    if not toks:
        raise CommandRefused("UID SEARCH needs at least one search key")
    literal_left = has_literal
    i = 0
    while i < len(toks):
        key = toks[i].upper()
        shape = _SEARCH_KEYS.get(key)
        if shape is None:
            raise CommandRefused(f"UID SEARCH key {toks[i]!r} is not allowed")
        i += 1
        for kind in shape:
            if i == len(toks):
                if kind == "s" and literal_left:  # the literal follows the command line
                    literal_left = False
                    continue
                raise CommandRefused(f"UID SEARCH {key} is missing an argument")
            arg = toks[i]
            ok = (
                (kind == "s" and bool(QUOTED_RE.fullmatch(arg)))
                or (kind == "d" and bool(_DATE_RE.fullmatch(arg)))
                or (kind == "h" and bool(_HEADER_NAME_RE.fullmatch(arg)))
            )
            if not ok:
                raise CommandRefused(f"UID SEARCH {key} has an invalid argument")
            i += 1
    if literal_left:
        raise CommandRefused("UID SEARCH literal must be the last key's string")


def _refused_method(name: str) -> Any:
    def refuse(self: GuardedIMAP4, *args: Any, **kwargs: Any) -> NoReturn:
        raise CommandRefused(f"imaplib method {name}() is not allowed")

    refuse.__name__ = name
    return refuse


class GuardedIMAP4(imaplib.IMAP4):
    """imaplib client that only lets the read-only allowlist through."""

    def __init__(self, host: str, port: int, *, timeout: float = 30.0) -> None:
        # Set before imaplib connects: __init__ already sends CAPABILITY through _command.
        self.selected: str | None = None  # wire name of the open (EXAMINE'd or SELECTed) mailbox
        self.selected_writable = False
        self.selected_uidvalidity: int | None = None  # set by the session after opening a mailbox
        self.kinds: dict[str, Kind] = {}  # wire name -> kind, filled in after LIST
        self.readable: frozenset[str] | None = None  # wire names the config allows (None: all), set after LIST
        self.sent: list[tuple[str, ...]] = []  # command log (LOGIN arguments redacted)
        self._sending = False  # True only while _command is sending a checked command
        super().__init__(host, port, timeout=timeout)

    def set_kinds(self, kinds: Mapping[str, Kind]) -> None:
        self.kinds = dict(kinds)

    def set_readable(self, wires: frozenset[str] | None) -> None:
        """Restrict EXAMINE/STATUS (and, in triage, SELECT and move/copy targets) to these mailboxes."""
        self.readable = wires

    def _require_readable(self, quoted: str, what: str) -> None:
        if self.readable is not None and unquote(quoted) not in self.readable:
            raise CommandRefused(f"{what}: that mailbox is not in readable_folders")

    # -- policy --------------------------------------------------------------

    def _check_args(self, name: str, args: tuple[Any, ...]) -> None:
        """Checks that apply to every command, in every build."""
        if type(name) is not str:
            raise CommandRefused("the command name has an unsupported type")
        for n, arg in enumerate(args, 1):
            # Exact types: imaplib encodes str with bytes(arg, "ascii"), so a str subclass with its own __str__,
            # or non-ASCII lookalikes that pass .upper() and IGNORECASE checks, must never get this far.
            if type(arg) is str:
                if not arg.isascii():
                    raise CommandRefused(f"argument {n} of {name} is not ASCII")
                bad = _CONTROL_RE.search(arg) is not None
            elif type(arg) is bytes and name == "LOGIN":  # newer Pythons quote LOGIN arguments into bytes
                bad = _CONTROL_BYTES_RE.search(arg) is not None
            else:
                raise CommandRefused(f"argument {n} of {name} has an unsupported type")
            if bad:  # never echo the value: it may be the password
                raise CommandRefused(f"argument {n} of {name} contains control characters")
        literal = getattr(self, "literal", None)
        if literal is not None:
            if not (name == "UID" and args and str(args[0]).upper() == "SEARCH"):
                raise CommandRefused(f"{name} may not carry an IMAP literal")
            if type(literal) is not bytes:
                raise CommandRefused("an IMAP literal must be bytes")
            if len(literal) > MAX_LITERAL_BYTES:
                raise CommandRefused(f"search text is longer than {MAX_LITERAL_BYTES} bytes")
            if any(c in literal for c in b"\x00\r\n"):
                raise CommandRefused("search text contains control characters")

    def _check(self, name: str, args: tuple[Any, ...]) -> None:
        if name not in READ_ONLY_COMMANDS:
            raise CommandRefused(f"IMAP command {name} is not allowed")
        if name in ZERO_ARG_COMMANDS:
            if args:
                raise CommandRefused(f"{name} takes no arguments")
            return
        if name == "LOGIN":
            if not isinstance(self.sock, ssl.SSLSocket):
                raise CommandRefused("LOGIN before STARTTLS is not allowed")
            ctx = self.sock.context
            if ctx.verify_mode is not ssl.CERT_REQUIRED or not ctx.check_hostname:
                raise CommandRefused("LOGIN needs a verified TLS connection (the pinned certificate)")
            if len(args) != 2:
                raise CommandRefused("LOGIN takes a user name and a password")
            try:  # Python 3.12/early 3.13 pass str; later versions quote into bytes
                user, password = (a.decode("ascii") if isinstance(a, bytes) else a for a in args)
            except UnicodeDecodeError:
                raise CommandRefused("LOGIN arguments must be ASCII") from None
            if not (_ATOM_RE.fullmatch(user) or QUOTED_RE.fullmatch(user)):
                raise CommandRefused("the Bridge user name must be an IMAP atom or quoted string")
            if not QUOTED_RE.fullmatch(password):  # imaplib always quotes the password
                raise CommandRefused("the LOGIN password must be a quoted string of printable ASCII")
            return
        if name == "LIST":
            if args != ('""', '"*"'):
                raise CommandRefused('LIST is only allowed as LIST "" "*"')
            return
        if name == "EXAMINE":
            if len(args) != 1 or not isinstance(args[0], str) or not QUOTED_RE.fullmatch(args[0]):
                raise CommandRefused("EXAMINE takes exactly one quoted mailbox name")
            self._require_readable(args[0], "EXAMINE")
            return
        if name == "STATUS":
            if (
                len(args) != 2
                or not isinstance(args[0], str)
                or not QUOTED_RE.fullmatch(args[0])
                or not _STATUS_ITEMS_RE.fullmatch(str(args[1]))
            ):
                raise CommandRefused("STATUS takes a quoted mailbox name and a list of counters")
            self._require_readable(args[0], "STATUS")
            return
        # UID
        sub = str(args[0]).upper() if args else ""
        if sub == "FETCH":
            if len(args) != 3:
                raise CommandRefused("UID FETCH takes a UID set and an item list")
            parse_uidset(str(args[1]))
            check_fetch_items(str(args[2]))
            return
        if sub == "SEARCH":
            check_search(tuple(str(a) for a in args[1:]), getattr(self, "literal", None) is not None)
            return
        raise CommandRefused(f"UID {sub} is not allowed")

    def _note(self, name: str, args: tuple[Any, ...]) -> None:
        """Track the open mailbox after a command passed the checks."""
        if name == "EXAMINE":
            self.selected = unquote(str(args[0]))
            self.selected_writable = False
            self.selected_uidvalidity = None

    # -- imaplib hooks -------------------------------------------------------

    def _command(self, name: str, *args: Any) -> bytes:
        try:
            self._check_args(name, args)
            self._check(name, args)
        except CommandRefused:
            self.literal = None
            raise
        self._note(name, args)
        self.sent.append((name,) if name == "LOGIN" else (name, *(str(a) for a in args)))
        self._sending = True
        try:
            return super()._command(name, *args)  # type: ignore[misc, no-any-return]  # private imaplib API
        finally:
            self._sending = False

    def open(self, host: str = "", port: int = 143, timeout: float | None = None) -> None:
        if getattr(self, "sock", None) is not None:
            raise CommandRefused("reconnecting an open session is not allowed")
        super().open(host, port, timeout)

    def send(self, data: Buffer) -> None:
        if not self._sending:
            raise CommandRefused("sending raw data is not allowed; only checked commands are sent")
        super().send(data)


def _public_methods() -> set[str]:
    return {
        n
        for n, v in inspect.getmembers(imaplib.IMAP4)
        if not n.startswith("_") and callable(v) and not inspect.isclass(v)
    }


# Deny by default: every public imaplib method not explicitly allowed raises before sending anything.
for _name in sorted(_public_methods() - ALLOWED_METHODS):
    setattr(GuardedIMAP4, _name, _refused_method(_name))
