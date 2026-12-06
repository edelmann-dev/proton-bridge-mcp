"""One short-lived, guarded IMAP session against Bridge, and the primitives tools build on."""

from __future__ import annotations

import imaplib
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date
from types import TracebackType
from typing import Any

from .bridge import Folder, Kind, classify
from .config import Config, Mode, require_loopback
from .guard import GuardedIMAP4
from .imap_text import mutf7_decode, parse_list_response, quote
from .tls import check_peer, pinned_context

log = logging.getLogger(__name__)

PasswordProvider = Callable[[str], str]

MAX_MESSAGE_BYTES = 50 * 1024 * 1024
HEADER_FIELDS = "FROM TO CC SUBJECT DATE MESSAGE-ID X-PM-GLUON-ID"
GLUON_ID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_COPYUID_RE = re.compile(r"COPYUID (\d+) (\d+) (\d+)")


class MailError(Exception):
    """An anticipated failure the caller should see (bad folder, stale UIDVALIDITY, ...)."""


@dataclass(frozen=True)
class FetchedMessage:
    uid: int
    flags: tuple[str, ...]
    size: int | None
    internaldate: str | None
    literal: bytes | None


_MSG_START = re.compile(rb"^\d+ \(")
_UID_RE = re.compile(r"\bUID (\d+)")
_FLAGS_RE = re.compile(r"\bFLAGS \(([^)]*)\)")
_SIZE_RE = re.compile(r"\bRFC822\.SIZE (\d+)")
_IDATE_RE = re.compile(r'\bINTERNALDATE "([^"]+)"')


def parse_fetch(data: list[Any]) -> list[FetchedMessage]:
    """Parse imaplib UID FETCH data (one literal per message at most)."""
    groups: list[tuple[list[bytes], bytes | None]] = []
    for item in data:
        if item is None:
            continue
        if isinstance(item, tuple):
            head, literal = item[0], item[1]
            if _MSG_START.match(head) or not groups:
                groups.append(([head], literal))
            else:
                parts, _ = groups[-1]
                parts.append(head)
                groups[-1] = (parts, literal)
        elif isinstance(item, bytes):
            if _MSG_START.match(item) or not groups:
                groups.append(([item], None))
            else:
                groups[-1][0].append(item)
    result = []
    for meta_parts, literal in groups:
        meta: str = b" ".join(meta_parts).decode("ascii", "replace")
        uid_m = _UID_RE.search(meta)
        if not uid_m:
            continue
        flags_m = _FLAGS_RE.search(meta)
        size_m = _SIZE_RE.search(meta)
        date_m = _IDATE_RE.search(meta)
        result.append(
            FetchedMessage(
                uid=int(uid_m.group(1)),
                flags=tuple(flags_m.group(1).split()) if flags_m else (),
                size=int(size_m.group(1)) if size_m else None,
                internaldate=date_m.group(1) if date_m else None,
                literal=literal,
            )
        )
    return result


def imap_date(d: date) -> str:
    months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    return f"{d.day:02d}-{months[d.month - 1]}-{d.year}"


class Session:
    """A connected, logged-in, guarded IMAP session. Use as a context manager."""

    def __init__(self, cfg: Config, pem: str, password_provider: PasswordProvider, *, timeout: float = 30.0) -> None:
        self.cfg = cfg
        self._pem = pem
        self._password_provider = password_provider
        self._timeout = timeout
        self.imap: GuardedIMAP4 | None = None
        self._sent_log: list[tuple[str, ...]] | None = None  # commands sent (kept after close, for tests)
        self._folders: dict[str, Folder] = {}

    # -- lifecycle -----------------------------------------------------------

    def __enter__(self) -> Session:
        require_loopback(self.cfg.host)
        imap = GuardedIMAP4(self.cfg.host, self.cfg.port, mode=self.cfg.mode, timeout=self._timeout)
        self.imap = imap
        self._sent_log = imap.sent
        try:
            imap.starttls(ssl_context=pinned_context(self._pem))
            check_peer(imap.sock, self.cfg.cert_fingerprint)  # type: ignore[arg-type]
            imap.login(self.cfg.username, self._password_provider(self.cfg.username))
            self._load_folders()
        except BaseException as e:
            self._shutdown(clean=not isinstance(e, (OSError, imaplib.IMAP4.error)))
            raise
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        # After a transport or protocol failure the stream may be out of sync: just close it.
        self._shutdown(clean=not isinstance(exc, (OSError, imaplib.IMAP4.error)))

    def _shutdown(self, clean: bool = True) -> None:
        imap, self.imap = self.imap, None
        if imap is None:
            return
        try:
            if clean and imap.state in ("AUTH", "SELECTED"):
                imap.logout()  # LOGOUT never expunges (CLOSE would; we never send it)
            else:
                imap.shutdown()
        except Exception:  # noqa: BLE001 - best effort on the way out
            try:
                imap.shutdown()
            except Exception:  # noqa: BLE001, S110 - already failing; nothing more to do
                pass

    @property
    def conn(self) -> GuardedIMAP4:
        if self.imap is None:
            raise MailError("not connected")
        return self.imap

    def _ok(self, typ: str, data: Any, what: str) -> Any:
        if typ != "OK":
            detail = data[0].decode("utf-8", "replace") if data and isinstance(data[0], bytes) else data
            raise MailError(f"{what} failed: {detail}")
        return data

    # -- folders -------------------------------------------------------------

    def _load_folders(self) -> None:
        typ, data = self.conn._simple_command("LIST", '""', '"*"')
        typ, data = self.conn._untagged_response(typ, data, "LIST")
        self._ok(typ, data, "LIST")
        folders: dict[str, Folder] = {}
        for attrs, wire in parse_list_response(data):
            name = mutf7_decode(wire)
            kind = classify(name, attrs)
            folders[name] = Folder(
                name=name, wire=wire, kind=kind, selectable=kind is not Kind.CONTAINER, attributes=attrs
            )
        self._folders = folders
        self.conn.set_kinds({f.wire: f.kind for f in folders.values()})

    def folders(self) -> list[Folder]:
        return list(self._folders.values())

    def folder(self, name: str) -> Folder:
        f = self._folders.get(name)
        if f is None and name.upper() == "INBOX":
            f = next((x for x in self._folders.values() if x.kind is Kind.INBOX), None)
        if f is None:
            raise MailError(f"folder {name!r} does not exist (use list_folders to see the exact names)")
        if not f.selectable:
            raise MailError(f"{name!r} is a container, not a folder you can open")
        return f

    def folder_of_kind(self, kind: Kind) -> Folder:
        for f in self._folders.values():
            if f.kind is kind:
                return f
        raise MailError(f"Bridge shows no {kind.value} folder")

    def status(self, folder: Folder) -> dict[str, int]:
        typ, data = self.conn._simple_command("STATUS", quote(folder.wire), "(MESSAGES UNSEEN)")
        typ, data = self.conn._untagged_response(typ, data, "STATUS")
        self._ok(typ, data, f"STATUS {folder.name}")
        text = b" ".join(d for d in data if isinstance(d, bytes)).decode("ascii", "replace")
        items = re.search(r"\(([^()]*)\)\s*$", text)  # the status list is the trailing parenthesis
        text = items.group(1) if items else ""
        out: dict[str, int] = {}
        for key in ("MESSAGES", "UNSEEN"):
            m = re.search(rf"\b{key} (\d+)", text)
            if m:
                out[key.lower()] = int(m.group(1))
        return out

    def open(self, folder: Folder, *, writable: bool) -> int:
        """SELECT (writable) or EXAMINE a folder and return its UIDVALIDITY."""
        if writable and self.cfg.mode is not Mode.TRIAGE:
            raise MailError("write access needs triage mode")
        imap = self.conn
        imap.untagged_responses = {}
        imap.is_readonly = not writable
        name = "SELECT" if writable else "EXAMINE"
        typ, data = imap._simple_command(name, quote(folder.wire))
        if typ != "OK":
            imap.state = "AUTH"
            imap.selected = None
            self._ok(typ, data, f"{name} {folder.name}")
        imap.state = "SELECTED"
        uv = imap.untagged_responses.get("UIDVALIDITY", [b"0"])[-1]
        try:
            uidvalidity = int(uv) if isinstance(uv, (bytes, str)) else 0
        except (TypeError, ValueError):
            uidvalidity = 0
        if uidvalidity <= 0:
            raise MailError(f"{folder.name}: server sent no usable UIDVALIDITY")
        imap.selected_uidvalidity = uidvalidity
        return uidvalidity

    # -- reading -------------------------------------------------------------

    def uid_search(self, criteria: list[str], literal: bytes | None = None) -> list[int]:
        imap = self.conn
        args = list(criteria)
        if literal is not None:
            args = ["CHARSET", "UTF-8", *args]
            imap.literal = literal  # type: ignore[assignment]  # imaplib sends bytes literals
        typ, data = imap._simple_command("UID", "SEARCH", *args)
        typ, data = imap._untagged_response(typ, data, "SEARCH")
        self._ok(typ, data, "SEARCH")
        uids: list[int] = []
        for chunk in data:
            if isinstance(chunk, bytes):
                uids.extend(int(x) for x in chunk.split())
        return sorted(set(uids))

    def uid_fetch(self, uids: list[int], items: str) -> list[FetchedMessage]:
        if not uids:
            return []
        imap = self.conn
        imap.untagged_responses.pop("FETCH", None)  # drop unsolicited/stale FETCH responses
        typ, data = imap._simple_command("UID", "FETCH", ",".join(str(u) for u in uids), items)
        typ, data = imap._untagged_response(typ, data, "FETCH")
        self._ok(typ, data, "FETCH")
        # Keep only the UIDs asked for (a server may add unsolicited FETCH responses), one per UID,
        # keeping a literal-bearing entry, otherwise the latest one (the command's own response).
        wanted = set(uids)
        best: dict[int, FetchedMessage] = {}
        for m in parse_fetch(data):
            if m.uid in wanted and (m.uid not in best or best[m.uid].literal is None):
                best[m.uid] = m
        return [best[u] for u in uids if u in best]

    def fetch_headers(self, uids: list[int]) -> list[FetchedMessage]:
        return self.uid_fetch(uids, f"(UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[HEADER.FIELDS ({HEADER_FIELDS})])")

    def fetch_full(self, uid: int) -> FetchedMessage | None:
        meta = self.uid_fetch([uid], "(UID FLAGS RFC822.SIZE)")
        if not meta:
            return None
        if meta[0].size is not None and meta[0].size > MAX_MESSAGE_BYTES:
            raise MailError(f"message is {meta[0].size} bytes; larger than the {MAX_MESSAGE_BYTES} byte limit")
        full = self.uid_fetch([uid], "(UID FLAGS BODY.PEEK[])")
        return full[0] if full else None

    def find_gluon_id(self, gluon_id: str) -> list[int]:
        """UIDs in the open folder holding the message with this Bridge-internal ID.

        Bridge (gluon) stamps every message with ``X-Pm-Gluon-Id``, its internal message ID, overwriting
        any value a sender supplied. It is the same ID gluon uses to decide whether a mailbox already
        holds a message, so it is the exact identity to check before a move or copy.
        """
        if not GLUON_ID_RE.match(gluon_id):
            raise MailError("message has no valid Bridge internal ID; refusing to act on a message I can't track")
        return self.uid_search(["HEADER", "X-Pm-Gluon-Id", quote(gluon_id)])

    # -- writing (triage only; the guard checks every one) --------------------

    def uid_store(self, uid: int, op: str, flag: str) -> None:
        typ, data = self.conn._simple_command("UID", "STORE", str(uid), op, f"({flag})")
        self._ok(typ, data, f"STORE {op} {flag}")

    def _copyuid(self, data: Any) -> tuple[int, int] | None:
        """(target UIDVALIDITY, new UID) from a COPYUID response code, if the server sent one."""
        texts = [d.decode("ascii", "replace") for d in (data or []) if isinstance(d, bytes)]
        texts += [
            d.decode("ascii", "replace")
            for d in self.conn.untagged_responses.pop("COPYUID", [])
            if isinstance(d, bytes)
        ]
        for text in texts:
            m = _COPYUID_RE.search(text if text.startswith("COPYUID") or "COPYUID" in text else f"COPYUID {text}")
            if m:
                return int(m.group(1)), int(m.group(3))
        return None

    def uid_copy(self, uid: int, target: Folder) -> tuple[int, int] | None:
        self.conn.untagged_responses.pop("COPYUID", None)
        typ, data = self.conn._simple_command("UID", "COPY", str(uid), quote(target.wire))
        self._ok(typ, data, f"COPY to {target.name}")
        return self._copyuid(data)

    def uid_move(self, uid: int, target: Folder) -> tuple[int, int] | None:
        self.conn.untagged_responses.pop("COPYUID", None)
        typ, data = self.conn._simple_command("UID", "MOVE", str(uid), quote(target.wire))
        self._ok(typ, data, f"MOVE to {target.name}")
        return self._copyuid(data)

    def uid_expunge(self, uid: int) -> None:
        typ, data = self.conn._simple_command("UID", "EXPUNGE", str(uid))
        self._ok(typ, data, "UID EXPUNGE")
