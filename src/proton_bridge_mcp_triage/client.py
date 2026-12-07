"""The write-capable session of triage mode: SELECT plus the guarded UID write primitives."""

from __future__ import annotations

import re
from typing import Any

from proton_bridge_mcp.bridge import Folder
from proton_bridge_mcp.client import MailError, PasswordProvider, Session
from proton_bridge_mcp.config import Config
from proton_bridge_mcp.imap_text import quote

from .guard import TriageIMAP4
from .settings import Mode, mode_of

GLUON_ID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_COPYUID_RE = re.compile(r"COPYUID (\d+) (\d+) (\d+)")


class WriteSession(Session):
    """A session whose guard also allows triage's narrowly scoped writes (the guard checks every one)."""

    guard_class = TriageIMAP4

    def __init__(self, cfg: Config, pem: str, password_provider: PasswordProvider, *, timeout: float = 30.0) -> None:
        if mode_of(cfg) is not Mode.TRIAGE:
            raise MailError("write sessions need triage mode, set in the local config by the user")
        super().__init__(cfg, pem, password_provider, timeout=timeout)

    @property
    def conn(self) -> TriageIMAP4:
        imap = super().conn
        assert isinstance(imap, TriageIMAP4)
        return imap

    def open(self, folder: Folder, *, writable: bool) -> int:
        """SELECT (writable) or EXAMINE a folder and return its UIDVALIDITY."""
        if not writable:
            return self.examine(folder)
        imap = self.conn
        imap.untagged_responses = {}
        imap.is_readonly = False
        typ, data = imap._simple_command("SELECT", quote(folder.wire))
        return self._opened(folder, typ, data, "SELECT")

    def find_gluon_id(self, gluon_id: str) -> list[int]:
        """UIDs in the open folder holding the message with this Bridge-internal ID.

        Bridge (gluon) stamps every message with ``X-Pm-Gluon-Id``, its internal message ID, overwriting
        any value a sender supplied. It is the same ID gluon uses to decide whether a mailbox already
        holds a message, so it is the exact identity to check before a move or copy.
        """
        if not GLUON_ID_RE.fullmatch(gluon_id):
            raise MailError("message has no valid Bridge internal ID; refusing to act on a message I can't track")
        return self.uid_search(["HEADER", "X-Pm-Gluon-Id", quote(gluon_id)])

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
