"""Read tools, independent of MCP: list folders, search, read one message."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import date
from typing import Any

from pydantic import BaseModel, Field

from .client import MailError, PasswordProvider, Session, imap_date
from .config import Config
from .content import UNTRUSTED_NOTICE, new_nonce, parse_headers, parse_message, truncate, wrap_untrusted
from .imap_text import quote


class MessageRef(BaseModel):
    """Exact reference to one message, as returned by search_messages."""

    folder: str = Field(description="Folder the UID belongs to, exactly as returned by search_messages.")
    uidvalidity: int = Field(ge=1, description="UIDVALIDITY of that folder, as returned by search_messages.")
    uid: int = Field(ge=1, description="IMAP UID of the message in that folder.")


def _ref(folder: str, uidvalidity: int, uid: int) -> dict[str, Any]:
    return {"folder": folder, "uidvalidity": uidvalidity, "uid": uid}


def _flags_state(flags: Iterable[str]) -> dict[str, bool]:
    lowered = {f.lower() for f in flags}
    return {"unread": "\\seen" not in lowered, "flagged": "\\flagged" in lowered}


class Mailer:
    def __init__(
        self,
        cfg: Config,
        pem: str,
        password_provider: PasswordProvider,
        session_factory: Callable[[], Session] | None = None,
    ) -> None:
        self.cfg = cfg
        self._session_factory = session_factory or (lambda: Session(cfg, pem, password_provider))

    def session(self) -> Session:
        return self._session_factory()

    # =====================================================================
    # Read tools
    # =====================================================================

    def list_folders(self) -> dict[str, Any]:
        with self.session() as s:
            out = []
            for f in s.folders():
                entry: dict[str, Any] = {"name": f.name, "kind": f.kind.value}
                if f.selectable:
                    entry.update(s.status(f))
                out.append(entry)
        return {
            "folders": out,
            "notes": (
                "Labels appear as folders under 'Labels/', user folders under 'Folders/'. A message is in exactly "
                "one folder but can carry many labels, so it can show up in several of these lists. "
                "'All Mail' shows every message."
            ),
        }

    def search_messages(
        self,
        folder: str = "INBOX",
        from_: str | None = None,
        to: str | None = None,
        subject: str | None = None,
        text: str | None = None,
        since: date | None = None,
        before: date | None = None,
        unread_only: bool = False,
        limit: int | None = None,
    ) -> dict[str, Any]:
        limit = min(limit or self.cfg.max_results, self.cfg.max_results)
        criteria: list[str] = []
        literal: tuple[str, bytes] | None = None
        for key, value in (("FROM", from_), ("TO", to), ("SUBJECT", subject), ("TEXT", text)):
            if not value:
                continue
            if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
                raise MailError(f"{key.lower()} contains control characters")
            if value.isascii():
                criteria += [key, quote(value)]
            elif literal is None:
                literal = (key, value.encode("utf-8"))
            else:
                raise MailError("only one non-ASCII search term is supported per search")
        if since:
            criteria += ["SINCE", imap_date(since)]
        if before:
            criteria += ["BEFORE", imap_date(before)]
        if unread_only:
            criteria.append("UNSEEN")
        if literal is not None:
            criteria.append(literal[0])  # its value follows as an IMAP literal
        if not criteria:
            criteria = ["ALL"]

        with self.session() as s:
            f = s.folder(folder)
            uidvalidity = s.examine(f)
            uids = s.uid_search(criteria, literal[1] if literal else None)
            newest = sorted(uids, reverse=True)[:limit]
            fetched = {m.uid: m for m in s.fetch_headers(newest)}
        messages = []
        for uid in newest:
            m = fetched.get(uid)
            if m is None:
                continue
            try:
                headers = parse_headers(m.literal or b"")
                untrusted: dict[str, Any] = {k: headers[k] for k in ("from", "to", "subject", "date", "message_id")}
            except Exception as e:  # noqa: BLE001 - one malformed message must not hide the others
                untrusted = {"unreadable": f"the headers could not be parsed ({type(e).__name__})"}
            messages.append(
                {
                    "ref": _ref(f.name, uidvalidity, uid),
                    **_flags_state(m.flags),
                    "size_bytes": m.size,
                    "received": m.internaldate,
                    "untrusted": untrusted,
                }
            )
        return {
            "notice": UNTRUSTED_NOTICE,
            "folder": f.name,
            "uidvalidity": uidvalidity,
            "total_matches": len(uids),
            "returned": len(messages),
            "order": "newest first",
            "messages": messages,
        }

    def read_message(self, ref: MessageRef, max_body_chars: int | None = None) -> dict[str, Any]:
        limit = min(max_body_chars or self.cfg.max_body_chars, self.cfg.max_body_chars)
        with self.session() as s:
            f = s.folder(ref.folder)
            uidvalidity = s.examine(f)
            if uidvalidity != ref.uidvalidity:
                raise MailError(
                    f"UIDVALIDITY of {f.name} is now {uidvalidity}, not {ref.uidvalidity}; search again for fresh refs"
                )
            m = s.fetch_full(ref.uid)
        if m is None or m.literal is None:
            raise MailError(f"no message with UID {ref.uid} in {ref.folder}")
        try:
            parsed = parse_message(m.literal)
        except Exception as e:  # noqa: BLE001 - e.g. RecursionError from absurd MIME nesting
            raise MailError(f"the message could not be parsed ({type(e).__name__})") from None
        body, truncated = truncate(parsed.pop("body"), limit)
        nonce = new_nonce()
        return {
            "notice": UNTRUSTED_NOTICE,
            "ref": _ref(f.name, uidvalidity, ref.uid),
            **_flags_state(m.flags),
            "untrusted": {
                **parsed,
                "body": wrap_untrusted(body, nonce),
                "body_truncated": truncated,
                "body_chars_limit": limit,
            },
            "attachments_note": "Attachment metadata only; this server never returns attachment contents.",
        }
