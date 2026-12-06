"""Tool logic, independent of MCP: read tools and the reversible triage tools."""

from __future__ import annotations

import imaplib
import logging
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import date
from functools import partial
from typing import Any

from pydantic import BaseModel, Field

from .audit import AuditLog
from .bridge import LABELS_PREFIX, MOVE_SOURCES, MOVE_TO_FOLDER_TARGETS, NOT_WRITABLE, Folder, Kind
from .client import MailError, PasswordProvider, Session, imap_date
from .config import WRITE_CAP, Config, Mode
from .content import UNTRUSTED_NOTICE, new_nonce, parse_headers, parse_message, truncate, wrap_untrusted
from .guard import CommandRefused
from .imap_text import quote

log = logging.getLogger(__name__)

# Errors that stop a write call part-way. MailError is a server refusal; the others mean the connection is
# lost or out of sync, so no further command may be sent on it.
ABORT_ERRORS = (MailError, CommandRefused, OSError, imaplib.IMAP4.error)

# One write tool at a time, process-wide: keeps the audit log ordered and avoids two calls racing on
# the same messages.
_WRITE_LOCK = threading.Lock()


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


@dataclass
class _Target:
    """A message a write tool was asked to act on, after verification."""

    ref: MessageRef
    message_id: str
    gluon_id: str
    subject: str
    flags: tuple[str, ...]


class Mailer:
    def __init__(
        self,
        cfg: Config,
        pem: str,
        password_provider: PasswordProvider,
        audit: AuditLog | None = None,
        session_factory: Callable[[], Session] | None = None,
    ) -> None:
        self.cfg = cfg
        self.audit = audit or AuditLog()
        self._write_lock = _WRITE_LOCK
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
            uidvalidity = s.open(f, writable=False)
            uids = s.uid_search(criteria, literal[1] if literal else None)
            newest = sorted(uids, reverse=True)[:limit]
            fetched = {m.uid: m for m in s.fetch_headers(newest)}
        messages = []
        for uid in newest:
            m = fetched.get(uid)
            if m is None:
                continue
            headers = parse_headers(m.literal or b"")
            messages.append(
                {
                    "ref": _ref(f.name, uidvalidity, uid),
                    **_flags_state(m.flags),
                    "size_bytes": m.size,
                    "received": m.internaldate,
                    "untrusted": {k: headers[k] for k in ("from", "to", "subject", "date", "message_id")},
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
            uidvalidity = s.open(f, writable=False)
            if uidvalidity != ref.uidvalidity:
                raise MailError(
                    f"UIDVALIDITY of {f.name} is now {uidvalidity}, not {ref.uidvalidity}; search again for fresh refs"
                )
            m = s.fetch_full(ref.uid)
        if m is None or m.literal is None:
            raise MailError(f"no message with UID {ref.uid} in {ref.folder}")
        parsed = parse_message(m.literal)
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

    # =====================================================================
    # Triage tools (registered only in triage mode)
    # =====================================================================
    #
    # Every write tool: explicit refs only, at most WRITE_CAP per call, UIDVALIDITY checked, the guard
    # authorizes exactly one UID at a time, every change is verified, audited and comes with an undo.
    #
    # Failure rules: a server refusal (MailError) is a clean "failed" and the batch goes on. Anything else
    # after the first write (connection lost, timeout, protocol error) stops all further commands on the
    # session; the in-flight message is reported "unverified" with recovery guidance, messages already
    # moved/copied are reported from their COPYUID, and the rest are "not attempted".

    def _require_triage(self, refs: list[MessageRef]) -> None:
        if self.cfg.mode is not Mode.TRIAGE:
            raise MailError("write tools need triage mode, set in the local config by the user")
        if not 1 <= len(refs) <= WRITE_CAP:
            raise MailError(f"pass between 1 and {WRITE_CAP} message refs per call")
        try:
            self.audit.check_writable()
        except OSError as e:
            raise MailError(f"the audit log is not writable ({e}); nothing was changed") from None

    def _batch(
        self, tool: str, refs: list[MessageRef], body: Callable[[Session, _Batch], None], how_to_undo: str
    ) -> dict[str, Any]:
        self._require_triage(refs)
        b = _Batch()
        with self._write_lock:
            try:
                with self.session() as s:
                    body(s, b)
            except ABORT_ERRORS as e:
                if not b.wrote:
                    raise  # nothing was changed: report the error as is
                err = _err(e)
                log.warning("%s stopped after a write: %s", tool, err)
                if b.inflight is not None:
                    b.results.append(b.inflight(err))
                b.results += [finish(err) for finish in b.awaiting.values()]
                handled = {(_fkey(r["ref"]["folder"]), r["ref"]["uidvalidity"], r["ref"]["uid"]) for r in b.results}
                for r in refs:
                    if (_fkey(r.folder), r.uidvalidity, r.uid) not in handled:
                        handled.add((_fkey(r.folder), r.uidvalidity, r.uid))
                        b.results.append(
                            {"ref": r.model_dump(), "outcome": "not attempted", "reason": f"the call stopped: {err}"}
                        )
        return self._summary(tool, b.results, how_to_undo)

    def _verify(
        self, s: Session, folder: Folder, refs: list[MessageRef]
    ) -> tuple[int, dict[int, _Target], list[dict[str, Any]]]:
        """SELECT ``folder`` and check the refs: UIDVALIDITY matches and the UIDs exist."""
        uidvalidity = s.open(folder, writable=True)
        errors: list[dict[str, Any]] = []
        valid: list[MessageRef] = []
        for r in refs:
            if r.uidvalidity != uidvalidity:
                errors.append(
                    _skip(r, f"UIDVALIDITY of {folder.name} is {uidvalidity}, not {r.uidvalidity}; search again")
                )
            else:
                valid.append(r)
        found: dict[int, _Target] = {}
        wanted = {r.uid for r in valid}
        for m in s.fetch_headers(sorted(wanted)):
            if m.uid not in wanted:  # never act on a UID the caller didn't pass
                continue
            h = parse_headers(m.literal or b"")
            ref = MessageRef(folder=folder.name, uidvalidity=uidvalidity, uid=m.uid)
            found[m.uid] = _Target(
                ref=ref, message_id=h["message_id"], gluon_id=h["gluon_id"], subject=h["subject"], flags=m.flags
            )
        errors += [_skip(r, "no such UID in that folder") for r in valid if r.uid not in found]
        return uidvalidity, found, errors

    @staticmethod
    def _group(refs: list[MessageRef]) -> dict[str, list[MessageRef]]:
        groups: dict[str, list[MessageRef]] = {}
        seen: set[tuple[str, int, int]] = set()
        for r in refs:
            if (_fkey(r.folder), r.uidvalidity, r.uid) not in seen:
                seen.add((_fkey(r.folder), r.uidvalidity, r.uid))
                groups.setdefault(r.folder, []).append(r)
        return groups

    def _resolve(
        self, s: Session, refs: list[MessageRef]
    ) -> tuple[list[tuple[Folder, list[MessageRef]]], list[dict[str, Any]]]:
        """Resolve every ref's folder before anything changes; unknown folders are skipped, not fatal."""
        groups: list[tuple[Folder, list[MessageRef]]] = []
        skipped: list[dict[str, Any]] = []
        for name, group in self._group(refs).items():
            try:
                groups.append((s.folder(name), group))
            except MailError as e:
                skipped += [_skip(r, str(e)) for r in group]
        return groups, skipped

    @staticmethod
    def _summary(tool: str, results: list[dict[str, Any]], how_to_undo: str) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for r in results:
            counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
        return {"tool": tool, "counts": counts, "results": results, "how_to_undo": how_to_undo}

    def _record(
        self, tool: str, t: _Target, outcome: str, before: Any, after: Any, undo: Any, **extra: Any
    ) -> dict[str, Any]:
        """Write the audit entry and return the per-message result (kept even if the audit write fails)."""
        audit_error = None
        try:
            self.audit.write(
                {
                    "tool": tool,
                    "folder": t.ref.folder,
                    "uidvalidity": t.ref.uidvalidity,
                    "uid": t.ref.uid,
                    "message_id": t.message_id,
                    "subject": t.subject,
                    "outcome": outcome,
                    "before": before,
                    "after": after,
                    "undo": undo,
                    **extra,
                }
            )
        except OSError as e:
            log.error("audit log write failed: %s", e)
            audit_error = f"could not write the audit log entry: {e}"
        # Message-ID and subject are sender-controlled: they go to the audit log, not into the result.
        return {
            "ref": t.ref.model_dump(),
            "outcome": outcome,
            "before": before,
            "after": after,
            "undo": undo,
            **extra,
            **({"audit_error": audit_error} if audit_error else {}),
        }

    def _inflight(self, tool: str, t: _Target, before: Any, undo: Any, **extra: Any) -> Callable[[str], dict[str, Any]]:
        """Reporter for a message whose write was sent but whose outcome is unknown (connection lost)."""

        def report(err: str) -> dict[str, Any]:
            return self._record(tool, t, "unverified", before, None, undo, error=err, **extra)

        return report

    def _locate(self, s: Session, folder: Folder, gluon_id: str) -> tuple[int, list[int]]:
        """EXAMINE ``folder`` and return (UIDVALIDITY, UIDs of this exact message there)."""
        uidvalidity = s.open(folder, writable=False)
        return uidvalidity, s.find_gluon_id(gluon_id)

    def _locate_after(self, s: Session, folder: Folder, t: _Target) -> tuple[tuple[int, list[int]] | None, str | None]:
        """Look a message up after a write; a refused lookup (MailError) is reported, not raised."""
        try:
            return self._locate(s, folder, t.gluon_id), None
        except MailError as e:
            return None, _err(e)

    # -- flags ------------------------------------------------------------

    def _set_flag(self, tool: str, refs: list[MessageRef], flag: str, add: bool, undo_tool: str) -> dict[str, Any]:
        key = "unread" if flag == "\\Seen" else "flagged"

        def body(s: Session, b: _Batch) -> None:
            groups, b.results = self._resolve(s, refs)
            all_mail = next((f for f in s.folders() if f.kind is Kind.ALL_MAIL), None)
            for folder, group in groups:
                if folder.kind in NOT_WRITABLE:
                    b.results += [_skip(r, f"{folder.name} ({folder.kind.value}) is never written to") for r in group]
                    continue
                uidvalidity, found, errors = self._verify(s, folder, group)
                b.results += errors
                for uid, t in found.items():
                    before = _flags_state(t.flags)
                    if (flag.lower() in {f.lower() for f in t.flags}) == add:
                        b.results.append({"ref": t.ref.model_dump(), "outcome": "unchanged", "state": before})
                        continue
                    # Unstarring from Starred makes the message leave Starred: undo via its All Mail ref.
                    leaves_view = folder.kind is Kind.STARRED and flag == "\\Flagged" and not add
                    undo_ref: dict[str, Any] | None = t.ref.model_dump()
                    if leaves_view:
                        undo_ref = None
                        if all_mail is not None:
                            found_all, _ = self._locate_after(s, all_mail, t)
                            if found_all and found_all[1]:
                                undo_ref = _ref(all_mail.name, found_all[0], found_all[1][0])
                        if s.open(folder, writable=True) != uidvalidity:
                            raise MailError(f"UIDVALIDITY of {folder.name} changed during the call")
                    undo: Any = (
                        {"tool": undo_tool, "refs": [undo_ref]}
                        if undo_ref
                        else f"Call {undo_tool} with a ref to this message from its folder."
                    )
                    b.wrote = True
                    b.inflight = self._inflight(tool, t, before, undo)
                    try:
                        with s.conn.authorize(folder.wire, uidvalidity, {uid}):
                            s.uid_store(uid, "+FLAGS.SILENT" if add else "-FLAGS.SILENT", flag)
                    except MailError as e:
                        b.inflight = None
                        b.results.append(self._record(tool, t, "failed", before, None, None, error=_err(e)))
                        continue
                    verify_error = None
                    try:
                        fetched = s.uid_fetch([uid], "(UID FLAGS)")
                    except MailError as e:
                        fetched, verify_error = [], _err(e)
                    after: dict[str, bool] | None
                    if fetched:
                        after = _flags_state(fetched[0].flags)
                    elif leaves_view and verify_error is None:
                        after = {**before, "flagged": False}  # gone from Starred = no longer starred
                    else:
                        after = None
                    changed = after is not None and after[key] != before[key]
                    extra = {"verify_error": verify_error} if verify_error is not None else {}
                    b.inflight = None
                    b.results.append(
                        self._record(tool, t, "changed" if changed else "unverified", before, after, undo, **extra)
                    )

        return self._batch(tool, refs, body, "Each result's `undo` names the call that reverts it.")

    def mark_read(self, refs: list[MessageRef]) -> dict[str, Any]:
        return self._set_flag("mark_read", refs, "\\Seen", True, "mark_unread")

    def mark_unread(self, refs: list[MessageRef]) -> dict[str, Any]:
        return self._set_flag("mark_unread", refs, "\\Seen", False, "mark_read")

    def flag(self, refs: list[MessageRef]) -> dict[str, Any]:
        return self._set_flag("flag", refs, "\\Flagged", True, "unflag")

    def unflag(self, refs: list[MessageRef]) -> dict[str, Any]:
        return self._set_flag("unflag", refs, "\\Flagged", False, "flag")

    # -- moves ------------------------------------------------------------

    def _move(
        self,
        tool: str,
        refs: list[MessageRef],
        resolve: Callable[[Session], Folder],
        allowed_sources: frozenset[Kind],
    ) -> dict[str, Any]:
        def finish(
            t: _Target,
            source: Folder,
            target: Folder,
            copyuid: tuple[int, int] | None,
            located: tuple[int, list[int]] | None,
            verify_error: str | None,
        ) -> dict[str, Any]:
            target_uv, new_uid = _new_location(copyuid, located)
            after = {"folder": target.name, "uidvalidity": target_uv, "uid": new_uid}
            if new_uid is None or target_uv is None:
                undo: Any = f"Find the message in {target.name} and move it back to {source.name}."
            elif source.kind in MOVE_TO_FOLDER_TARGETS:
                undo = {
                    "tool": "move_to_folder",
                    "refs": [_ref(target.name, target_uv, new_uid)],
                    "target": source.name,
                }
            else:
                undo = f"Move the message from {target.name} back to {source.name} in Proton Mail."
            ok = new_uid is not None and located is not None and verify_error is None
            extra = {"verify_error": verify_error} if verify_error is not None else {}
            return self._record(tool, t, "moved" if ok else "unverified", {"folder": source.name}, after, undo, **extra)

        def body(s: Session, b: _Batch) -> None:
            target = resolve(s)
            groups, b.results = self._resolve(s, refs)
            for source, group in groups:
                if source.wire == target.wire:
                    b.results += [_unchanged(r, f"already in {target.name}") for r in group]
                    continue
                if source.kind not in allowed_sources:
                    reason = (
                        f"{tool} can't take messages from {source.name!r} ({source.kind.value}): moving out of a "
                        "label view, Starred, All Mail, Sent or Drafts would change more than intended. Use a ref "
                        "from the message's real folder (INBOX, Archive, Spam, Trash or Folders/...)."
                    )
                    b.results += [_skip(r, reason) for r in group]
                    continue
                uidvalidity, found, errors = self._verify(s, source, group)
                b.results += errors
                # Never move into a mailbox that already holds the message: gluon would first remove it
                # from the target, which for Trash can mean permanent deletion.
                todo: dict[int, _Target] = {}
                for uid, t in found.items():
                    try:
                        _, hits = self._locate(s, target, t.gluon_id)
                    except MailError as e:
                        b.results.append(_skip(t.ref, str(e)))
                        continue
                    if hits:
                        b.results.append(_unchanged(t.ref, f"already in {target.name}"))
                    else:
                        todo[uid] = t
                if not todo:
                    continue
                if s.open(source, writable=True) != uidvalidity:
                    raise MailError(f"UIDVALIDITY of {source.name} changed during the call; nothing more was moved")
                moved: list[tuple[_Target, tuple[int, int] | None]] = []
                for uid, t in todo.items():
                    b.wrote = True
                    b.inflight = self._inflight(
                        tool,
                        t,
                        {"folder": source.name},
                        f"The move may or may not have happened: look for the message in {target.name} and move it "
                        f"back to {source.name} if needed.",
                    )
                    try:
                        with s.conn.authorize(source.wire, uidvalidity, {uid}):
                            copyuid = s.uid_move(uid, target)
                    except MailError as e:
                        b.inflight = None
                        b.results.append(
                            self._record(tool, t, "failed", {"folder": source.name}, None, None, error=_err(e))
                        )
                        continue
                    b.inflight = None
                    b.awaiting[(t.ref.folder, uid)] = partial(finish, t, source, target, copyuid, None)
                    moved.append((t, copyuid))
                for t, copyuid in moved:
                    located, verify_error = self._locate_after(s, target, t)
                    b.awaiting.pop((t.ref.folder, t.ref.uid))
                    b.results.append(finish(t, source, target, copyuid, located, verify_error))

        return self._batch(tool, refs, body, "Each result's `undo` says how to move the message back.")

    def archive(self, refs: list[MessageRef]) -> dict[str, Any]:
        return self._move("archive", refs, lambda s: s.folder_of_kind(Kind.ARCHIVE), MOVE_SOURCES - {Kind.ARCHIVE})

    def trash(self, refs: list[MessageRef]) -> dict[str, Any]:
        return self._move("trash", refs, lambda s: s.folder_of_kind(Kind.TRASH), MOVE_SOURCES - {Kind.TRASH})

    def move_to_folder(self, refs: list[MessageRef], target: str) -> dict[str, Any]:
        def resolve(s: Session) -> Folder:
            t = s.folder(target)
            if t.kind not in MOVE_TO_FOLDER_TARGETS:
                raise MailError(
                    f"{target!r} is a {t.kind.value} folder; move_to_folder only targets INBOX, Archive or an "
                    "existing Folders/... folder (use trash for Trash, add_label for labels)"
                )
            return t

        return self._move("move_to_folder", refs, resolve, MOVE_SOURCES)

    # -- labels -----------------------------------------------------------

    def add_label(self, refs: list[MessageRef], label: str) -> dict[str, Any]:
        name = label if label.startswith(LABELS_PREFIX) else f"{LABELS_PREFIX}{label}"

        def finish(
            t: _Target,
            lf: Folder,
            copyuid: tuple[int, int] | None,
            located: tuple[int, list[int]] | None,
            verify_error: str | None,
        ) -> dict[str, Any]:
            luv, new_uid = _new_location(copyuid, located)
            label_ref = _ref(lf.name, luv, new_uid) if new_uid is not None and luv is not None else None
            # True: seen in the label folder; False: looked and not there; None: couldn't check.
            has_label = None if located is None else bool(located[1])
            after = {"has_label": has_label, "label_ref": label_ref}
            undo: Any = (
                {"tool": "remove_label", "refs": [label_ref]}
                if label_ref
                else f"Remove label {lf.label_name!r} from the message in Proton Mail if it was added."
            )
            ok = label_ref is not None and located is not None and verify_error is None
            extra: dict[str, Any] = {"label": lf.label_name}
            if verify_error is not None:
                extra["verify_error"] = verify_error
            return self._record(
                "add_label", t, "labelled" if ok else "unverified", {"has_label": False}, after, undo, **extra
            )

        def body(s: Session, b: _Batch) -> None:
            lf = s.folder(name)
            if lf.kind is not Kind.LABEL:
                raise MailError(f"{name!r} is not an existing label")
            groups, b.results = self._resolve(s, refs)
            for source, group in groups:
                if source.wire == lf.wire:
                    b.results += [_unchanged(r, "already has this label") for r in group]
                    continue
                if source.kind in NOT_WRITABLE:
                    b.results += [_skip(r, f"{source.name} ({source.kind.value}) is never written to") for r in group]
                    continue
                uidvalidity, found, errors = self._verify(s, source, group)
                b.results += errors
                todo: dict[int, _Target] = {}
                for uid, t in found.items():
                    try:
                        _, hits = self._locate(s, lf, t.gluon_id)
                    except MailError as e:
                        b.results.append(_skip(t.ref, str(e)))
                        continue
                    if hits:
                        b.results.append(_unchanged(t.ref, "already has this label"))
                    else:
                        todo[uid] = t
                if not todo:
                    continue
                if s.open(source, writable=True) != uidvalidity:
                    raise MailError(f"UIDVALIDITY of {source.name} changed during the call; nothing more was labelled")
                done: list[tuple[_Target, tuple[int, int] | None]] = []
                for uid, t in todo.items():
                    b.wrote = True
                    b.inflight = self._inflight(
                        "add_label",
                        t,
                        {"has_label": False},
                        f"The label may or may not have been added: check {lf.name} and remove it there if needed.",
                        label=lf.label_name,
                    )
                    try:
                        with s.conn.authorize(source.wire, uidvalidity, {uid}):
                            copyuid = s.uid_copy(uid, lf)
                    except MailError as e:
                        b.inflight = None
                        b.results.append(
                            self._record(
                                "add_label",
                                t,
                                "failed",
                                {"has_label": False},
                                None,
                                None,
                                label=lf.label_name,
                                error=_err(e),
                            )
                        )
                        continue
                    b.inflight = None
                    b.awaiting[(t.ref.folder, uid)] = partial(finish, t, lf, copyuid, None)
                    done.append((t, copyuid))
                for t, copyuid in done:
                    located, verify_error = self._locate_after(s, lf, t)
                    b.awaiting.pop((t.ref.folder, t.ref.uid))
                    b.results.append(finish(t, lf, copyuid, located, verify_error))

        return self._batch("add_label", refs, body, "Each result's `undo` names the remove_label call that reverts it.")

    def remove_label(self, refs: list[MessageRef]) -> dict[str, Any]:
        def body(s: Session, b: _Batch) -> None:
            all_mail = next((f for f in s.folders() if f.kind is Kind.ALL_MAIL), None)
            groups, b.results = self._resolve(s, refs)
            for lf, group in groups:
                if lf.kind is not Kind.LABEL:
                    reason = "remove_label takes refs from the label's own Labels/<name> folder"
                    b.results += [_skip(r, reason) for r in group]
                    continue
                uidvalidity, found, errors = self._verify(s, lf, group)
                b.results += errors
                for uid, t in found.items():
                    # Find the message elsewhere first, so the undo can name an exact ref.
                    undo: Any = f"add_label {lf.label_name!r} with a ref to this message from its folder"
                    if all_mail is not None:
                        found_all, _ = self._locate_after(s, all_mail, t)
                        if found_all and found_all[1]:
                            undo = {
                                "tool": "add_label",
                                "refs": [_ref(all_mail.name, found_all[0], found_all[1][0])],
                                "label": lf.label_name,
                            }
                        if s.open(lf, writable=True) != uidvalidity:
                            raise MailError(f"UIDVALIDITY of {lf.name} changed during the call")
                    had_deleted = "\\deleted" in {f.lower() for f in t.flags}
                    b.wrote = True
                    b.inflight = self._inflight(
                        "remove_label",
                        t,
                        {"has_label": True},
                        undo,
                        label=lf.label_name,
                    )
                    # In a Labels/ mailbox Bridge maps EXPUNGE to "remove this label" (never a deletion).
                    # Both commands are scoped to this one UID; \Deleted is reverted if EXPUNGE is refused.
                    try:
                        with s.conn.authorize(lf.wire, uidvalidity, {uid}):
                            s.uid_store(uid, "+FLAGS.SILENT", "\\Deleted")
                            try:
                                s.uid_expunge(uid)
                            except MailError as e:
                                expunge_error = _err(e)
                                if had_deleted:  # \Deleted was already set before this call: leave it
                                    raise
                                try:
                                    s.uid_store(uid, "-FLAGS.SILENT", "\\Deleted")
                                except MailError as e2:
                                    b.inflight = None
                                    b.results.append(
                                        self._record(
                                            "remove_label",
                                            t,
                                            "unverified",
                                            {"has_label": True},
                                            None,
                                            undo,
                                            label=lf.label_name,
                                            error=f"{expunge_error}; and \\Deleted could not be cleared: {_err(e2)}",
                                        )
                                    )
                                    continue
                                raise
                    except MailError as e:
                        b.inflight = None
                        b.results.append(
                            self._record(
                                "remove_label",
                                t,
                                "failed",
                                {"has_label": True},
                                None,
                                None,
                                label=lf.label_name,
                                error=_err(e),
                            )
                        )
                        continue
                    verify_error = None
                    try:
                        still: bool | None = bool(s.uid_fetch([uid], "(UID)"))
                    except MailError as e:
                        still, verify_error = None, _err(e)
                    extra: dict[str, Any] = {"label": lf.label_name}
                    if verify_error is not None:
                        extra["verify_error"] = verify_error
                    b.inflight = None
                    b.results.append(
                        self._record(
                            "remove_label",
                            t,
                            "label removed" if still is False else "unverified",
                            {"has_label": True},
                            {"has_label": still},
                            undo,
                            **extra,
                        )
                    )

        return self._batch("remove_label", refs, body, "Each result's `undo` names the add_label call that reverts it.")


@dataclass
class _Batch:
    """Results of one write call, and what to report if the call has to stop part-way."""

    results: list[dict[str, Any]] = field(default_factory=list)
    wrote: bool = False  # a write command was sent (from here on, errors must not lose results)
    inflight: Callable[[str], dict[str, Any]] | None = None  # reports the message whose write is in progress
    awaiting: dict[tuple[str, int], Callable[[str], dict[str, Any]]] = field(
        default_factory=dict
    )  # written, unverified


def _new_location(
    copyuid: tuple[int, int] | None, located: tuple[int, list[int]] | None
) -> tuple[int | None, int | None]:
    """(UIDVALIDITY, UID) of a message after a move/copy: the verified lookup, else the COPYUID response."""
    if located is not None:
        uv, hits = located
        if copyuid and copyuid[0] == uv and copyuid[1] in hits:
            return uv, copyuid[1]
        return uv, (hits[0] if hits else None)
    if copyuid:
        return copyuid
    return None, None


def _fkey(folder: str) -> str:
    """Folder name as Session.folder resolves it (INBOX is case-insensitive)."""
    return "INBOX" if folder.upper() == "INBOX" else folder


def _err(e: BaseException) -> str:
    return str(e) or type(e).__name__


def _skip(ref: MessageRef, reason: str) -> dict[str, Any]:
    return {"ref": ref.model_dump(), "outcome": "skipped", "reason": reason}


def _unchanged(ref: MessageRef, reason: str) -> dict[str, Any]:
    return {"ref": ref.model_dump(), "outcome": "unchanged", "reason": reason}
