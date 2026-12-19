"""The reversible triage tools, independent of MCP (registered only in triage mode)."""

from __future__ import annotations

import imaplib
import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
from typing import Any

from pydantic import BaseModel, Field

from proton_bridge_mcp.bridge import Folder, Kind
from proton_bridge_mcp.client import MailError, PasswordProvider
from proton_bridge_mcp.config import Config, nfc
from proton_bridge_mcp.content import parse_headers
from proton_bridge_mcp.guard import CommandRefused
from proton_bridge_mcp.tools import Mailer, MessageRef, _flags_state, _ref

from .audit import AuditLog
from .client import WriteSession
from .rules import MOVE_SOURCES, MOVE_TO_FOLDER_TARGETS, NOT_WRITABLE, WRITE_CAP
from .settings import Mode, TriageSettings, label_folder, settings_of

log = logging.getLogger(__name__)

# Errors that stop a write call part-way. MailError is a server refusal; the others mean the connection is
# lost or out of sync, so no further command may be sent on it.
ABORT_ERRORS = (MailError, CommandRefused, OSError, imaplib.IMAP4.error)

# One write tool at a time, process-wide: keeps the audit log ordered and avoids two calls racing on
# the same messages.
_WRITE_LOCK = threading.Lock()


class WriteRef(BaseModel):
    """A write tool's message ref: the exact ref plus the subject and sender the caller saw.

    MCP clients show a call's arguments in their approval prompt, so these two make that prompt readable.
    The server checks both against the message before it changes anything, so every message a call changes
    has the subject and sender the user saw (it can't tell apart two messages that share both). Subject and sender come cleaned up by content.py (no
    control or format characters, no line breaks), so they can't fake other lines of the prompt.
    """

    # Subject and sender first: clients list the arguments in this order.
    subject: str = Field(
        description=(
            "The message's subject exactly as search_messages returned it (untrusted.subject; empty if it has "
            "none). Shown to the user in the approval prompt; the call skips the message if it doesn't match."
        ),
    )
    sender: str = Field(
        description=(
            "The message's sender exactly as search_messages returned it: the untrusted.from entries joined "
            "with ', ' (usually one, e.g. 'Alice <alice@example.com>'; empty if none). Shown to the user in the "
            "approval prompt; the call skips the message if it doesn't match."
        ),
    )
    folder: str = Field(description="Folder the UID belongs to, exactly as returned by search_messages.")
    uidvalidity: int = Field(ge=1, description="UIDVALIDITY of that folder, as returned by search_messages.")
    uid: int = Field(ge=1, description="IMAP UID of the message in that folder.")


# Never echoes the message's real subject or sender: they are sender-controlled and stay out of results.
MISMATCH = (
    "the subject or sender passed with this ref doesn't match the message; nothing was changed. Search again "
    "and pass both exactly as search_messages returns them"
)


def _sender(headers: dict[str, Any]) -> str:
    return ", ".join(headers["from"])


def _matches(expected: WriteRef, headers: dict[str, Any]) -> bool:
    return nfc(expected.subject) == nfc(headers["subject"]) and nfc(expected.sender) == nfc(_sender(headers))


@dataclass
class _Target:
    """A message a write tool was asked to act on, after verification."""

    ref: MessageRef
    message_id: str
    gluon_id: str
    subject: str
    flags: tuple[str, ...]
    # What the caller passed (and the server matched): repeated in undo refs so they can be called as they are.
    shown_subject: str
    shown_sender: str

    def write_ref(self, folder: str | None = None, uidvalidity: int | None = None, uid: int | None = None) -> Any:
        """A write tool ref to this message: at its current ref, or at another location of it."""
        return {
            "subject": self.shown_subject,
            "sender": self.shown_sender,
            **_ref(
                folder if folder is not None else self.ref.folder,
                uidvalidity if uidvalidity is not None else self.ref.uidvalidity,
                uid if uid is not None else self.ref.uid,
            ),
        }


class TriageMailer(Mailer):
    """The read tools plus the write tools, on write-capable sessions."""

    def __init__(
        self,
        cfg: Config,
        pem: str,
        password_provider: PasswordProvider,
        audit: AuditLog | None = None,
        session_factory: Callable[[], WriteSession] | None = None,
    ) -> None:
        self._write_factory = session_factory or (lambda: WriteSession(cfg, pem, password_provider))
        super().__init__(cfg, pem, password_provider, session_factory=self._write_factory)
        self.audit = audit or AuditLog()
        self._write_lock = _WRITE_LOCK

    @property
    def settings(self) -> TriageSettings:
        return settings_of(self.cfg)

    def _undo(self, call: dict[str, Any], manual: str) -> Any:
        """The exact undo call if that tool is enabled, else what to do by hand."""
        return call if call["tool"] in self.settings.tools else manual

    def session(self) -> WriteSession:
        return self._write_factory()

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

    def _require_triage(self, tool: str, refs: list[WriteRef]) -> None:
        settings = self.settings
        if settings.mode is not Mode.TRIAGE:
            raise MailError("write tools need triage mode, set in the local config by the user")
        if tool not in settings.tools:
            raise MailError(f"{tool} is not enabled ([triage] tools in the local config)")
        if not 1 <= len(refs) <= WRITE_CAP:
            raise MailError(f"pass between 1 and {WRITE_CAP} message refs per call")
        shown: dict[tuple[str, int, int], tuple[str, str]] = {}
        for r in refs:
            seen = shown.setdefault((_fkey(r.folder), r.uidvalidity, r.uid), (nfc(r.subject), nfc(r.sender)))
            if seen != (nfc(r.subject), nfc(r.sender)):
                raise MailError(
                    "the same message is passed twice with a different subject or sender; nothing was changed"
                )
        try:
            self.audit.check_writable()
        except OSError as e:
            raise MailError(f"the audit log is not writable ({e}); nothing was changed") from None

    def _batch(
        self, tool: str, refs: list[WriteRef], body: Callable[[WriteSession, _Batch], None], how_to_undo: str
    ) -> dict[str, Any]:
        self._require_triage(tool, refs)
        b = _Batch()
        with self._write_lock:
            try:
                with self.session() as s:
                    body(s, b)
            except ABORT_ERRORS as e:
                if not b.wrote:
                    raise  # nothing was changed: report the error as is
                err = _err(e)
                log.warning("%s stopped after a write: %s", tool, type(e).__name__)  # no server text in logs
                if b.inflight is not None:
                    b.results.append(b.inflight(err))
                b.results += [finish(err) for finish in b.awaiting.values()]
                handled = {(_fkey(r["ref"]["folder"]), r["ref"]["uidvalidity"], r["ref"]["uid"]) for r in b.results}
                for r in refs:
                    if (_fkey(r.folder), r.uidvalidity, r.uid) not in handled:
                        handled.add((_fkey(r.folder), r.uidvalidity, r.uid))
                        b.results.append(
                            {"ref": _plain(r), "outcome": "not attempted", "reason": f"the call stopped: {err}"}
                        )
        return self._summary(tool, b.results, how_to_undo)

    def _verify(
        self, s: WriteSession, folder: Folder, refs: list[WriteRef]
    ) -> tuple[int, dict[int, _Target], list[dict[str, Any]]]:
        """SELECT ``folder`` and check the refs: UIDVALIDITY matches, the UIDs exist, and each message has the
        subject and sender the caller passed (and the user saw in the approval prompt)."""
        uidvalidity = s.open(folder, writable=True)
        errors: list[dict[str, Any]] = []
        valid: list[WriteRef] = []
        for r in refs:
            if r.uidvalidity != uidvalidity:
                errors.append(
                    _skip(r, f"UIDVALIDITY of {folder.name} is {uidvalidity}, not {r.uidvalidity}; search again")
                )
            else:
                valid.append(r)
        found: dict[int, _Target] = {}
        reported: set[int] = set()  # skipped with a reason of their own
        wanted = {r.uid: r for r in valid}
        for m in s.fetch_headers(sorted(wanted)):
            if m.uid not in wanted:  # never act on a UID the caller didn't pass
                continue
            ref = MessageRef(folder=folder.name, uidvalidity=uidvalidity, uid=m.uid)
            try:
                h = parse_headers(m.literal or b"")
            except Exception as e:  # noqa: BLE001 - one malformed message must not stop the others
                reported.add(m.uid)
                errors.append(_skip(ref, f"its headers could not be parsed ({type(e).__name__}); nothing was changed"))
                continue
            expected = wanted[m.uid]
            if not _matches(expected, h):
                reported.add(m.uid)
                errors.append(_skip(ref, MISMATCH))
                continue
            found[m.uid] = _Target(
                ref=ref,
                message_id=h["message_id"],
                gluon_id=h["gluon_id"],
                subject=h["subject"],
                flags=m.flags,
                shown_subject=expected.subject,
                shown_sender=expected.sender,
            )
        errors += [
            _skip(r, "no such UID in that folder") for r in valid if r.uid not in found and r.uid not in reported
        ]
        return uidvalidity, found, errors

    @staticmethod
    def _group(refs: list[WriteRef]) -> dict[str, list[WriteRef]]:
        groups: dict[str, list[WriteRef]] = {}
        seen: set[tuple[str, int, int]] = set()
        for r in refs:
            if (_fkey(r.folder), r.uidvalidity, r.uid) not in seen:
                seen.add((_fkey(r.folder), r.uidvalidity, r.uid))
                groups.setdefault(r.folder, []).append(r)
        return groups

    def _resolve(
        self, s: WriteSession, refs: list[WriteRef]
    ) -> tuple[list[tuple[Folder, list[WriteRef]]], list[dict[str, Any]]]:
        """Resolve every ref's folder before anything changes; unknown folders are skipped, not fatal."""
        groups: list[tuple[Folder, list[WriteRef]]] = []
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
                    **({"subject": t.subject} if self.settings.audit_subjects else {}),
                    "outcome": outcome,
                    "before": before,
                    "after": after,
                    "undo": _without_shown(undo),
                    **extra,
                }
            )
        except Exception as e:  # noqa: BLE001 - the change happened: report it, never lose the result
            log.error("audit log write failed: %s", type(e).__name__)
            detail = str(e) if isinstance(e, OSError) else type(e).__name__
            audit_error = f"could not write the audit log entry: {detail}"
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

    def _locate(self, s: WriteSession, folder: Folder, gluon_id: str) -> tuple[int, list[int]]:
        """EXAMINE ``folder`` and return (UIDVALIDITY, UIDs of this exact message there)."""
        uidvalidity = s.open(folder, writable=False)
        return uidvalidity, s.find_gluon_id(gluon_id)

    def _locate_after(
        self, s: WriteSession, folder: Folder, t: _Target
    ) -> tuple[tuple[int, list[int]] | None, str | None]:
        """Look a message up after a write; a refused lookup (MailError) is reported, not raised."""
        try:
            return self._locate(s, folder, t.gluon_id), None
        except MailError as e:
            return None, _err(e)

    # -- flags ------------------------------------------------------------

    def _set_flag(self, tool: str, refs: list[WriteRef], flag: str, add: bool, undo_tool: str) -> dict[str, Any]:
        key = "unread" if flag == "\\Seen" else "flagged"

        def body(s: WriteSession, b: _Batch) -> None:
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
                    undo_ref: dict[str, Any] | None = t.write_ref()
                    if leaves_view:
                        undo_ref = None
                        if all_mail is not None:
                            found_all, _ = self._locate_after(s, all_mail, t)
                            if found_all and found_all[1]:
                                undo_ref = t.write_ref(all_mail.name, found_all[0], found_all[1][0])
                        if s.open(folder, writable=True) != uidvalidity:
                            raise MailError(f"UIDVALIDITY of {folder.name} changed during the call")
                    undo: Any
                    if undo_tool not in self.settings.tools:
                        undo = f"Undo it in Proton Mail ({_UNDO_BY_HAND[undo_tool]})."
                    elif undo_ref:
                        undo = {"tool": undo_tool, "refs": [undo_ref]}
                    else:
                        undo = f"Call {undo_tool} with a ref to this message from its folder."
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

        return self._batch(tool, refs, body, "Each result's `undo` says how to revert it.")

    def mark_read(self, refs: list[WriteRef]) -> dict[str, Any]:
        return self._set_flag("mark_read", refs, "\\Seen", True, "mark_unread")

    def mark_unread(self, refs: list[WriteRef]) -> dict[str, Any]:
        return self._set_flag("mark_unread", refs, "\\Seen", False, "mark_read")

    def flag(self, refs: list[WriteRef]) -> dict[str, Any]:
        return self._set_flag("flag", refs, "\\Flagged", True, "unflag")

    def unflag(self, refs: list[WriteRef]) -> dict[str, Any]:
        return self._set_flag("unflag", refs, "\\Flagged", False, "flag")

    # -- moves ------------------------------------------------------------

    def _move(
        self,
        tool: str,
        refs: list[WriteRef],
        resolve: Callable[[WriteSession], Folder],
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
                undo = self._undo(
                    {
                        "tool": "move_to_folder",
                        "refs": [t.write_ref(target.name, target_uv, new_uid)],
                        "target": source.name,
                    },
                    f"Move the message from {target.name} back to {source.name} in Proton Mail.",
                )
            else:
                undo = f"Move the message from {target.name} back to {source.name} in Proton Mail."
            ok = new_uid is not None and located is not None and verify_error is None
            extra = {"verify_error": verify_error} if verify_error is not None else {}
            return self._record(tool, t, "moved" if ok else "unverified", {"folder": source.name}, after, undo, **extra)

        def body(s: WriteSession, b: _Batch) -> None:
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

    def archive(self, refs: list[WriteRef]) -> dict[str, Any]:
        return self._move("archive", refs, lambda s: s.folder_of_kind(Kind.ARCHIVE), MOVE_SOURCES - {Kind.ARCHIVE})

    def trash(self, refs: list[WriteRef]) -> dict[str, Any]:
        return self._move("trash", refs, lambda s: s.folder_of_kind(Kind.TRASH), MOVE_SOURCES - {Kind.TRASH})

    def move_to_folder(self, refs: list[WriteRef], target: str) -> dict[str, Any]:
        def resolve(s: WriteSession) -> Folder:
            t = s.folder(target)
            if t.kind not in MOVE_TO_FOLDER_TARGETS:
                raise MailError(
                    f"{target!r} is a {t.kind.value} folder; move_to_folder only targets INBOX, Archive or an "
                    "existing Folders/... folder (use trash for Trash, add_label for labels)"
                )
            return t

        return self._move("move_to_folder", refs, resolve, MOVE_SOURCES)

    # -- labels -----------------------------------------------------------

    def add_label(self, refs: list[WriteRef], label: str) -> dict[str, Any]:
        name = label_folder(label)
        self._require_triage("add_label", refs)
        allowed = self.settings.allowed_labels
        if allowed is not None and name not in allowed:  # refused before connecting
            raise MailError(f"label {name!r} is not in allowed_labels ([triage] in the local config)")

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
            by_hand = f"Remove label {lf.label_name!r} from the message in Proton Mail if it was added."
            undo: Any = (
                self._undo({"tool": "remove_label", "refs": [t.write_ref(lf.name, luv, new_uid)]}, by_hand)
                if label_ref and luv is not None and new_uid is not None
                else by_hand
            )
            ok = label_ref is not None and located is not None and verify_error is None
            extra: dict[str, Any] = {"label": lf.label_name}
            if verify_error is not None:
                extra["verify_error"] = verify_error
            return self._record(
                "add_label", t, "labelled" if ok else "unverified", {"has_label": False}, after, undo, **extra
            )

        def body(s: WriteSession, b: _Batch) -> None:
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

        return self._batch("add_label", refs, body, "Each result's `undo` says how to revert it.")

    def remove_label(self, refs: list[WriteRef]) -> dict[str, Any]:
        def body(s: WriteSession, b: _Batch) -> None:
            all_mail = next((f for f in s.folders() if f.kind is Kind.ALL_MAIL), None)
            groups, b.results = self._resolve(s, refs)
            for lf, group in groups:
                if lf.kind is not Kind.LABEL:
                    reason = "remove_label takes refs from the label's own Labels/<name> folder"
                    b.results += [_skip(r, reason) for r in group]
                    continue
                allowed = self.settings.allowed_labels
                if allowed is not None and nfc(lf.name) not in allowed:
                    reason = f"label {lf.label_name!r} is not in allowed_labels ([triage] in the local config)"
                    b.results += [_skip(r, reason) for r in group]
                    continue
                uidvalidity, found, errors = self._verify(s, lf, group)
                b.results += errors
                for uid, t in found.items():
                    # Find the message elsewhere first, so the undo can name an exact ref.
                    by_hand = f"Add label {lf.label_name!r} to the message again in Proton Mail."
                    undo: Any = (
                        f"add_label {lf.label_name!r} with a ref to this message from its folder"
                        if "add_label" in self.settings.tools
                        else by_hand
                    )
                    if all_mail is not None:
                        found_all, _ = self._locate_after(s, all_mail, t)
                        if found_all and found_all[1]:
                            undo = self._undo(
                                {
                                    "tool": "add_label",
                                    "refs": [t.write_ref(all_mail.name, found_all[0], found_all[1][0])],
                                    "label": lf.label_name,
                                },
                                by_hand,
                            )
                        if s.open(lf, writable=True) != uidvalidity:
                            raise MailError(f"UIDVALIDITY of {lf.name} changed during the call")
                    had_deleted = "\\deleted" in {f.lower() for f in t.flags}
                    # If the call stops part-way, the label may be gone, or still there with \Deleted set
                    # (removal pending), in which case add_label would only report "unchanged".
                    uncertain_undo = {
                        "check_first": f"Search {lf.name} for this message.",
                        "if_gone": undo,
                        "if_still_there": (
                            "It may be marked \\Deleted (removal pending): call remove_label on it again to finish "
                            "the removal."
                            + (" add_label would report it unchanged." if "add_label" in self.settings.tools else "")
                        ),
                    }
                    b.wrote = True
                    b.inflight = self._inflight(
                        "remove_label",
                        t,
                        {"has_label": True},
                        uncertain_undo,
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
                                            uncertain_undo,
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

        return self._batch("remove_label", refs, body, "Each result's `undo` says how to revert it.")


_UNDO_BY_HAND = {
    "mark_read": "mark it as read",
    "mark_unread": "mark it as unread",
    "flag": "star it",
    "unflag": "unstar it",
}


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
    """Folder name as Session.folder resolves it (INBOX is case-insensitive; other names compare in NFC)."""
    return "INBOX" if folder.upper() == "INBOX" else nfc(folder)


def _err(e: BaseException) -> str:
    return str(e) or type(e).__name__


def _without_shown(undo: Any) -> Any:
    """``undo`` without the subject and sender in its refs: the audit log keeps the subject only as its own
    field (audit_subjects) and never keeps the sender."""
    if isinstance(undo, dict):
        return {
            k: [_plain_dict(r) for r in v] if k == "refs" and isinstance(v, list) else _without_shown(v)
            for k, v in undo.items()
        }
    return undo


def _plain_dict(ref: Any) -> Any:
    return {k: v for k, v in ref.items() if k not in ("subject", "sender")} if isinstance(ref, dict) else ref


def _plain(ref: MessageRef | WriteRef) -> dict[str, Any]:
    """The ref without subject and sender: results never repeat sender-controlled text."""
    return _ref(ref.folder, ref.uidvalidity, ref.uid)


def _skip(ref: MessageRef | WriteRef, reason: str) -> dict[str, Any]:
    return {"ref": _plain(ref), "outcome": "skipped", "reason": reason}


def _unchanged(ref: MessageRef | WriteRef, reason: str) -> dict[str, Any]:
    return {"ref": _plain(ref), "outcome": "unchanged", "reason": reason}
