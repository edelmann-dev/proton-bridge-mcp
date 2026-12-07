"""The triage additions to the IMAP allowlist (the read-only allowlist is ``proton_bridge_mcp.guard``).

``TriageIMAP4`` extends the read-only guard with SELECT and, on the selected mailbox only and only
for UIDs the current tool call was given:

    UID STORE   +/-FLAGS.SILENT of \\Seen, \\Flagged, or \\Deleted in a Labels/ mailbox
    UID COPY    into Labels/ only (adds a label)
    UID MOVE    between allowed folders
    UID EXPUNGE in a Labels/ mailbox only (Bridge maps it to "remove this label")

Never, in any mode: APPEND, CREATE, DELETE, RENAME, SUBSCRIBE, UNSUBSCRIBE, EXPUNGE without UID,
CLOSE (it expunges), sequence-number STORE/COPY/MOVE/FETCH, AUTHENTICATE, IDLE, and anything else not
listed here or in the read-only allowlist.

Only the full build in triage mode uses this class; in read-only mode it uses the read-only guard.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from typing import Any

from proton_bridge_mcp.bridge import Kind
from proton_bridge_mcp.guard import QUOTED_RE, CommandRefused, GuardedIMAP4, parse_uidset
from proton_bridge_mcp.imap_text import unquote

from .rules import MOVE_SOURCES, MOVE_TARGETS, NO_WRITES, NOT_WRITABLE, GuardPolicy

WRITE_UID_SUBCOMMANDS = frozenset({"STORE", "COPY", "MOVE", "EXPUNGE"})
_STORE_FLAGS = frozenset({"(\\Seen)", "(\\Flagged)", "(\\Deleted)"})


class TriageIMAP4(GuardedIMAP4):
    """The read-only guard plus SELECT and narrowly scoped UID writes."""

    def __init__(self, host: str, port: int, *, timeout: float = 30.0) -> None:
        self._authorized: dict[tuple[str, int], frozenset[int]] = {}
        self.policy: GuardPolicy = NO_WRITES  # until the session sets the policy for the enabled tools
        super().__init__(host, port, timeout=timeout)

    def set_policy(self, policy: GuardPolicy) -> None:
        self.policy = policy

    def _label_allowed(self, wire: str) -> bool:
        return self.policy.labels is None or wire in self.policy.labels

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
        if name == "SELECT":
            if len(args) != 1 or not isinstance(args[0], str) or not QUOTED_RE.fullmatch(args[0]):
                raise CommandRefused("SELECT takes exactly one quoted mailbox name")
            wire = unquote(args[0])
            kind = self._kind(wire)
            if kind is None or kind in NOT_WRITABLE:
                raise CommandRefused("SELECT (read-write) is not allowed for this mailbox")
            if kind not in self.policy.select_kinds:
                raise CommandRefused(f"SELECT of a {kind.value} mailbox is not needed by the enabled tools")
            if kind is Kind.LABEL and not self.policy.select_any_label and not self._label_allowed(wire):
                raise CommandRefused("this label is not in allowed_labels")
            self._require_readable(args[0], "SELECT")
            return
        sub = str(args[0]).upper() if name == "UID" and args else ""
        if sub in WRITE_UID_SUBCOMMANDS:
            self._check_write(sub, args)
            return
        super()._check(name, args)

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
            if (op, flags) not in self.policy.store:
                raise CommandRefused(f"UID STORE {op} {flags} is not needed by the enabled tools")
            if flags == "(\\Deleted)" and selected_kind is not Kind.LABEL:
                raise CommandRefused("\\Deleted may only be set in a Labels/ mailbox (it removes the label)")
            if flags == "(\\Deleted)" and not self._label_allowed(self.selected):
                raise CommandRefused("this label is not in allowed_labels")
        elif sub == "COPY":
            if len(args) != 3 or not QUOTED_RE.fullmatch(str(args[2])):
                raise CommandRefused("UID COPY takes a UID set and a quoted target mailbox")
            target = unquote(str(args[2]))
            if not self.policy.copy_to_labels:
                raise CommandRefused("UID COPY is not needed by the enabled tools")
            if self._kind(target) is not Kind.LABEL:
                raise CommandRefused("UID COPY may only target a Labels/ mailbox (it adds a label)")
            if not self._label_allowed(target):
                raise CommandRefused("this label is not in allowed_labels")
            self._require_readable(str(args[2]), "UID COPY")
        elif sub == "MOVE":
            if len(args) != 3 or not QUOTED_RE.fullmatch(str(args[2])):
                raise CommandRefused("UID MOVE takes a UID set and a quoted target mailbox")
            target = unquote(str(args[2]))
            if target == self.selected:
                raise CommandRefused("UID MOVE into the same mailbox is not allowed")
            if selected_kind not in MOVE_SOURCES:
                raise CommandRefused(f"messages may not be moved out of a {selected_kind.value} mailbox")
            target_kind = self._kind(target)
            if target_kind not in MOVE_TARGETS:
                raise CommandRefused(f"messages may not be moved into {target!r}")
            if target_kind not in self.policy.move_targets:
                raise CommandRefused(f"moves into a {target_kind.value} mailbox are not needed by the enabled tools")
            self._require_readable(str(args[2]), "UID MOVE")
        elif sub == "EXPUNGE":
            if len(args) != 2:
                raise CommandRefused("UID EXPUNGE takes exactly a UID set")
            if selected_kind is not Kind.LABEL:
                raise CommandRefused("UID EXPUNGE is only allowed in a Labels/ mailbox (it removes the label)")
            if not self.policy.expunge_in_labels:
                raise CommandRefused("UID EXPUNGE is not needed by the enabled tools")
            if not self._label_allowed(self.selected):
                raise CommandRefused("this label is not in allowed_labels")

    def _note(self, name: str, args: tuple[Any, ...]) -> None:
        if name == "SELECT":
            self.selected = unquote(str(args[0]))
            self.selected_writable = True
            self.selected_uidvalidity = None
            return
        super()._note(name, args)
