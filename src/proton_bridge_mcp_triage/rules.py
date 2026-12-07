"""Which mailboxes the triage tools may write to, and where messages may move.

Built on Bridge's IMAP semantics, described in ``proton_bridge_mcp.bridge``.
"""

from __future__ import annotations

from dataclasses import dataclass

from proton_bridge_mcp.bridge import Kind

# At most this many message refs per write call.
WRITE_CAP = 25

# Where a message may be moved *from*: only real Proton folders, so a move never
# silently strips a label (Labels/*) or a star (Starred), and never touches
# All Mail, Sent, Drafts or Scheduled.
MOVE_SOURCES = frozenset({Kind.INBOX, Kind.ARCHIVE, Kind.TRASH, Kind.SPAM, Kind.FOLDER})
# Where a message may be moved *to*, at the guard level. Tools narrow this further.
MOVE_TARGETS = frozenset({Kind.INBOX, Kind.ARCHIVE, Kind.TRASH, Kind.FOLDER})
# Mailboxes no write tool ever opens read-write.
NOT_WRITABLE = frozenset({Kind.DRAFTS, Kind.OTHER, Kind.CONTAINER})
# Targets of the generic move_to_folder tool: not Trash (that's the trash tool), not Spam.
MOVE_TO_FOLDER_TARGETS = frozenset({Kind.INBOX, Kind.ARCHIVE, Kind.FOLDER})


@dataclass(frozen=True)
class GuardPolicy:
    """The IMAP writes the enabled tools need, and nothing else (enforced by the triage guard)."""

    store: frozenset[tuple[str, str]]  # (operation, flag list), e.g. ("+FLAGS.SILENT", "(\\Seen)")
    copy_to_labels: bool  # add_label
    expunge_in_labels: bool  # remove_label
    move_targets: frozenset[Kind]  # archive, trash, move_to_folder
    labels: frozenset[str] | None  # wire names of the labels add/remove may touch; None: any label
    select_kinds: frozenset[Kind]  # mailboxes the enabled tools open read-write
    select_any_label: bool  # False: a label mailbox may be selected only if it is an allowed label


_TOOL_STORE = {
    "mark_read": {("+FLAGS.SILENT", "(\\Seen)")},
    "mark_unread": {("-FLAGS.SILENT", "(\\Seen)")},
    "flag": {("+FLAGS.SILENT", "(\\Flagged)")},
    "unflag": {("-FLAGS.SILENT", "(\\Flagged)")},
    "remove_label": {("+FLAGS.SILENT", "(\\Deleted)"), ("-FLAGS.SILENT", "(\\Deleted)")},
}
_TOOL_MOVE = {
    "archive": {Kind.ARCHIVE},
    "trash": {Kind.TRASH},
    "move_to_folder": set(MOVE_TO_FOLDER_TARGETS),
}


# Where each tool selects (opens read-write): flags and add_label on any writable mailbox (refs may come from any
# folder or label view), moves from real folders only, remove_label in label mailboxes.
_ANY_WRITABLE = frozenset(Kind) - NOT_WRITABLE
_TOOL_SELECT = {
    **dict.fromkeys(("mark_read", "mark_unread", "flag", "unflag", "add_label"), _ANY_WRITABLE),
    **dict.fromkeys(("archive", "trash", "move_to_folder"), MOVE_SOURCES),
    "remove_label": frozenset({Kind.LABEL}),
}


def guard_policy(tools: frozenset[str], label_wires: frozenset[str] | None) -> GuardPolicy:
    """The policy for these enabled tools; no tools means no writes at all (and no read-write SELECT)."""
    store: set[tuple[str, str]] = set()
    targets: set[Kind] = set()
    select: set[Kind] = set()
    for tool in tools:
        store |= _TOOL_STORE.get(tool, set())
        targets |= _TOOL_MOVE.get(tool, set())
        select |= _TOOL_SELECT.get(tool, frozenset())
    return GuardPolicy(
        store=frozenset(store),
        copy_to_labels="add_label" in tools,
        expunge_in_labels="remove_label" in tools,
        move_targets=frozenset(targets) & MOVE_TARGETS,
        labels=label_wires,
        select_kinds=frozenset(select),
        select_any_label=bool(tools & {"mark_read", "mark_unread", "flag", "unflag", "add_label"}),
    )


NO_WRITES = guard_policy(frozenset(), frozenset())
