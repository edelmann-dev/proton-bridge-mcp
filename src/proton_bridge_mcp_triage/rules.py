"""Which mailboxes the triage tools may write to, and where messages may move.

Built on Bridge's IMAP semantics, described in ``proton_bridge_mcp.bridge``.
"""

from __future__ import annotations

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
