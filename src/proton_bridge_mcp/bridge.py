"""How Proton Mail Bridge presents a Proton mailbox over IMAP, and which moves are safe.

Bridge (v3, gluon) maps Proton's model onto IMAP like this:

* System folders are top-level mailboxes marked with RFC 6154 special-use
  attributes: INBOX, Drafts (\\Drafts), Sent (\\Sent), Starred (\\Flagged),
  Archive (\\Archive), Spam (\\Junk), Trash (\\Trash), All Mail (\\All), Scheduled.
* User folders appear under ``Folders/``; labels under ``Labels/``.
* A Proton message is in exactly one folder but can carry many labels.

IMAP operations become Proton API calls:

* ``UID MOVE F -> T``: label the message with T (for a folder T this moves it),
  then unlabel F if F is a label or T is a folder. Moving out of a ``Labels/``
  view therefore removes that label too, and moving out of Starred unstars.
* ``UID COPY -> Labels/X``: add label X.
* ``EXPUNGE`` in ``Labels/X``: remove label X only.
* ``EXPUNGE`` in Trash or Drafts: **permanent deletion** of messages that have no
  other folder or label. This server never expunges outside ``Labels/``.
* gluon first *removes* a message from the target mailbox if it is already there
  (MOVE/COPY into a mailbox that holds the message). For Trash that path can
  permanently delete, so every move/copy target is checked first.
* ``\\Seen`` = read/unread; ``\\Flagged`` = Starred.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

FOLDERS_PREFIX = "Folders/"
LABELS_PREFIX = "Labels/"


class Kind(StrEnum):
    INBOX = "inbox"
    ARCHIVE = "archive"
    TRASH = "trash"
    SPAM = "spam"
    SENT = "sent"
    DRAFTS = "drafts"
    STARRED = "starred"
    ALL_MAIL = "all-mail"
    FOLDER = "folder"  # user folder, Folders/...
    LABEL = "label"  # user label, Labels/...
    CONTAINER = "container"  # \Noselect parent such as "Folders" or "Labels"
    OTHER = "other"  # e.g. Scheduled, Outbox: readable, never written


_SPECIAL_USE = {
    "\\trash": Kind.TRASH,
    "\\junk": Kind.SPAM,
    "\\all": Kind.ALL_MAIL,
    "\\archive": Kind.ARCHIVE,
    "\\sent": Kind.SENT,
    "\\drafts": Kind.DRAFTS,
    "\\flagged": Kind.STARRED,
}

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
class Folder:
    name: str  # decoded (Unicode) name, e.g. "Labels/Work"
    wire: str  # modified UTF-7 name as sent on the wire
    kind: Kind
    selectable: bool
    attributes: tuple[str, ...]

    @property
    def label_name(self) -> str | None:
        return self.name.removeprefix(LABELS_PREFIX) if self.kind is Kind.LABEL else None


def classify(name: str, attributes: tuple[str, ...]) -> Kind:
    attrs = {a.lower() for a in attributes}
    if "\\noselect" in attrs or "\\nonexistent" in attrs:
        return Kind.CONTAINER
    if name.upper() == "INBOX":
        return Kind.INBOX
    for attr, kind in _SPECIAL_USE.items():
        if attr in attrs:
            return kind
    if name.startswith(LABELS_PREFIX):
        return Kind.LABEL
    if name.startswith(FOLDERS_PREFIX):
        return Kind.FOLDER
    return Kind.OTHER
