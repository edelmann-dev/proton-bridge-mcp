"""Append-only audit log of every write action, readable for manual undo.

One JSON object per line and per message: when, which tool, which message
(folder, UIDVALIDITY, UID, Message-ID, subject), the state before and after, the
outcome, and how to undo it. Never message bodies.
"""

from __future__ import annotations

import fcntl
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from proton_bridge_mcp.config import audit_log_path


class AuditLog:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or audit_log_path()

    def check_writable(self) -> None:
        """Fail before any mailbox change if the log can't be appended to."""
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        os.close(fd)

    def write(self, entry: dict[str, Any]) -> None:
        record = {"ts": datetime.now(UTC).isoformat(timespec="seconds"), **entry}
        line = json.dumps(record, ensure_ascii=False, sort_keys=False) + "\n"
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            # Claude Code and Claude Desktop may each run a server process: lock across processes.
            fcntl.flock(fd, fcntl.LOCK_EX)
            data = line.encode("utf-8")
            while data:  # os.write may write only part of the buffer
                written = os.write(fd, data)
                if written <= 0:
                    raise OSError("audit log write made no progress")
                data = data[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
