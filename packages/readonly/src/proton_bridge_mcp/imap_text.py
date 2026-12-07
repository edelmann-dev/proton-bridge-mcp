"""Small IMAP wire-format helpers: modified UTF-7 mailbox names, quoting, LIST parsing."""

from __future__ import annotations

import base64
import re


def mutf7_encode(name: str) -> str:
    """Encode a mailbox name as IMAP modified UTF-7 (RFC 3501 section 5.1.3)."""
    out: list[str] = []
    pending: list[str] = []

    def flush() -> None:
        if pending:
            raw = "".join(pending).encode("utf-16-be")
            out.append("&" + base64.b64encode(raw).decode("ascii").rstrip("=").replace("/", ",") + "-")
            pending.clear()

    for ch in name:
        if 0x20 <= ord(ch) <= 0x7E:
            flush()
            out.append("&-" if ch == "&" else ch)
        else:
            pending.append(ch)
    flush()
    return "".join(out)


def mutf7_decode(wire: str) -> str:
    def repl(m: re.Match[str]) -> str:
        chunk = m.group(1)
        if chunk == "":
            return "&"
        b64 = chunk.replace(",", "/")
        b64 += "=" * (-len(b64) % 4)
        return base64.b64decode(b64).decode("utf-16-be")

    return re.sub(r"&([A-Za-z0-9+,]*)-", repl, wire)


def quote(value: str) -> str:
    """Quote an ASCII string for an IMAP command. Rejects anything that can't be a quoted string."""
    if any(ord(c) < 0x20 or ord(c) > 0x7E for c in value):
        raise ValueError("value must be printable ASCII to be sent as a quoted string")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def unquote(token: str) -> str:
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        return re.sub(r"\\(.)", r"\1", token[1:-1])
    return token


_LIST_RE = re.compile(r'^\((?P<attrs>[^)]*)\) (?P<delim>"(?:[^"\\]|\\.)*"|NIL) (?P<name>.+)$', re.IGNORECASE)


def parse_list_response(data: list[bytes | tuple[bytes, bytes] | None]) -> list[tuple[tuple[str, ...], str]]:
    """Parse imaplib LIST data into (attributes, wire_name) pairs."""
    result: list[tuple[tuple[str, ...], str]] = []
    for item in data:
        if item is None:
            continue
        if isinstance(item, tuple):
            head, literal = item
            m = _LIST_RE.match(head.decode("ascii", "replace").strip() + " X")
            if not m:
                continue
            name = literal.decode("ascii", "replace")
        else:
            m = _LIST_RE.match(item.decode("ascii", "replace").strip())
            if not m:
                continue
            name = unquote(m.group("name").strip())
        attrs = tuple(a for a in m.group("attrs").split() if a)
        result.append((attrs, name))
    return result
