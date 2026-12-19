"""Fuzz the untrusted-mail parser (``content.py``) with Atheris.

Every byte of a message is sender-controlled. For any input, parsing must not raise, and what it returns
must keep the promises in docs/security.md: headers, addresses and file names carry no control or format
characters and stay within their caps, everything is valid UTF-8 (JSON-safe), and the untrusted-content
envelope can't be closed from inside.

    uv sync --group fuzz
    cp -r fuzz/seeds/content /tmp/corpus  # libFuzzer adds to the corpus directory: keep the seeds unchanged
    uv run python fuzz/fuzz_content.py -max_total_time=60 /tmp/corpus
"""

from __future__ import annotations

import json
import re
import sys
import unicodedata

import atheris

with atheris.instrument_imports():
    from proton_bridge_mcp.content import (
        MAX_ADDRESSES,
        MAX_ATTACHMENTS,
        MAX_HEADER_CHARS,
        html_to_text,
        new_nonce,
        parse_message,
        wrap_untrusted,
    )

HEADER_FIELDS = ("subject", "date", "message_id", "in_reply_to", "references", "gluon_id")
ADDRESS_FIELDS = ("from", "to", "cc")
MIME_TYPE_RE = re.compile(r"[a-z0-9!#$&^_.+-]{1,127}/[a-z0-9!#$&^_.+-]{1,127}")
MARKER_RE = re.compile(r"</?untrusted-email[^>]*>", re.IGNORECASE)


def _check_visible(field: str, value: str) -> None:
    value.encode("utf-8")  # raises on lone surrogates
    for c in value:
        if unicodedata.category(c) in ("Cc", "Cf"):
            raise AssertionError(f"{field} contains U+{ord(c):04X}: {value!r}")


def _check_header(field: str, value: str) -> None:
    if len(value) > MAX_HEADER_CHARS:
        raise AssertionError(f"{field} is {len(value)} characters long")
    _check_visible(field, value)


def _check_message(data: bytes) -> None:
    try:
        result = parse_message(data)
    except RecursionError:  # deeply nested MIME or address comments: an expected limit (tools.py reports it)
        return
    for field in HEADER_FIELDS:
        _check_header(field, result[field])
    for field in ADDRESS_FIELDS:
        if len(result[field]) > MAX_ADDRESSES:
            raise AssertionError(f"{field} has {len(result[field])} addresses")
        for address in result[field]:
            _check_visible(field, address)  # "name <addr>": each part is capped on its own
    if len(result["attachments"]) > MAX_ATTACHMENTS:
        raise AssertionError(f"{len(result['attachments'])} attachments")
    for attachment in result["attachments"]:
        _check_header("filename", attachment["filename"])
        if attachment["content_type"] != "application/octet-stream" and not MIME_TYPE_RE.fullmatch(
            attachment["content_type"]
        ):
            raise AssertionError(f"content type {attachment['content_type']!r}")
        if attachment["size_bytes"] is not None and type(attachment["size_bytes"]) is not int:
            raise AssertionError(f"size_bytes {attachment['size_bytes']!r}")
    result["body"].encode("utf-8")
    json.dumps(result, ensure_ascii=False).encode("utf-8")


def _check_text(text: str) -> None:
    html_to_text(text)
    nonce = new_nonce()
    wrapped = wrap_untrusted(text, nonce)
    head = f'<untrusted-email nonce="{nonce}">\n'
    tail = f'\n</untrusted-email nonce="{nonce}">'
    if not (wrapped.startswith(head) and wrapped.endswith(tail)):
        raise AssertionError("envelope markers missing")
    inner = wrapped[len(head) : -len(tail)]
    if MARKER_RE.search(inner):
        raise AssertionError(f"envelope marker survived inside the content: {inner!r}")


def test_one_input(data: bytes) -> None:
    _check_message(data)
    _check_text(data.decode("utf-8", "replace"))


def main() -> None:
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
