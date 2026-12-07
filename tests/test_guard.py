"""The IMAP command allowlists: the read-only guard and the triage guard built on it.

Unit tests construct guards without a connection; the behavioural tests at the end connect to the fake
Bridge and check that refused calls never reach the socket.
"""

from __future__ import annotations

import imaplib
import inspect
import socket
import ssl

import pytest

from proton_bridge_mcp.bridge import Kind
from proton_bridge_mcp.guard import (
    ALLOWED_METHODS,
    MAX_LITERAL_BYTES,
    READ_ONLY_COMMANDS,
    CommandRefused,
    GuardedIMAP4,
    check_fetch_items,
    check_search,
    parse_uidset,
)
from proton_bridge_mcp.tls import pinned_context
from proton_bridge_mcp_triage.guard import TriageIMAP4
from proton_bridge_mcp_triage.rules import guard_policy
from proton_bridge_mcp_triage.settings import WRITE_TOOLS

from .fakebridge import FakeBridge

KINDS = {
    "INBOX": Kind.INBOX,
    "Archive": Kind.ARCHIVE,
    "Trash": Kind.TRASH,
    "Spam": Kind.SPAM,
    "Sent": Kind.SENT,
    "Drafts": Kind.DRAFTS,
    "Starred": Kind.STARRED,
    "All Mail": Kind.ALL_MAIL,
    "Folders/Projects": Kind.FOLDER,
    "Labels/Work": Kind.LABEL,
    "Folders": Kind.CONTAINER,
}


def _init[G: GuardedIMAP4](g: G, selected: str | None, writable: bool, uidvalidity: int) -> G:
    g.selected = selected
    g.selected_writable = writable
    g.selected_uidvalidity = uidvalidity if selected else None
    g.kinds = dict(KINDS)
    g.readable = None
    g.sent = []
    g._sending = False
    g.literal = None
    g.sock = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_socket(
        socket.socket(), server_hostname="127.0.0.1", do_handshake_on_connect=False
    )
    return g


def ro(selected: str | None = None, uidvalidity: int = 7) -> GuardedIMAP4:
    """A read-only guard without a connection."""
    return _init(GuardedIMAP4.__new__(GuardedIMAP4), selected, False, uidvalidity)


def tri(selected: str | None = None, writable: bool = True, uidvalidity: int = 7) -> TriageIMAP4:
    """A triage guard without a connection."""
    g = _init(TriageIMAP4.__new__(TriageIMAP4), selected, writable, uidvalidity)
    g._authorized = {}
    g.policy = guard_policy(frozenset(WRITE_TOOLS), None)
    return g


GUARDS = [pytest.param(ro, id="read-only"), pytest.param(tri, id="triage")]

NEVER = [
    "APPEND",
    "CREATE",
    "DELETE",
    "RENAME",
    "SUBSCRIBE",
    "UNSUBSCRIBE",
    "EXPUNGE",
    "CLOSE",
    "STORE",
    "COPY",
    "MOVE",
    "FETCH",
    "SEARCH",
    "AUTHENTICATE",
    "IDLE",
    "UNSELECT",
    "ENABLE",
    "SETACL",
    "XATOM",
    "CHECK",
    "NAMESPACE",
    "GETQUOTA",
]

# -- the allowlist itself -------------------------------------------------------


def test_read_only_allowlist_is_exactly_this() -> None:
    assert {
        "CAPABILITY",
        "STARTTLS",
        "LOGIN",
        "LIST",
        "EXAMINE",
        "STATUS",
        "NOOP",
        "LOGOUT",
        "UID",
    } == READ_ONLY_COMMANDS


@pytest.mark.parametrize("make", GUARDS)
@pytest.mark.parametrize("name", NEVER)
def test_never_allowed_in_any_build(make, name: str) -> None:
    with pytest.raises(CommandRefused):
        make("Labels/Work")._check(name, ("1",))


@pytest.mark.parametrize("sub", ["STORE", "COPY", "MOVE", "EXPUNGE", "SORT", "THREAD"])
def test_read_only_refuses_every_uid_write(sub: str) -> None:
    with pytest.raises(CommandRefused):
        ro("Labels/Work")._check("UID", (sub, "1", '"Labels/Work"'))


def test_read_only_refuses_select_but_allows_examine() -> None:
    g = ro()
    with pytest.raises(CommandRefused):
        g._check("SELECT", ('"INBOX"',))
    g._check("EXAMINE", ('"INBOX"',))


def test_read_only_guard_has_no_write_machinery() -> None:
    assert not hasattr(GuardedIMAP4, "authorize")
    assert not hasattr(GuardedIMAP4, "_check_write")


# -- argument checks (every build) ----------------------------------------------


@pytest.mark.parametrize("make", GUARDS)
@pytest.mark.parametrize("name", ["CAPABILITY", "STARTTLS", "NOOP", "LOGOUT"])
def test_zero_argument_commands_take_no_arguments(make, name: str) -> None:
    g = make()
    g._check(name, ())
    with pytest.raises(CommandRefused, match="no arguments"):
        g._check(name, ("x",))


@pytest.mark.parametrize("make", GUARDS)
@pytest.mark.parametrize("bad", ["a\r\nb", "a\nb", "a\x00b", "a\x1bb", "a\x7fb"])
def test_control_characters_refused_in_every_argument(make, bad: str) -> None:
    g = make("INBOX")
    for name, args in [
        ("EXAMINE", (f'"{bad}"',)),
        ("UID", ("SEARCH", "SUBJECT", f'"{bad}"')),
        ("LOGIN", (bad, '"pw"')),
        ("LOGIN", ("user", f'"{bad}"')),
        ("LOGIN", (bad.encode(), b'"pw"')),  # Python 3.14 passes LOGIN arguments as bytes
        ("LOGIN", (b"user", f'"{bad}"'.encode())),
    ]:
        with pytest.raises(CommandRefused, match="control characters") as e:
            g._check_args(name, args)
        assert bad not in str(e.value)  # never echoes the value (it may be the password)


def test_argument_types_are_str_or_bytes() -> None:
    with pytest.raises(CommandRefused, match="unsupported type"):
        ro()._check_args("NOOP", (1,))


@pytest.mark.parametrize("user", ["user@proton.me", '"user name"', b"user@proton.me", b'"a b"'])
def test_login_user_atom_or_quoted(user) -> None:
    ro()._check("LOGIN", (user, '"pw"'))


@pytest.mark.parametrize("user", ["user name", "a(b", 'a"b', "a\\b", "a{1}", "a%", "a*", "a]"])
def test_login_user_with_specials_refused(user: str) -> None:
    """Python 3.12/3.13 send the LOGIN user name unquoted: anything outside an atom is refused."""
    with pytest.raises(CommandRefused, match="atom or quoted"):
        ro()._check("LOGIN", (user, '"pw"'))


def test_login_requires_tls() -> None:
    g = ro()
    g.sock = socket.socket()
    with pytest.raises(CommandRefused, match="STARTTLS"):
        g._check("LOGIN", ("u", '"p"'))


@pytest.mark.parametrize("make", GUARDS)
def test_literal_only_for_uid_search(make) -> None:
    g = make("INBOX")
    g.literal = b"caf\xc3\xa9"
    g._check_args("UID", ("SEARCH", "CHARSET", "UTF-8", "SUBJECT"))
    for name, args in [("EXAMINE", ('"INBOX"',)), ("UID", ("FETCH", "1", "(UID)")), ("LOGIN", ("u", '"p"'))]:
        with pytest.raises(CommandRefused, match="literal"):
            g._check_args(name, args)


def test_literal_must_be_bytes_and_small() -> None:
    g = ro("INBOX")
    g.literal = lambda _: b"x"  # imaplib also accepts a callable literal (used by AUTHENTICATE)
    with pytest.raises(CommandRefused, match="bytes"):
        g._check_args("UID", ("SEARCH", "SUBJECT"))
    g.literal = b"x" * (MAX_LITERAL_BYTES + 1)
    with pytest.raises(CommandRefused, match="longer"):
        g._check_args("UID", ("SEARCH", "SUBJECT"))


def test_refused_command_clears_the_literal() -> None:
    g = ro("INBOX")
    g.literal = b"x"
    with pytest.raises(CommandRefused):
        g._command("EXAMINE", '"INBOX"')
    assert g.literal is None


@pytest.mark.parametrize("args", [('""', '"*"')])
def test_list_exact_shape(args) -> None:
    ro()._check("LIST", args)


@pytest.mark.parametrize("args", [('""', '"%"'), ('"INBOX"', '"*"'), ('""',), ('""', '"*"', "RETURN (SPECIAL-USE)")])
def test_list_other_shapes_refused(args) -> None:
    with pytest.raises(CommandRefused):
        ro()._check("LIST", args)


@pytest.mark.parametrize("args", [("INBOX",), ('"INBOX"', "(CONDSTORE)"), ()])
def test_examine_takes_one_quoted_name(args) -> None:
    with pytest.raises(CommandRefused):
        ro()._check("EXAMINE", args)


def test_status_shape() -> None:
    g = ro()
    g._check("STATUS", ('"INBOX"', "(MESSAGES UNSEEN)"))
    g._check("STATUS", ('"INBOX"', "(UIDVALIDITY UIDNEXT RECENT)"))
    for args in [("INBOX", "(MESSAGES)"), ('"INBOX"', "(MESSAGES SIZE)"), ('"INBOX"', "()"), ('"INBOX"',)]:
        with pytest.raises(CommandRefused):
            g._check("STATUS", args)


# -- UID SEARCH ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "criteria,literal",
    [
        (("ALL",), False),
        (("UNSEEN",), False),
        (("FROM", '"alice"', "SUBJECT", '"q\\"x"', "SINCE", "1-Dec-2026", "BEFORE", "02-Dec-2026", "UNSEEN"), False),
        (("HEADER", "X-Pm-Gluon-Id", '"0f0f"'), False),
        (("CHARSET", "UTF-8", "FROM", '"a"', "SUBJECT"), True),
        (("CHARSET", "UTF-8", "TEXT"), True),
    ],
)
def test_search_allowed(criteria, literal: bool) -> None:
    check_search(criteria, literal)


@pytest.mark.parametrize(
    "criteria,literal",
    [
        ((), False),
        (("CHARSET", "ISO-8859-1", "ALL"), False),
        (("DELETED",), False),
        (("OR", "FROM", '"a"', "FROM", '"b"'), False),
        (("FROM", "alice"), False),  # unquoted string
        (("FROM",), False),  # missing argument
        (("SINCE", "yesterday"), False),
        (("HEADER", "X Y", '"z"'), False),
        (("SUBJECT", '"a"'), True),  # literal given but no key left to take it
        (("SUBJECT", "TEXT"), True),  # literal only for the last key
        (("1:*",), False),
    ],
)
def test_search_refused(criteria, literal: bool) -> None:
    with pytest.raises(CommandRefused):
        check_search(criteria, literal)


# -- UID FETCH ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "items",
    [
        "(BODY[])",
        "(BODY[TEXT])",
        "(RFC822)",
        "(RFC822.TEXT)",
        "(RFC822.HEADER)",
        "(BINARY[1])",
        "(BINARY.PEEK[1])",
        "(UID BODY[HEADER])",
        "(FAST)",
        "(ALL)",
        "(FULL)",
        "()",
        "UID FLAGS",  # not parenthesized
        "(BODY.PEEK[HEADER.FIELDS (FROM TO])",
        "(BODY.PEEK[HEADER.FIELDS ()])",
        "(BODY.PEEK[0])",
        "(BODY.PEEK[1.])",
        "(BODY.PEEK[]<0.0>)",
        "(BODY.PEEK[] BODY[])",
        "(BODY.PEEK[BODY[]])",
        "(UID  FLAGS)",
        "(UID FLAGS) (BODY[])",
        "(MODSEQ)",
    ],
)
def test_fetch_items_refused(items: str) -> None:
    with pytest.raises(CommandRefused):
        check_fetch_items(items)


@pytest.mark.parametrize(
    "items",
    [
        "(UID)",
        "(UID FLAGS)",
        "(UID FLAGS RFC822.SIZE)",
        "(UID FLAGS BODY.PEEK[])",
        "(BODY.PEEK[HEADER.FIELDS (FROM TO)])",
        "(UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID X-PM-GLUON-ID)])",
        "(BODY.PEEK[HEADER.FIELDS.NOT (BCC)])",
        "(BODY.PEEK[1]<0.100>)",
        "(BODY.PEEK[1.2.MIME])",
        "(BODY.PEEK[2.HEADER] BODY.PEEK[TEXT])",
        "(RFC822.SIZE INTERNALDATE ENVELOPE BODYSTRUCTURE)",
        "(uid flags body.peek[])",
    ],
)
def test_fetch_items_allowed(items: str) -> None:
    check_fetch_items(items)


@pytest.mark.parametrize("uidset", ["1:5", "*", "1,*", "0", "1,,2", "1 2", "-1", "1:*", ""])
def test_uidsets_must_be_explicit(uidset: str) -> None:
    with pytest.raises(CommandRefused):
        parse_uidset(uidset)


# -- triage writes -------------------------------------------------------------------


def test_write_needs_authorized_uids() -> None:
    g = tri("INBOX")
    with pytest.raises(CommandRefused, match="not given"):
        g._check("UID", ("STORE", "5", "+FLAGS.SILENT", "(\\Seen)"))
    with g.authorize("INBOX", 7, {5}):
        g._check("UID", ("STORE", "5", "+FLAGS.SILENT", "(\\Seen)"))
        with pytest.raises(CommandRefused, match="not given"):
            g._check("UID", ("STORE", "5,6", "+FLAGS.SILENT", "(\\Seen)"))
    with pytest.raises(CommandRefused):
        g._check("UID", ("STORE", "5", "+FLAGS.SILENT", "(\\Seen)"))


def test_authorization_is_bound_to_uidvalidity_and_mailbox() -> None:
    g = tri("INBOX", uidvalidity=8)
    with g.authorize("INBOX", 7, {5}), pytest.raises(CommandRefused):
        g._check("UID", ("STORE", "5", "+FLAGS.SILENT", "(\\Seen)"))
    with g.authorize("Archive", 8, {5}), pytest.raises(CommandRefused):
        g._check("UID", ("STORE", "5", "+FLAGS.SILENT", "(\\Seen)"))


def test_write_needs_read_write_select() -> None:
    g = tri("INBOX", writable=False)
    with g.authorize("INBOX", 7, {5}), pytest.raises(CommandRefused, match="read-write"):
        g._check("UID", ("STORE", "5", "+FLAGS.SILENT", "(\\Seen)"))


@pytest.mark.parametrize(
    "op,flags",
    [
        ("FLAGS", "(\\Seen)"),
        ("+FLAGS", "(\\Seen)"),
        ("+FLAGS.SILENT", "(\\Answered)"),
        ("+FLAGS.SILENT", "(\\Seen \\Deleted)"),
        ("+FLAGS.SILENT", "($Junk)"),
    ],
)
def test_store_only_known_flags_silently(op: str, flags: str) -> None:
    g = tri("INBOX")
    with g.authorize("INBOX", 7, {1}), pytest.raises(CommandRefused):
        g._check("UID", ("STORE", "1", op, flags))


@pytest.mark.parametrize("mailbox", ["INBOX", "Trash", "Drafts", "Archive", "All Mail", "Folders/Projects", "Spam"])
def test_deleted_flag_and_uid_expunge_only_in_labels(mailbox: str) -> None:
    g = tri(mailbox)
    with g.authorize(mailbox, 7, {1}):
        with pytest.raises(CommandRefused):
            g._check("UID", ("STORE", "1", "+FLAGS.SILENT", "(\\Deleted)"))
        with pytest.raises(CommandRefused):
            g._check("UID", ("EXPUNGE", "1"))


def test_deleted_and_expunge_allowed_in_label() -> None:
    g = tri("Labels/Work")
    with g.authorize("Labels/Work", 7, {1}):
        g._check("UID", ("STORE", "1", "+FLAGS.SILENT", "(\\Deleted)"))
        g._check("UID", ("EXPUNGE", "1"))


@pytest.mark.parametrize("target", ['"INBOX"', '"Archive"', '"Trash"', '"Folders/Projects"', '"Spam"', "Labels/Work"])
def test_copy_only_into_labels(target: str) -> None:
    g = tri("INBOX")
    with g.authorize("INBOX", 7, {1}), pytest.raises(CommandRefused):
        g._check("UID", ("COPY", "1", target))


def test_copy_into_label_allowed() -> None:
    g = tri("INBOX")
    with g.authorize("INBOX", 7, {1}):
        g._check("UID", ("COPY", "1", '"Labels/Work"'))


@pytest.mark.parametrize("source", ["Labels/Work", "Starred", "All Mail", "Sent"])
def test_move_sources_are_real_folders_only(source: str) -> None:
    g = tri(source)
    with g.authorize(source, 7, {1}), pytest.raises(CommandRefused):
        g._check("UID", ("MOVE", "1", '"Archive"'))


@pytest.mark.parametrize(
    "target",
    ['"Spam"', '"All Mail"', '"Sent"', '"Drafts"', '"Starred"', '"Labels/Work"', '"Nope"', '"INBOX"', "Archive"],
)
def test_move_targets(target: str) -> None:
    g = tri("INBOX")
    with g.authorize("INBOX", 7, {1}), pytest.raises(CommandRefused):
        g._check("UID", ("MOVE", "1", target))


def test_move_trash_to_trash_refused() -> None:
    g = tri("Trash")
    with g.authorize("Trash", 7, {1}), pytest.raises(CommandRefused):
        g._check("UID", ("MOVE", "1", '"Trash"'))


def test_select_drafts_and_unknown_refused() -> None:
    g = tri()
    for name in ('"Drafts"', '"Nope"', '"Folders"', "INBOX"):
        with pytest.raises(CommandRefused):
            g._check("SELECT", (name,))
    g._check("SELECT", ('"INBOX"',))


def test_select_other_kinds_refused() -> None:
    g = tri()
    g.kinds["Scheduled"] = Kind.OTHER
    with pytest.raises(CommandRefused):
        g._check("SELECT", ('"Scheduled"',))


# -- imaplib methods: deny by default -----------------------------------------------


def _public_methods() -> set[str]:
    return {
        n
        for n, v in inspect.getmembers(imaplib.IMAP4)
        if not n.startswith("_") and callable(v) and not inspect.isclass(v)
    }


def test_allowed_methods_are_exactly_these() -> None:
    assert {
        "capability",
        "login",
        "logout",
        "noop",
        "open",
        "print_log",
        "read",
        "readline",
        "response",
        "send",
        "shutdown",
        "starttls",
    } == ALLOWED_METHODS
    assert _public_methods() >= ALLOWED_METHODS


@pytest.mark.parametrize("cls", [GuardedIMAP4, TriageIMAP4])
def test_every_other_public_method_is_a_refusing_stub(cls) -> None:
    refused = _public_methods() - ALLOWED_METHODS
    # The known mutators are among them on every supported Python; 3.14 adds idle.
    assert {
        "append",
        "authenticate",
        "close",
        "copy",
        "create",
        "delete",
        "expunge",
        "list",
        "rename",
        "select",
        "socket",
        "status",
        "store",
        "subscribe",
        "uid",
        "unsubscribe",
        "xatom",
    } <= refused
    if hasattr(imaplib.IMAP4, "idle"):
        assert "idle" in refused
    for name in refused:
        with pytest.raises(CommandRefused, match=f"{name}\\(\\) is not allowed"):
            getattr(cls.__new__(cls), name)()


# -- behavioural: against the fake Bridge ---------------------------------------------


def _connect(bridge: FakeBridge, cls: type[GuardedIMAP4]) -> GuardedIMAP4:
    g = cls("127.0.0.1", bridge.port, timeout=5)
    g.starttls(ssl_context=pinned_context(bridge.cert_pem.decode()))
    g.login(FakeBridge.USER, FakeBridge.PASSWORD)
    g.is_readonly = True  # as Session.examine does
    typ, _ = g._simple_command("EXAMINE", '"INBOX"')
    assert typ == "OK"
    return g


def _sync(g: GuardedIMAP4, bridge: FakeBridge, before: int) -> list[tuple[str | None, str]]:
    """Round-trip a NOOP, so every command sent earlier has reached the fake Bridge; return what came after
    ``before``, without that NOOP."""
    typ, _ = g.noop()
    assert typ == "OK"
    new = bridge.log[before:]
    assert new and new[-1][1].upper() == "NOOP", new
    return new[:-1]


def _dummy_args(fn) -> list:
    """Placeholder positional arguments for every required parameter of an imaplib method."""
    params = list(inspect.signature(fn).parameters.values())[1:]  # skip self
    return [
        (lambda _: b"x") if p.name == "authobject" else "x"
        for p in params
        if p.default is inspect.Parameter.empty and p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
    ]


@pytest.mark.parametrize("cls", [GuardedIMAP4, TriageIMAP4])
def test_every_refused_method_raises_before_the_socket(bridge, cls) -> None:
    """Call every public imaplib method outside the allowed list, dynamically, on a live session."""
    bridge.add("a message")
    g = _connect(bridge, cls)
    try:
        before = len(bridge.log)
        refused = sorted(_public_methods() - ALLOWED_METHODS)
        for name in refused:
            with pytest.raises(CommandRefused):
                getattr(g, name)(*_dummy_args(getattr(imaplib.IMAP4, name)))
            if name.upper() not in imaplib.Commands:
                continue
            with pytest.raises(CommandRefused):  # imaplib's UPPERCASE aliases resolve to the same stubs
                getattr(g, name.upper())(*_dummy_args(getattr(imaplib.IMAP4, name)))
        with pytest.raises(CommandRefused):
            g.send(b"a1 STORE 1 +FLAGS (\\Deleted)\r\n")
        assert _sync(g, bridge, before) == []  # and the session still works
        assert bridge.perma_deleted == []
    finally:
        g.logout()


def test_read_only_guard_refuses_writes_on_a_live_session(bridge) -> None:
    bridge.add("a message")
    g = _connect(bridge, GuardedIMAP4)
    try:
        before = len(bridge.log)
        for name, args in [
            ("SELECT", ('"INBOX"',)),
            ("UID", ("STORE", "1", "+FLAGS.SILENT", "(\\Seen)")),
            ("UID", ("MOVE", "1", '"Trash"')),
            ("UID", ("COPY", "1", '"Labels/Work"')),
            ("UID", ("EXPUNGE", "1")),
            ("UID", ("FETCH", "1", "(BODY[])")),
            ("EXPUNGE", ()),
            ("CLOSE", ()),
            ("APPEND", ('"INBOX"', None, None)),
        ]:
            with pytest.raises(CommandRefused):
                g._simple_command(name, *args)
        assert _sync(g, bridge, before) == []
    finally:
        g.logout()


# -- review round 1: argument shapes, literals, reconnects, LOGIN through imaplib ------------


def test_none_arguments_refused() -> None:
    """imaplib silently drops None arguments, so the checked and the sent command would differ."""
    for name, args in [
        ("LOGIN", (None, '"pw"')),
        ("LOGIN", ("user", None)),
        ("UID", ("SEARCH", "HEADER", None, '"x"')),
    ]:
        with pytest.raises(CommandRefused, match="unsupported type"):
            ro()._check_args(name, args)


@pytest.mark.parametrize(
    "args",
    [
        ("user", "pw"),  # unquoted password
        ("user", 'pw" EXTRA {5}'),
        ("user", '"x" {40}'),
        (b'"user\xff"', b'"pw"'),
        (b"user", b'"p\xffw"'),
        ("user", '"pé"'),
    ],
)
def test_login_password_must_be_a_quoted_ascii_string(args) -> None:
    with pytest.raises(CommandRefused):
        ro()._check("LOGIN", args)


@pytest.mark.parametrize("bad", [b"a\r\nb", b"a\nb", b"a\x00b"])
def test_literal_without_line_breaks(bad: bytes) -> None:
    g = ro("INBOX")
    g.literal = bad
    with pytest.raises(CommandRefused, match="control characters"):
        g._check_args("UID", ("SEARCH", "SUBJECT"))


def test_shape_helpers_refuse_a_trailing_newline() -> None:
    with pytest.raises(CommandRefused):
        parse_uidset("1\n")
    with pytest.raises(CommandRefused):
        check_fetch_items("(UID)\n")
    with pytest.raises(CommandRefused):
        check_search(("FROM", '"a"\n'), False)
    with pytest.raises(CommandRefused):
        check_search(("SINCE", "1-Dec-2026\n"), False)


READ_WIRE = {"CAPABILITY", "STARTTLS", "LOGIN", "LIST", "EXAMINE", "STATUS", "NOOP", "LOGOUT"}


def _assert_only_reads(lines: list[tuple[str | None, str]]) -> None:
    for _, line in lines:
        words = line.split()
        assert words[0].upper() in READ_WIRE | {"UID"}, line
        if words[0].upper() == "UID":
            assert words[1].upper() in ("SEARCH", "FETCH"), line


@pytest.mark.parametrize("cls", [GuardedIMAP4, TriageIMAP4])
def test_unbound_imaplib_methods_send_only_reads(bridge, cls, monkeypatch) -> None:
    """Bypass the stubs: call imaplib's own implementation of every refused method; _command must hold."""
    monkeypatch.setattr(imaplib, "Commands", dict(imaplib.Commands))  # xatom() registers its name globally
    bridge.add("a message")
    g = _connect(bridge, cls)
    try:
        before = len(bridge.log)
        for name in sorted(_public_methods() - ALLOWED_METHODS):
            try:
                getattr(imaplib.IMAP4, name)(g, *_dummy_args(getattr(imaplib.IMAP4, name)))
            except (CommandRefused, imaplib.IMAP4.error, TypeError, ValueError):
                pass
        _assert_only_reads(_sync(g, bridge, before))
        assert bridge.perma_deleted == []
        assert all(not m.seen and not m.flagged for m in bridge.msgs.values())
    finally:
        g.shutdown()


def test_open_cannot_reconnect_a_session(bridge) -> None:
    g = _connect(bridge, GuardedIMAP4)
    try:
        with pytest.raises(CommandRefused, match="reconnecting"):
            g.open("127.0.0.1", bridge.port)
        assert isinstance(g.sock, ssl.SSLSocket)
    finally:
        g.logout()


@pytest.mark.parametrize(
    "user,password",
    [
        ("u\r\nx1 SELECT INBOX", FakeBridge.PASSWORD),
        (FakeBridge.USER, "p\r\nx1 SELECT INBOX"),
        (FakeBridge.USER + "\x00", FakeBridge.PASSWORD),
        ("bob smith", FakeBridge.PASSWORD),  # refused where imaplib sends it unquoted; quoted (login fails) elsewhere
    ],
)
def test_login_through_imaplib_on_a_live_session(bridge, user: str, password: str) -> None:
    """Whatever this Python's imaplib does to LOGIN arguments, control characters never reach the socket."""
    g = GuardedIMAP4("127.0.0.1", bridge.port, timeout=5)
    try:
        g.starttls(ssl_context=pinned_context(bridge.cert_pem.decode()))
        before = len(bridge.log)
        refused: CommandRefused | None = None
        try:
            g.login(user, password)
        except CommandRefused as e:
            refused = e
        except imaplib.IMAP4.error:
            assert user == "bob smith"  # only the harmless quoted case may reach the server (and fail login)
        else:
            pytest.fail("login with a bad user name or password succeeded")
        if refused is not None:
            assert password not in str(refused)
            assert user not in str(refused)
            assert _sync(g, bridge, before) == []
        assert all("SELECT" not in line for _, line in bridge.log)
    finally:
        g.shutdown()


# -- review round 2 ------------------------------------------------------------------------


class _Sneaky(str):
    def __str__(self) -> str:
        return "(BODY[])"


def test_str_subclasses_and_non_ascii_lookalikes_refused() -> None:
    g = ro("INBOX")
    with pytest.raises(CommandRefused, match="unsupported type"):
        g._check_args("UID", ("FETCH", "1", _Sneaky("(UID)")))
    for args in [("FETCH", "1", "(UID FLAGſ)"), ("SEARCH", "UNſEEN"), ("ſEARCH", "ALL")]:
        with pytest.raises(CommandRefused, match="not ASCII"):
            g._check_args("UID", args)
    with pytest.raises(CommandRefused, match="unsupported type"):
        g._check_args("EXAMINE", (b'"INBOX"',))  # bytes only for LOGIN


def test_login_needs_a_verified_tls_context(bridge) -> None:
    g = GuardedIMAP4("127.0.0.1", bridge.port, timeout=5)
    try:
        g.starttls()  # imaplib's default context does not verify the certificate
        before = len(bridge.log)
        with pytest.raises(CommandRefused, match="verified TLS"):
            g.login(FakeBridge.USER, FakeBridge.PASSWORD)
        assert _sync(g, bridge, before) == []
    finally:
        g.shutdown()


@pytest.mark.parametrize("cls", [GuardedIMAP4, TriageIMAP4])
def test_imaplib_mutators_with_real_arguments_are_refused(bridge, cls, monkeypatch) -> None:
    """imaplib's own bodies of the mutating methods, with arguments they accept, on a live session."""
    monkeypatch.setattr(imaplib, "Commands", dict(imaplib.Commands))
    bridge.add("a message")
    g = _connect(bridge, cls)
    g.state = "SELECTED"  # as Session does after EXAMINE, so imaplib's own state checks let the calls through
    try:
        g.capabilities = (*g.capabilities, "ENABLE")
        before = len(bridge.log)
        calls = [
            lambda: imaplib.IMAP4.uid(g, "STORE", "1", "+FLAGS", "(\\Deleted)"),
            lambda: imaplib.IMAP4.uid(g, "MOVE", "1", '"Trash"'),
            lambda: imaplib.IMAP4.uid(g, "COPY", "1", '"Labels/Work"'),
            lambda: imaplib.IMAP4.uid(g, "EXPUNGE", "1"),
            lambda: imaplib.IMAP4.append(g, "INBOX", "(\\Seen)", None, b"Subject: x\r\n\r\nx"),
            lambda: imaplib.IMAP4.enable(g, "UTF8=ACCEPT"),
            lambda: imaplib.IMAP4.xatom(g, "XCUSTOM", "1"),
        ]
        if hasattr(imaplib.IMAP4, "idle"):

            def idle() -> None:
                with imaplib.IMAP4.idle(g):
                    pass

            calls.append(idle)
        for call in calls:
            with pytest.raises(CommandRefused):
                call()
            assert g.literal is None
        assert _sync(g, bridge, before) == []
    finally:
        g.logout()
