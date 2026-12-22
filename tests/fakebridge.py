"""A small fake of Proton Mail Bridge's IMAP server, for tests.

It speaks enough IMAP4rev1 (+ STARTTLS, UIDPLUS, MOVE) for this project and
models the Bridge/gluon semantics that matter for safety:

* one real folder per message, any number of labels (``Labels/...``), Starred = \\Flagged;
* MOVE = label target, then unlabel source if the source is a label or the target a folder;
* COPY = add label; EXPUNGE = remove from that mailbox;
* removing a message from Trash/Drafts when it has no other folder or label **permanently deletes it**;
* MOVE/COPY into a mailbox that already holds the message first removes it there (gluon);
* CLOSE expunges \\Deleted messages in a SELECTed mailbox;
* every message carries ``X-Pm-Gluon-Id``.

Every command line received is recorded in ``log`` (LOGIN arguments redacted).
"""

from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import re
import ssl
import threading
import uuid
from dataclasses import dataclass, field
from email import policy
from email.parser import Parser

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

FOLDERISH = {"INBOX", "Archive", "Trash", "Spam", "Sent", "Drafts"}
SPECIAL = {
    "Trash": "\\Trash",
    "Spam": "\\Junk",
    "Archive": "\\Archive",
    "Sent": "\\Sent",
    "Drafts": "\\Drafts",
    "Starred": "\\Flagged",
    "All Mail": "\\All",
}


def make_bridge_like_cert() -> tuple[bytes, bytes]:
    """Self-signed, CA:TRUE, SAN IP:127.0.0.1 - the shape of Bridge's certificate."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Fake Bridge"),
            x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1"),
        ]
    )
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(True, False, True, False, False, True, False, False, False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return cert_pem, key_pem


@dataclass
class Msg:
    gid: str
    raw: bytes
    folder: str | None
    labels: set[str] = field(default_factory=set)
    seen: bool = False
    flagged: bool = False
    internaldate: str = "06-Dec-2026 10:00:00 +0000"

    def header(self, name: str) -> str:
        msg = Parser(policy=policy.compat32).parsestr(self.raw.decode("utf-8", "replace"), headersonly=True)
        return str(msg.get(name) or "")


@dataclass
class Mbox:
    name: str
    attrs: tuple[str, ...]
    uidvalidity: int
    next_uid: int = 1
    uid_of: dict[str, int] = field(default_factory=dict)
    deleted: set[str] = field(default_factory=set)


def build_raw(
    gid: str,
    subject: str,
    sender: str,
    to: str,
    body: str,
    *,
    html: bool = False,
    attachment: bool = False,
    message_id: str | None = None,
    date: str = "Sat, 05 Dec 2026 10:00:00 +0000",
) -> bytes:
    mid = message_id if message_id is not None else f"<{gid}@example.test>"
    headers = [
        f"X-Pm-Gluon-Id: {gid}",
        f"From: {sender}",
        f"To: {to}",
        f"Subject: {subject}",
        f"Date: {date}",
    ]
    if mid:
        headers.append(f"Message-ID: {mid}")
    headers.append("MIME-Version: 1.0")
    if attachment:
        headers.append('Content-Type: multipart/mixed; boundary="b1"')
        ctype = "text/html" if html else "text/plain"
        parts = (
            f"--b1\r\nContent-Type: {ctype}; charset=utf-8\r\n\r\n{body}\r\n"
            '--b1\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename="invoice.pdf"\r\n'
            "Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQKJcfsj6IK\r\n--b1--\r\n"
        )
        return ("\r\n".join(headers) + "\r\n\r\n" + parts).encode()
    headers.append(f"Content-Type: {'text/html' if html else 'text/plain'}; charset=utf-8")
    return ("\r\n".join(headers) + "\r\n\r\n" + body + "\r\n").encode()


class FakeBridge:
    USER = "user@proton.test"
    PASSWORD = "bridge-pass-123"

    def __init__(self) -> None:
        self.cert_pem, self._key_pem = make_bridge_like_cert()
        self.mailboxes: dict[str, Mbox] = {}
        self.msgs: dict[str, Msg] = {}
        self.perma_deleted: list[str] = []
        self.log: list[tuple[str | None, str]] = []
        self.lock = threading.RLock()
        self.copyuid = True
        self.port = 0
        self._loop: asyncio.AbstractEventLoop | None = None
        self._server: asyncio.base_events.Server | None = None
        self._thread: threading.Thread | None = None
        uv = 1000
        for name in [
            "INBOX",
            "Drafts",
            "Sent",
            "Starred",
            "Archive",
            "Spam",
            "Trash",
            "All Mail",
            "Folders",
            "Labels",
            "Folders/Projects",
            "Labels/Work",
            "Labels/Ünïcode",
        ]:
            attrs: tuple[str, ...]
            if name in ("Folders", "Labels"):
                attrs = ("\\Noselect", "\\HasChildren")
            elif name in SPECIAL:
                attrs = ("\\HasNoChildren", SPECIAL[name])
            else:
                attrs = ("\\HasNoChildren",)
            uv += 1
            self.mailboxes[self._wire(name)] = Mbox(name=self._wire(name), attrs=attrs, uidvalidity=uv)

    # -- data -------------------------------------------------------------

    @staticmethod
    def _wire(name: str) -> str:
        from proton_bridge_mcp.imap_text import mutf7_encode

        return mutf7_encode(name)

    def add(
        self,
        subject: str,
        *,
        folder: str = "INBOX",
        labels: tuple[str, ...] = (),
        seen: bool = False,
        flagged: bool = False,
        sender: str = "Alice <alice@example.test>",
        to: str = "user@proton.test",
        body: str = "Hello there.",
        internaldate: str = Msg.internaldate,
        **kw: object,
    ) -> str:
        gid = str(uuid.uuid4())
        raw = build_raw(gid, subject, sender, to, body, **kw)  # type: ignore[arg-type]
        with self.lock:
            self.msgs[gid] = Msg(
                gid=gid,
                raw=raw,
                folder=self._wire(folder),
                labels={self._wire(lb) for lb in labels},
                seen=seen,
                flagged=flagged,
                internaldate=internaldate,
            )
        return gid

    def members(self, mbox: str) -> set[str]:
        out = set()
        for m in self.msgs.values():
            if mbox == "All Mail":
                out.add(m.gid)
            elif mbox == "Starred":
                if m.flagged:
                    out.add(m.gid)
            elif mbox.startswith("Labels/"):
                if mbox in m.labels:
                    out.add(m.gid)
            elif m.folder == mbox:
                out.add(m.gid)
        return out

    def sync(self, mbox: str) -> Mbox:
        mb = self.mailboxes[mbox]
        now = self.members(mbox)
        for gid in list(mb.uid_of):
            if gid not in now:
                del mb.uid_of[gid]
                mb.deleted.discard(gid)
        for gid in sorted(now - set(mb.uid_of), key=lambda g: list(self.msgs).index(g)):
            mb.uid_of[gid] = mb.next_uid
            mb.next_uid += 1
        return mb

    def uid(self, mbox: str, gid: str) -> int:
        with self.lock:
            return self.sync(self._wire(mbox)).uid_of[gid]

    def where(self, gid: str) -> set[str]:
        with self.lock:
            return {name for name in self.mailboxes if name not in ("Folders", "Labels") and gid in self.members(name)}

    # -- Bridge semantics -------------------------------------------------

    def _is_folderish(self, mbox: str) -> bool:
        return mbox in FOLDERISH or mbox.startswith("Folders/")

    def label_add(self, gid: str, mbox: str) -> None:
        m = self.msgs[gid]
        if mbox == "All Mail":
            raise ValueError("operation not allowed")
        if mbox == "Starred":
            m.flagged = True
        elif mbox.startswith("Labels/"):
            m.labels.add(mbox)
        else:
            m.folder = mbox

    def unlabel(self, gid: str, mbox: str) -> None:
        m = self.msgs[gid]
        if mbox == "Starred":
            m.flagged = False
        elif mbox.startswith("Labels/"):
            m.labels.discard(mbox)
        elif m.folder == mbox:
            m.folder = None

    def remove_from_mailbox(self, gid: str, mbox: str) -> None:
        if mbox == "All Mail":
            raise ValueError("operation not allowed")
        self.unlabel(gid, mbox)
        m = self.msgs[gid]
        if mbox in ("Trash", "Drafts") and m.folder is None and not m.labels:
            del self.msgs[gid]
            self.perma_deleted.append(gid)

    def move(self, gid: str, src: str, dst: str) -> None:
        if gid in self.members(dst):
            self.remove_from_mailbox(gid, dst)
            if gid not in self.msgs:
                return
        self.label_add(gid, dst)
        if (src.startswith("Labels/") or self._is_folderish(dst) or src == "Starred") and src != dst:
            self.unlabel(gid, src)

    def copy(self, gid: str, dst: str) -> None:
        if gid in self.members(dst):
            self.remove_from_mailbox(gid, dst)
            if gid not in self.msgs:
                return
        self.label_add(gid, dst)

    # -- server -----------------------------------------------------------

    def start(self) -> FakeBridge:
        ready = threading.Event()

        def run() -> None:
            loop = asyncio.new_event_loop()
            self._loop = loop
            asyncio.set_event_loop(loop)
            self._server = loop.run_until_complete(asyncio.start_server(self._handle, "127.0.0.1", 0))
            self.port = self._server.sockets[0].getsockname()[1]
            ready.set()
            loop.run_forever()

        self._thread = threading.Thread(target=run, daemon=True)
        self._thread.start()
        ready.wait(5)
        return self

    def stop(self) -> None:
        if self._loop and self._server:
            self._loop.call_soon_threadsafe(self._server.close)
            self._loop.call_soon_threadsafe(self._loop.stop)

    def server_ssl_context(self) -> ssl.SSLContext:
        import os
        import tempfile

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with tempfile.NamedTemporaryFile("wb", delete=False, suffix=".pem") as f:
            f.write(self.cert_pem + self._key_pem)
            path = f.name
        try:
            ctx.load_cert_chain(path)
        finally:
            os.unlink(path)
        return ctx

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        st = {"tls": False, "auth": False, "selected": None, "rw": False}

        async def send(data: bytes | str) -> None:
            writer.write(data.encode() if isinstance(data, str) else data)
            await writer.drain()

        await send(
            "* OK [CAPABILITY AUTH=PLAIN ID IDLE IMAP4rev1 MOVE STARTTLS UIDPLUS UNSELECT] Fake Bridge ready\r\n"
        )
        try:
            while True:
                line = await reader.readline()
                if not line:
                    return
                literals: list[bytes] = []
                while True:
                    m = re.search(rb"\{(\d+)\}\r\n$", line)
                    if not m:
                        break
                    await send("+ go ahead\r\n")
                    lit = await reader.readexactly(int(m.group(1)))
                    literals.append(lit)
                    line = line[: m.start()] + b"\x00LIT%d\x00" % (len(literals) - 1) + await reader.readline()
                text = line.decode("utf-8", "replace").rstrip("\r\n")
                tag, _, rest = text.partition(" ")
                cmd, _, args = rest.partition(" ")
                cmd = cmd.upper()
                with self.lock:
                    logged = f"{cmd}" if cmd == "LOGIN" else rest
                    self.log.append((st["selected"], logged))
                if cmd == "STARTTLS":
                    await send(f"{tag} OK begin TLS\r\n")
                    await writer.start_tls(self.server_ssl_context())
                    st["tls"] = True
                    continue
                with self.lock:
                    out = self._dispatch(tag, cmd, args, literals, st)
                await send(out)
                if cmd == "LOGOUT":
                    writer.close()
                    return
        except (ConnectionError, asyncio.IncompleteReadError, ssl.SSLError):
            return

    # -- command handling (called with the lock held) ----------------------

    def _dispatch(self, tag: str, cmd: str, args: str, literals: list[bytes], st: dict) -> str | bytes:
        def ok(msg: str = "done") -> str:
            return f"{tag} OK {msg}\r\n"

        if cmd == "CAPABILITY":
            return "* CAPABILITY AUTH=PLAIN ID IDLE IMAP4rev1 STARTTLS\r\n" + ok()
        if cmd == "NOOP":
            return ok()
        if cmd == "LOGOUT":
            return "* BYE\r\n" + ok()
        if cmd == "LOGIN":
            toks = _tokens(args, literals)
            if not st["tls"]:
                return f"{tag} NO TLS required\r\n"
            if toks == [self.USER, self.PASSWORD]:
                st["auth"] = True
                return ok("[CAPABILITY IMAP4rev1 IDLE MOVE UIDPLUS UNSELECT ID] logged in")
            return f"{tag} NO [AUTHENTICATIONFAILED] invalid credentials\r\n"
        if not st["auth"]:
            return f"{tag} NO not authenticated\r\n"
        if cmd == "LIST":
            out = ""
            for mb in self.mailboxes.values():
                out += f'* LIST ({" ".join(mb.attrs)}) "/" "{mb.name}"\r\n'
            return out + ok()
        if cmd == "STATUS":
            name = _tokens(args, literals)[0]
            if name not in self.mailboxes:
                return f"{tag} NO no such mailbox\r\n"
            members = self.members(name)
            unseen = sum(1 for g in members if not self.msgs[g].seen)
            return f'* STATUS "{name}" (MESSAGES {len(members)} UNSEEN {unseen})\r\n' + ok()
        if cmd in ("SELECT", "EXAMINE"):
            name = _tokens(args, literals)[0]
            mb = self.mailboxes.get(name)
            if mb is None or "\\Noselect" in mb.attrs:
                st["selected"] = None
                return f"{tag} NO no such mailbox\r\n"
            self.sync(name)
            st["selected"], st["rw"] = name, cmd == "SELECT"
            return (
                "* FLAGS (\\Seen \\Flagged \\Deleted \\Draft \\Answered)\r\n"
                f"* {len(mb.uid_of)} EXISTS\r\n* 0 RECENT\r\n"
                f"* OK [UIDVALIDITY {mb.uidvalidity}] UIDs valid\r\n* OK [UIDNEXT {mb.next_uid}] next\r\n"
                + ok(f"[{'READ-WRITE' if st['rw'] else 'READ-ONLY'}] selected")
            )
        if cmd in ("UNSELECT",):
            st["selected"] = None
            return ok()
        if cmd in ("CLOSE", "EXPUNGE"):
            name = st["selected"]
            if name is None:
                return f"{tag} BAD no mailbox\r\n"
            if st["rw"]:
                self._expunge(name, None)
            if cmd == "CLOSE":
                st["selected"] = None
            return ok()
        if cmd == "UID":
            sub, _, rest = args.partition(" ")
            return self._uid(tag, sub.upper(), rest, literals, st)
        if cmd in (
            "APPEND",
            "CREATE",
            "DELETE",
            "RENAME",
            "SUBSCRIBE",
            "UNSUBSCRIBE",
            "STORE",
            "COPY",
            "MOVE",
            "FETCH",
            "SEARCH",
        ):
            return ok(f"{cmd} accepted by fake (should never be sent)")
        return f"{tag} BAD unknown command\r\n"

    def _expunge(self, name: str, uids: set[int] | None) -> list[int]:
        mb = self.sync(name)
        gone = []
        for gid in list(mb.deleted):
            uid = mb.uid_of.get(gid)
            if uid is None or (uids is not None and uid not in uids):
                continue
            self.remove_from_mailbox(gid, name)
            gone.append(uid)
        self.sync(name)
        return gone

    def _uid(self, tag: str, sub: str, rest: str, literals: list[bytes], st: dict) -> str | bytes:
        name = st["selected"]
        if name is None:
            return f"{tag} BAD no mailbox selected\r\n"
        mb = self.sync(name)
        by_uid = {u: g for g, u in mb.uid_of.items()}
        ordered = sorted(by_uid)
        seq = {u: i + 1 for i, u in enumerate(ordered)}

        def uids_of(spec: str) -> list[int]:
            out: list[int] = []
            for part in spec.split(","):
                if ":" in part:
                    a, b = part.split(":")
                    lo = int(a) if a != "*" else (ordered[-1] if ordered else 0)
                    hi = int(b) if b != "*" else (ordered[-1] if ordered else 0)
                    out += [u for u in ordered if min(lo, hi) <= u <= max(lo, hi)]
                elif part == "*":
                    out += ordered[-1:]
                else:
                    out.append(int(part))
            return [u for u in out if u in by_uid]

        if sub == "SEARCH":
            toks = _tokens(rest, literals)
            hits = [u for u in ordered if self._match(self.msgs[by_uid[u]], toks, mb)]
            return (
                f"* SEARCH {' '.join(map(str, hits))}\r\n".replace("SEARCH \r", "SEARCH\r")
                + f"{tag} OK search done\r\n"
            )
        if sub == "FETCH":
            spec, _, items = rest.partition(" ")
            data = b""
            for u in uids_of(spec):
                data += self._fetch(seq[u], u, self.msgs[by_uid[u]], items, mb)
            return data + f"{tag} OK fetch done\r\n".encode()
        if not st["rw"]:
            return f"{tag} NO mailbox is read-only\r\n"
        if sub == "STORE":
            spec, op, flags = rest.split(" ", 2)
            for u in uids_of(spec):
                m = self.msgs[by_uid[u]]
                add = op.startswith("+")
                for fl in flags.strip("()").split():
                    if fl == "\\Seen":
                        m.seen = add
                    elif fl == "\\Flagged":
                        m.flagged = add
                    elif fl == "\\Deleted":
                        (mb.deleted.add if add else mb.deleted.discard)(m.gid)
            return f"{tag} OK store done\r\n"
        if sub in ("COPY", "MOVE"):
            spec, _, dst = rest.partition(" ")
            dst = _tokens(dst, literals)[0]
            if dst not in self.mailboxes:
                return f"{tag} NO [TRYCREATE] no such mailbox\r\n"
            src_uids = uids_of(spec)
            moved_gids = [by_uid[u] for u in src_uids]
            try:
                for g in moved_gids:
                    (self.move(g, name, dst) if sub == "MOVE" else self.copy(g, dst))
            except ValueError as e:
                return f"{tag} NO {e}\r\n"
            dmb = self.sync(dst)
            self.sync(name)
            new = [dmb.uid_of[g] for g in moved_gids if g in dmb.uid_of]
            code = (
                f"[COPYUID {dmb.uidvalidity} {','.join(map(str, src_uids))} {','.join(map(str, new))}] "
                if self.copyuid and new
                else ""
            )
            if sub == "MOVE":
                pre = f"* OK {code}moved\r\n" if code else ""
                return pre + f"{tag} OK move done\r\n"
            return f"{tag} OK {code}copy done\r\n"
        if sub == "EXPUNGE":
            self._expunge(name, set(uids_of(rest.strip())))
            return f"{tag} OK expunge done\r\n"
        return f"{tag} BAD unknown UID command\r\n"

    def _match(self, m: Msg, toks: list[str], mb: Mbox) -> bool:
        i = 0
        while i < len(toks):
            t = toks[i].upper()
            if t == "CHARSET":
                i += 2
                continue
            if t == "ALL":
                i += 1
            elif t == "UNSEEN":
                if m.seen:
                    return False
                i += 1
            elif t == "SEEN":
                if not m.seen:
                    return False
                i += 1
            elif t in ("FROM", "TO", "SUBJECT"):
                if toks[i + 1].lower() not in m.header(t.capitalize() if t != "TO" else "To").lower():
                    return False
                i += 2
            elif t in ("TEXT", "BODY"):
                if toks[i + 1].lower() not in m.raw.decode("utf-8", "replace").lower():
                    return False
                i += 2
            elif t == "HEADER":
                if toks[i + 2].lower() not in m.header(toks[i + 1]).lower():
                    return False
                i += 3
            elif t in ("SINCE", "BEFORE"):
                i += 2  # dates: everything is "now" in the fake
            elif t == "UID":
                if mb.uid_of.get(m.gid) not in {int(x) for x in toks[i + 1].split(",")}:
                    return False
                i += 2
            else:
                raise ValueError(f"unsupported search key {t}")
        return True

    def _fetch(self, n: int, uid: int, m: Msg, items: str, mb: Mbox) -> bytes:
        parts = [f"UID {uid}"]
        flags = (
            (["\\Seen"] if m.seen else [])
            + (["\\Flagged"] if m.flagged else [])
            + (["\\Deleted"] if m.gid in mb.deleted else [])
        )
        literal: bytes | None = None
        section = ""
        up = items.upper()
        if "RFC822.SIZE" in up:
            parts.append(f"RFC822.SIZE {len(m.raw)}")
        if "INTERNALDATE" in up:
            parts.append(f'INTERNALDATE "{m.internaldate}"')
        body = re.search(r"BODY(\.PEEK)?\[([^\]]*)\]", items, re.IGNORECASE)
        if body:
            peek = bool(body.group(1))
            sec = body.group(2)
            if not sec:
                literal = m.raw
            elif sec.upper().startswith("HEADER.FIELDS"):
                wanted = {h.upper() for h in re.findall(r"[\w-]+", sec[len("HEADER.FIELDS") :])}
                head = m.raw.split(b"\r\n\r\n", 1)[0].decode()
                fields = re.split(r"\r\n(?![ \t])", head)  # whole fields, with their folded lines
                keep = [f for f in fields if f.split(":", 1)[0].upper() in wanted]
                literal = ("\r\n".join(keep) + "\r\n\r\n").encode()
            else:
                literal = m.raw
            section = f"BODY[{sec}]"
            if not peek:
                m.seen = True
                flags = ["\\Seen", *[f for f in flags if f != "\\Seen"]]
        elif re.search(r"\bRFC822(\.TEXT)?\b(?!\.)", up):
            literal = m.raw
            section = "RFC822"
            m.seen = True
        if "FLAGS" in up:
            parts.append(f"FLAGS ({' '.join(flags)})")
        head = f"* {n} FETCH ({' '.join(parts)}"
        if literal is not None:
            return (head + f" {section} {{{len(literal)}}}\r\n").encode() + literal + b")\r\n"
        return (head + ")\r\n").encode()


def _tokens(s: str, literals: list[bytes]) -> list[str]:
    out: list[str] = []
    i = 0
    while i < len(s):
        c = s[i]
        if c == " ":
            i += 1
        elif c == '"':
            j = i + 1
            buf = ""
            while s[j] != '"':
                if s[j] == "\\":
                    j += 1
                buf += s[j]
                j += 1
            out.append(buf)
            i = j + 1
        elif c == "\x00":
            j = s.index("\x00", i + 1)
            out.append(literals[int(s[i + 4 : j])].decode("utf-8"))
            i = j + 1
        elif c == "(":
            depth, j = 0, i
            while True:
                depth += s[j] == "("
                depth -= s[j] == ")"
                j += 1
                if depth == 0:
                    break
            out.append(s[i:j])
            i = j
        else:
            j = i
            while j < len(s) and s[j] not in ' "':
                j += 1
            out.append(s[i:j])
            i = j
    return out
