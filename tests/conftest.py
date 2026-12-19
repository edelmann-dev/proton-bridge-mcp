from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from proton_bridge_mcp.client import Session
from proton_bridge_mcp.config import Config
from proton_bridge_mcp.content import parse_headers
from proton_bridge_mcp.tls import fingerprint_pem
from proton_bridge_mcp.tools import Mailer
from proton_bridge_mcp_triage.audit import AuditLog
from proton_bridge_mcp_triage.client import WriteSession
from proton_bridge_mcp_triage.settings import Mode
from proton_bridge_mcp_triage.tools import TriageMailer, WriteRef

from .fakebridge import FakeBridge


@pytest.fixture(autouse=True)
def no_default_credential_source(monkeypatch: pytest.MonkeyPatch) -> None:
    """Behave like Linux everywhere (CI runs there): no platform default for the password source."""
    from proton_bridge_mcp import credentials

    monkeypatch.setattr(credentials, "default_source", lambda: None)


NO_PASSWORD_FILE = "/nonexistent/proton-bridge-mcp-test/bridge-password"


@pytest.fixture
def bridge() -> Iterator[FakeBridge]:
    b = FakeBridge().start()
    yield b
    b.stop()


def make_cfg(bridge: FakeBridge, mode: Mode) -> Config:
    pem = bridge.cert_pem.decode()
    return Config(
        username=FakeBridge.USER,
        port=bridge.port,
        cert_fingerprint=fingerprint_pem(pem),
        credential_source="file",
        credential_file=NO_PASSWORD_FILE,  # tests that log in through the source pass their own file
        triage={"enabled": mode is Mode.TRIAGE},
    )


def password(_: str) -> str:
    return FakeBridge.PASSWORD


class Sessions:
    """Session factory that keeps every session, so tests can inspect what the client sent."""

    def __init__(self, cfg: Config, pem: str, cls: type[Session] = Session) -> None:
        self.cfg, self.pem, self.cls = cfg, pem, cls
        self.sessions: list[Session] = []

    def __call__(self) -> Session:
        s = self.cls(self.cfg, self.pem, password)
        self.sessions.append(s)
        return s

    @property
    def sent(self) -> list[tuple[str, ...]]:
        return [c for s in self.sessions if s._sent_log is not None for c in s._sent_log]


def make_mailer(bridge: FakeBridge, mode: Mode, tmp_path: Path) -> tuple[Mailer, Sessions]:
    """Read-only mode: the read-only Mailer on read-only sessions. Triage: the full build's TriageMailer."""
    cfg = make_cfg(bridge, mode)
    pem = bridge.cert_pem.decode()
    if mode is Mode.READ_ONLY:
        sessions = Sessions(cfg, pem)
        return Mailer(cfg, pem, password, session_factory=sessions), sessions
    sessions = Sessions(cfg, pem, WriteSession)
    mailer = TriageMailer(
        cfg,
        pem,
        password,
        audit=AuditLog(tmp_path / "audit.jsonl"),
        session_factory=sessions,  # type: ignore[arg-type]
    )
    return mailer, sessions


@pytest.fixture
def ro(bridge: FakeBridge, tmp_path: Path) -> tuple[Mailer, Sessions]:
    return make_mailer(bridge, Mode.READ_ONLY, tmp_path)


@pytest.fixture
def triage(bridge: FakeBridge, tmp_path: Path) -> tuple[Mailer, Sessions]:
    return make_mailer(bridge, Mode.TRIAGE, tmp_path)


def write_ref(bridge: FakeBridge, folder: str, gid: str) -> WriteRef:
    """A write tool ref to a fake-Bridge message, with its subject and sender as search_messages shows them."""
    h = parse_headers(bridge.msgs[gid].raw)
    return WriteRef(
        subject=h["subject"],
        sender=", ".join(h["from"]),
        folder=folder,
        uidvalidity=bridge.mailboxes[FakeBridge._wire(folder)].uidvalidity,
        uid=bridge.uid(folder, gid),
    )
