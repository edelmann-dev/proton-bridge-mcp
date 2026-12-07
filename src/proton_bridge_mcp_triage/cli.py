"""The full build's command line: the read-only command line plus the triage mode.

Adds the mode question to ``setup``, the ``mode`` command, the audit log to ``status``, and serves the
triage tools when the config enables triage mode. In read-only mode it serves exactly what the
read-only build serves, with the read-only guard.
"""

from __future__ import annotations

import argparse
import logging
from typing import TYPE_CHECKING

from proton_bridge_mcp import cli as base
from proton_bridge_mcp import credentials
from proton_bridge_mcp.client import Session
from proton_bridge_mcp.config import (
    Config,
    ConfigError,
    audit_log_path,
    load_config,
    refuse_if_managed,
    save_config,
)

from .audit import AuditLog
from .settings import WRITE_TOOLS, Mode, mode_of, settings_of, with_mode

if TYPE_CHECKING:
    from mcp.server import MCPServer

# Like the read-only build's own logger: INFO, while third-party loggers stay at WARNING (see _configure_logging).
logging.getLogger("proton_bridge_mcp_triage").setLevel(logging.INFO)


def _choose_triage(existing: Config | None) -> dict[str, object]:
    triage = base._yes(
        "\nEnable triage mode? Claude could then mark read/unread, star, label, archive and move to Trash "
        "(always reversible; never send, never delete permanently).",
        default=mode_of(existing) is Mode.TRIAGE if existing else False,
    )
    return {**(existing.triage if existing else {}), "enabled": triage}


def _status_lines(cfg: Config) -> list[str]:
    s = settings_of(cfg)
    lines = [f"mode:      {s.mode.value}"]
    if s.mode is Mode.TRIAGE:
        all_tools = s.tools == set(WRITE_TOOLS)
        lines.append(f"tools:     {'all write tools' if all_tools else ', '.join(sorted(s.tools)) or 'none'}")
        if s.allowed_labels is not None:
            listed = ", ".join(sorted(s.allowed_labels))
            lines.append(f"labels:    {'only ' + listed if listed else 'none'}")
        if not s.audit_subjects:
            lines.append("audit:     without subjects")
    return lines


def _status_tail(cfg: Config) -> list[str]:
    return [f"audit log: {audit_log_path()}"]


def _server(cfg: Config | None, pem: str | None, problem: str | None) -> MCPServer:
    if problem is not None or cfg is None or pem is None or mode_of(cfg) is not Mode.TRIAGE:
        return base._read_only_server(cfg, pem, problem)
    if not settings_of(cfg).tools:  # triage mode with no write tool enabled: the read-only server, nothing more
        logging.getLogger(__name__).info("triage mode with no write tools enabled: serving the read tools only")
        return base._read_only_server(cfg, pem, None, read_only_build=False)
    from .server import build_server
    from .tools import TriageMailer

    mailer = TriageMailer(cfg, pem, credentials.provider(cfg), audit=AuditLog())
    logging.getLogger(__name__).info("starting in triage mode (write tools registered)")
    return build_server(lambda: mailer, Mode.TRIAGE, settings_of(cfg).tools)


def cmd_mode(args: argparse.Namespace) -> int:
    try:
        refuse_if_managed()
        cfg = load_config()
        mode_of(cfg)  # refuse to rewrite a [triage] table that is invalid
    except ConfigError as e:
        base._err(str(e))
        return 1
    new = Mode(args.mode)
    save_config(with_mode(cfg, new))
    print(f"mode: {new.value} (restart Claude Desktop / start a new Claude Code session to apply)")
    return 0


def _add_commands(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p_mode = sub.add_parser("mode", help="switch between read-only and triage")
    p_mode.add_argument("mode", choices=[m.value for m in Mode])
    p_mode.set_defaults(func=cmd_mode)


def _session(cfg: Config, pem: str) -> Session:
    """The login test uses the session the server would use: the write session in triage mode with tools."""
    from .client import WriteSession

    provider = credentials.provider(cfg)
    s = settings_of(cfg)
    if s.mode is Mode.TRIAGE and s.tools:
        return WriteSession(cfg, pem, provider)
    return Session(cfg, pem, provider)


FULL = base.Build(
    make_session=_session,
    prog="proton-bridge-mcp",
    validate=mode_of,
    choose_triage=_choose_triage,
    status_lines=_status_lines,
    status_tail=_status_tail,
    make_server=_server,
    add_commands=_add_commands,
    setup_help="interactive: pin Bridge's cert, store the password, choose the mode",
)


def main(argv: list[str] | None = None) -> int:
    return base.main(argv, FULL)
