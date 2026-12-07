"""Command line: ``serve`` (the MCP server, stdio), ``setup``, ``repin``, ``status``.

This is the read-only build's command line. The full build reuses it and passes a ``Build`` with its
differences (the mode question in setup, the triage server, the ``mode`` command); this module never
imports the full build.
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import __version__, keychain
from .config import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    Config,
    ConfigError,
    cert_path,
    check_writable,
    config_path,
    load_config,
    prog,
    require_loopback,
    save_config,
    set_prog,
)
from .tls import fetch_presented_cert, fingerprint_pem

if TYPE_CHECKING:
    from mcp.server import MCPServer


def _read_only_server(cfg: Config | None, pem: str | None, problem: str | None) -> MCPServer:
    """The read-only server; with ``problem`` set, every call explains that setup is needed."""
    from .server import build_server
    from .tools import Mailer

    if problem is not None:

        def not_set_up() -> Mailer:
            raise ConfigError(problem)

        return build_server(not_set_up, name=prog())
    assert cfg is not None and pem is not None
    if cfg.triage.get("enabled") is True:
        logging.getLogger(__name__).warning(
            "config enables triage mode; this read-only build has no write tools and ignores [triage]"
        )
    mailer = Mailer(cfg, pem, keychain.get_password)
    logging.getLogger(__name__).info("starting in read-only mode")
    return build_server(lambda: mailer, name=prog())


def _read_only_status(cfg: Config) -> list[str]:
    note = " (config enables triage; this build ignores it)" if cfg.triage.get("enabled") is True else ""
    return [f"mode:      read-only, this build has no write tools{note}"]


@dataclass(frozen=True)
class Build:
    """What differs between the read-only build's command line and the full build's."""

    # the command users run (help, hints in messages)
    prog: str = "proton-bridge-mcp-readonly"
    # checks of settings only this build acts on (raises ConfigError); the read-only build has none
    validate: Callable[[Config], object] = field(default=lambda cfg: None)
    # setup: the [triage] table to save; None keeps the existing table as written (empty if new)
    choose_triage: Callable[[Config | None], Mapping[str, Any]] | None = None
    # status: lines describing the mode, and lines printed last
    status_lines: Callable[[Config], list[str]] = _read_only_status
    status_tail: Callable[[Config], list[str]] = field(default=lambda cfg: [])
    setup_help: str = "interactive: pin Bridge's cert, store the password"
    # serve: the MCP server for a loaded config, or for "not set up" (cfg/pem None, problem set)
    make_server: Callable[[Config | None, str | None, str | None], MCPServer] = _read_only_server
    # extra subcommands: called with the subparsers object
    add_commands: Callable[[argparse._SubParsersAction[argparse.ArgumentParser]], None] = field(
        default=lambda sub: None
    )


READ_ONLY = Build()


def _err(msg: str) -> None:
    print(msg, file=sys.stderr)


def _ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    answer = input(f"{prompt}{suffix}: ").strip()
    return answer or default


def _yes(prompt: str, default: bool = False) -> bool:
    hint = "Y/n" if default else "y/N"
    answer = input(f"{prompt} [{hint}]: ").strip().lower()
    if not answer:
        return default
    return answer in ("y", "yes")


def _write_pem(pem: str) -> Path:
    path = cert_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(pem, encoding="ascii")
    tmp.chmod(0o600)
    tmp.replace(path)
    return path


def _pin(host: str, port: int, old_fingerprint: str | None) -> tuple[str, str] | None:
    """Fetch and show Bridge's certificate; return (PEM, fingerprint) if the user trusts it.

    Nothing is written here: the caller installs the PEM together with the config (``_commit``).
    """
    print(f"\nConnecting to Bridge at {host}:{port} to read its TLS certificate (no credentials are sent)...")
    pem = fetch_presented_cert(host, port)
    fp = fingerprint_pem(pem)
    print(f"Bridge certificate SHA-256 fingerprint:\n  {fp}")
    if old_fingerprint and old_fingerprint != fp:
        print(f"Previously pinned:\n  {old_fingerprint}")
    elif old_fingerprint == fp:
        print("This is the certificate already pinned.")
    print(
        "To double-check, export Bridge's certificate (Bridge > Settings > Advanced > Export TLS certificates) "
        "and run: openssl x509 -noout -fingerprint -sha256 -in cert.pem"
    )
    if not _yes("Trust and pin this certificate?", default=True):
        return None
    return pem, fp


def _commit(cfg: Config, pem: str) -> None:
    """Install the pinned certificate and the config together; keep the old pair if saving fails.

    save_config replaces the file atomically, so on failure the old config is still intact; only the
    certificate (written first) needs rolling back.
    """
    old_pem = cert_path().read_text(encoding="ascii") if cert_path().exists() else None
    _write_pem(pem)
    try:
        save_config(cfg)
    except BaseException:
        try:
            if old_pem is not None:
                _write_pem(old_pem)
            else:
                cert_path().unlink(missing_ok=True)
        except OSError as e:
            _err(f"warning: could not restore the previous certificate: {e}")
        raise
    print(f"Pinned certificate: {cert_path()}\nConfig: {config_path()}")


def cmd_setup(_: argparse.Namespace, build: Build = READ_ONLY) -> int:
    if not sys.stdin.isatty():
        _err("setup is interactive; run it in a terminal.")
        return 2
    try:
        existing: Config | None = load_config()
    except ConfigError as e:
        existing = None
        if config_path().exists():
            _err(f"warning: the existing config can't be read ({e}); setup will write a new one.")
    if existing is not None:
        try:
            build.validate(existing)
        except ConfigError as e:  # setup is how such a config gets repaired: start that part afresh
            _err(f"warning: {e}; setup replaces the [triage] settings.")
            existing = replace(existing, triage={})
        try:
            check_writable(existing)  # before any prompt: never fail after the Keychain step
        except ConfigError as e:
            _err(f"The existing config can't be written back unchanged ({e}). Fix {config_path()} first.")
            return 1

    print(f"{prog()} {__version__} setup\n")
    print("You need Proton Mail Bridge running and its IMAP settings at hand:")
    print("Bridge > your account > Mailbox details (or 'Configure email client').\n")
    host = DEFAULT_HOST
    port = int(_ask("Bridge IMAP port", str(existing.port if existing else DEFAULT_PORT)))
    require_loopback(host)

    pinned = _pin(host, port, existing.cert_fingerprint if existing else None)
    if pinned is None:
        _err("Not pinned; setup stopped. Nothing was changed.")
        return 1
    pem, fp = pinned

    username = _ask("Bridge IMAP username (usually your Proton address)", existing.username if existing else "")
    if not username:
        _err("A username is required.")
        return 1

    replace_pw = True
    if keychain.has_password(username):
        replace_pw = _yes("A Bridge password for this username is already in the Keychain. Replace it?", default=False)
    if replace_pw:
        print(
            "\nNext, macOS's `security` tool asks for the Bridge password (the one Bridge shows, NOT your Proton "
            "password). It goes straight into your login Keychain; this program never sees it while storing."
        )
        keychain.store_password_interactively(username)

    if build.choose_triage is not None:
        triage = dict(build.choose_triage(existing))
    else:
        triage = dict(existing.triage) if existing else {}
    cfg = Config(
        username=username,
        host=host,
        port=port,
        triage=triage,
        max_results=existing.max_results if existing else Config.max_results,
        max_body_chars=existing.max_body_chars if existing else Config.max_body_chars,
        cert_fingerprint=fp,
    )
    # Test the new settings before they replace a working configuration.
    print("\nTesting the connection (read-only)...")
    if _check(cfg, pem) != 0:
        _err(
            "The config and certificate were not saved (a replaced Keychain password was). Check the Bridge username/password and run setup again."
        )
        return 1
    _commit(cfg, pem)
    print("\nDone. Restart Claude Desktop (Claude Code picks it up in new sessions).")
    return 0


def cmd_repin(_: argparse.Namespace) -> int:
    try:
        cfg = load_config()
        check_writable(cfg)  # before the prompt
    except ConfigError as e:
        _err(str(e))
        return 1
    if not sys.stdin.isatty():
        _err("repin is interactive; run it in a terminal.")
        return 2
    pinned = _pin(cfg.host, cfg.port, cfg.cert_fingerprint)
    if pinned is None:
        _err("Not changed.")
        return 1
    pem, fp = pinned
    _commit(replace(cfg, cert_fingerprint=fp), pem)
    return _check(replace(cfg, cert_fingerprint=fp))


def _check(cfg: Config, pem: str | None = None) -> int:
    from .client import Session

    try:
        pem = pem if pem is not None else cert_path().read_text(encoding="ascii")
        with Session(cfg, pem, keychain.get_password) as s:
            folders = [f for f in s.folders() if f.selectable]
        print(f"OK: logged in to Bridge over pinned TLS; {len(folders)} folders and labels visible.")
        return 0
    except Exception as e:  # noqa: BLE001 - report any failure to the user
        from .server import user_error

        _err(f"Connection test failed: {user_error(e)}")
        return 1


def cmd_status(args: argparse.Namespace, build: Build = READ_ONLY) -> int:
    print(f"{prog()} {__version__}")
    print(f"config:    {config_path()}")
    try:
        cfg = load_config()
        build.validate(cfg)
    except ConfigError as e:
        print(f"           {e}")
        return 1
    for line in build.status_lines(cfg):
        print(line)
    print(f"bridge:    {cfg.host}:{cfg.port} (STARTTLS)")
    print(f"username:  {cfg.username}")
    pem_file = cert_path()
    if pem_file.exists():
        fp = fingerprint_pem(pem_file.read_text(encoding="ascii"))
        state = "matches config" if fp == cfg.cert_fingerprint else "DOES NOT MATCH config; run repin"
        print(f"cert:      {pem_file} ({state})")
        print(f"           {fp}")
    else:
        print("cert:      not pinned; run setup")
    print(f"keychain:  {'password stored' if keychain.has_password(cfg.username) else 'no password stored; run setup'}")
    for line in build.status_tail(cfg):
        print(line)
    if args.check:
        return _check(cfg)
    return 0


def cmd_serve(_: argparse.Namespace, build: Build = READ_ONLY) -> int:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(levelname)s %(name)s: %(message)s")
    log = logging.getLogger(__name__)
    try:
        cfg = load_config()
        build.validate(cfg)
        pem = cert_path().read_text(encoding="ascii")
    except (ConfigError, OSError) as e:
        # Start anyway (read-only tools only), so Claude shows the server and each call explains what to do.
        problem = f"{prog()} is not set up yet ({e}). Ask the user to run `{prog()} setup` in a terminal."
        log.warning("%s", problem)
        build.make_server(None, None, problem).run("stdio")
        return 0
    build.make_server(cfg, pem, None).run("stdio")
    return 0


def main(argv: list[str] | None = None, build: Build = READ_ONLY) -> int:
    set_prog(build.prog)
    parser = argparse.ArgumentParser(prog=build.prog, description="Proton Mail (via Proton Mail Bridge) MCP server.")
    parser.add_argument("--version", action="version", version=f"{build.prog} {__version__}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("serve", help="run the MCP server on stdio (what Claude launches)").set_defaults(func=cmd_serve)
    sub.add_parser("setup", help=build.setup_help).set_defaults(func=cmd_setup)
    sub.add_parser(
        "repin", help="interactive: pin Bridge's certificate again after Bridge regenerated it"
    ).set_defaults(func=cmd_repin)
    p_status = sub.add_parser("status", help="show configuration and stored state (no secrets)")
    p_status.add_argument("--check", action="store_true", help="also log in to Bridge (read-only) to test")
    p_status.set_defaults(func=cmd_status)
    build.add_commands(sub)
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help(sys.stderr)
        return 2
    try:
        if args.func in (cmd_setup, cmd_status, cmd_serve):
            return int(args.func(args, build))
        return int(args.func(args))
    except (KeyboardInterrupt, EOFError):
        _err("\naborted")
        return 130
    except (ConfigError, keychain.KeychainError, ConnectionError, OSError) as e:
        _err(f"error: {e}")
        return 1
