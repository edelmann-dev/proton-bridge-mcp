"""Command line: ``serve`` (the MCP server, stdio), ``setup``, ``repin``, ``mode``, ``status``."""

from __future__ import annotations

import argparse
import logging
import sys
from dataclasses import replace
from pathlib import Path

from . import __version__, keychain
from .config import (
    APP_NAME,
    DEFAULT_HOST,
    DEFAULT_PORT,
    Config,
    ConfigError,
    Mode,
    audit_log_path,
    cert_path,
    config_path,
    load_config,
    require_loopback,
    save_config,
)
from .tls import fetch_presented_cert, fingerprint_pem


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
    print(f"Pinned certificate: {cert_path()}\nConfig: {config_path()} (mode: {cfg.mode.value})")


def cmd_setup(_: argparse.Namespace) -> int:
    if not sys.stdin.isatty():
        _err("setup is interactive; run it in a terminal.")
        return 2
    try:
        existing: Config | None = load_config()
    except ConfigError:
        existing = None

    print(f"{APP_NAME} {__version__} setup\n")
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

    triage = _yes(
        "\nEnable triage mode? Claude could then mark read/unread, star, label, archive and move to Trash "
        "(always reversible; never send, never delete permanently).",
        default=existing.mode is Mode.TRIAGE if existing else False,
    )
    cfg = Config(
        username=username,
        host=host,
        port=port,
        mode=Mode.TRIAGE if triage else Mode.READ_ONLY,
        max_results=existing.max_results if existing else Config.max_results,
        max_body_chars=existing.max_body_chars if existing else Config.max_body_chars,
        cert_fingerprint=fp,
    )
    # Test the new settings before they replace a working configuration.
    print("\nTesting the connection (read-only)...")
    if _check(replace(cfg, mode=Mode.READ_ONLY), pem) != 0:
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
    return _check(replace(cfg, cert_fingerprint=fp, mode=Mode.READ_ONLY))


def cmd_mode(args: argparse.Namespace) -> int:
    try:
        cfg = load_config()
    except ConfigError as e:
        _err(str(e))
        return 1
    new = Mode(args.mode)
    save_config(replace(cfg, mode=new))
    print(f"mode: {new.value} (restart Claude Desktop / start a new Claude Code session to apply)")
    return 0


def _check(cfg: Config, pem: str | None = None) -> int:
    from .client import Session

    try:
        pem = pem if pem is not None else cert_path().read_text(encoding="ascii")
        with Session(cfg, pem, keychain.get_password) as s:
            folders = [f for f in s.folders() if f.selectable]
        print(f"OK: logged in to Bridge over pinned TLS; {len(folders)} folders and labels visible.")
        return 0
    except Exception as e:  # noqa: BLE001 - report any failure to the user
        from .server import _user_error

        _err(f"Connection test failed: {_user_error(e)}")
        return 1


def cmd_status(args: argparse.Namespace) -> int:
    print(f"{APP_NAME} {__version__}")
    print(f"config:    {config_path()}")
    try:
        cfg = load_config()
    except ConfigError as e:
        print(f"           {e}")
        return 1
    print(f"mode:      {cfg.mode.value}")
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
    print(f"audit log: {audit_log_path()}")
    if args.check:
        return _check(replace(cfg, mode=Mode.READ_ONLY))
    return 0


def cmd_serve(_: argparse.Namespace) -> int:
    from .server import build_server
    from .tools import Mailer

    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(levelname)s %(name)s: %(message)s")
    log = logging.getLogger(__name__)
    try:
        cfg = load_config()
        pem = cert_path().read_text(encoding="ascii")
    except (ConfigError, OSError) as e:
        # Start anyway (read-only tools only), so Claude shows the server and each call explains what to do.
        problem = f"proton-bridge-mcp is not set up yet ({e}). Ask the user to run `{APP_NAME} setup` in a terminal."
        log.warning("%s", problem)

        def not_set_up() -> Mailer:
            raise ConfigError(problem)

        build_server(not_set_up, Mode.READ_ONLY).run("stdio")
        return 0
    mailer = Mailer(cfg, pem, keychain.get_password)
    log.info("starting in %s mode", cfg.mode.value)
    build_server(lambda: mailer, cfg.mode).run("stdio")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog=APP_NAME, description="Proton Mail (via Proton Mail Bridge) MCP server.")
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("serve", help="run the MCP server on stdio (what Claude launches)").set_defaults(func=cmd_serve)
    sub.add_parser("setup", help="interactive: pin Bridge's cert, store the password, choose the mode").set_defaults(
        func=cmd_setup
    )
    sub.add_parser(
        "repin", help="interactive: pin Bridge's certificate again after Bridge regenerated it"
    ).set_defaults(func=cmd_repin)
    p_mode = sub.add_parser("mode", help="switch between read-only and triage")
    p_mode.add_argument("mode", choices=[m.value for m in Mode])
    p_mode.set_defaults(func=cmd_mode)
    p_status = sub.add_parser("status", help="show configuration and stored state (no secrets)")
    p_status.add_argument("--check", action="store_true", help="also log in to Bridge (read-only) to test")
    p_status.set_defaults(func=cmd_status)
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help(sys.stderr)
        return 2
    try:
        return int(args.func(args))
    except (KeyboardInterrupt, EOFError):
        _err("\naborted")
        return 130
    except (ConfigError, keychain.KeychainError, ConnectionError, OSError) as e:
        _err(f"error: {e}")
        return 1
