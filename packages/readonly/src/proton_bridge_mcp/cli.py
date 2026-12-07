"""Command line: ``serve`` (the MCP server, stdio), ``setup``, ``repin``, ``pin``, ``status``.

This is the read-only build's command line. The full build reuses it and passes a ``Build`` with its
differences (the mode question in setup, the triage server, the ``mode`` command); this module never
imports the full build.
"""

from __future__ import annotations

import argparse
import getpass
import logging
import os
import ssl
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import __version__, credentials, keychain
from .client import Session
from .config import (
    CREDENTIAL_SOURCES,
    DEFAULT_HOST,
    DEFAULT_PORT,
    Config,
    ConfigError,
    cert_path,
    check_writable,
    config_dir,
    config_path,
    load_config,
    managed,
    prog,
    read_pinned_cert,
    refuse_if_managed,
    require_loopback,
    save_config,
    set_prog,
)
from .tls import TLSPinError, fetch_presented_cert, fingerprint_pem, pinned_context

if TYPE_CHECKING:
    from mcp.server import MCPServer


def _read_only_server(
    cfg: Config | None, pem: str | None, problem: str | None, *, read_only_build: bool = True
) -> MCPServer:
    """The read-only server; with ``problem`` set, every call explains that setup is needed."""
    from .server import build_server
    from .tools import Mailer

    if problem is not None:

        def not_set_up() -> Mailer:
            raise ConfigError(problem)

        return build_server(not_set_up, name=prog())
    assert cfg is not None and pem is not None
    if read_only_build and cfg.triage.get("enabled") is True:
        logging.getLogger(__name__).warning(
            "config enables triage mode; this read-only build has no write tools and ignores [triage]"
        )
    mailer = Mailer(cfg, pem, credentials.provider(cfg))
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
    # setup/status --check: the session used for the login test (the full build's matches what it serves)
    make_session: Callable[[Config, str], Session] = field(
        default=lambda cfg, pem: Session(cfg, pem, credentials.provider(cfg))
    )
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
    refuse_if_managed()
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


def _pem_from_file(path: str) -> tuple[str, str]:
    """A pinned certificate from a file (Bridge's `cert export`): exactly one certificate, no private key.

    Returns the certificate re-encoded as canonical PEM, after checking it loads as a trust anchor."""
    try:
        text = Path(path).read_text(encoding="ascii")
    except UnicodeDecodeError:
        raise ConfigError(f"{path} is not a PEM file (a DER certificate? export it as PEM)") from None
    if "PRIVATE KEY" in text:
        raise ConfigError(f"{path} contains a private key; pin only the certificate (cert.pem) and delete key.pem")
    if text.count("-----BEGIN CERTIFICATE-----") != 1:
        raise ConfigError(f"{path} must contain exactly one PEM certificate")
    try:
        start = text.index("-----BEGIN CERTIFICATE-----")
        der = ssl.PEM_cert_to_DER_cert(text[start:])
        if _der_length(der) != len(der):  # bytes after the certificate would change the fingerprint we pin
            raise ValueError("trailing data")
        pem = ssl.DER_cert_to_PEM_cert(der)
        pinned_context(pem)  # loads it as the only trust anchor: refuses anything that isn't a certificate
    except (ValueError, ssl.SSLError, TLSPinError):
        raise ConfigError(f"{path} does not hold a valid certificate") from None
    return pem, fingerprint_pem(pem)


def _der_length(der: bytes) -> int:
    """Total length of the DER SEQUENCE at the start of ``der`` (a certificate is one SEQUENCE)."""
    if len(der) < 2 or der[0] != 0x30:
        raise ValueError("not a DER SEQUENCE")
    if der[1] < 0x80:
        return 2 + der[1]
    n = der[1] & 0x7F
    if n == 0 or n > 4 or len(der) < 2 + n:
        raise ValueError("bad DER length")
    return 2 + n + int.from_bytes(der[2 : 2 + n], "big")


def _confirm_pem(pem_fp: tuple[str, str], old_fingerprint: str | None, assume_yes: bool) -> tuple[str, str] | None:
    pem, fp = pem_fp
    print(f"Certificate SHA-256 fingerprint:\n  {fp}")
    if old_fingerprint and old_fingerprint != fp:
        print(f"Previously pinned:\n  {old_fingerprint}")
    if assume_yes or _yes("Trust and pin this certificate?", default=True):
        return pem, fp
    return None


def _choose_credentials(args: argparse.Namespace, existing: Config | None) -> tuple[str, str | None]:
    """The credential source (and file) for setup; returns (source, file) and stores nothing yet."""
    current = existing.credential_source if existing else None
    source = args.credential_source or current or credentials.default_source()
    if args.credential_source is None and credentials.default_source() is None and not args.non_interactive:
        default = current if current in ("file", "systemd-credential") else "file"
        answer = _ask("Where does the Bridge password come from? file or systemd-credential", default)
        source = answer if answer in ("file", "systemd-credential") else None
    if source is None:
        raise ConfigError(
            "the credential source must be file or systemd-credential on this system (--credential-source)"
        )
    if source == "macos-keychain" and sys.platform != "darwin":
        raise ConfigError("the macOS Keychain is only available on macOS; use file or systemd-credential")
    if args.credential_file is not None and source != "file":
        raise ConfigError("--credential-file is only used with --credential-source file")
    cred_file = None
    if source == "file":
        default_file = (existing.credential_file if existing else None) or str(config_dir() / "bridge-password")
        cred_file = args.credential_file or (
            default_file if args.non_interactive else _ask("Password file", default_file)
        )
        if not Path(cred_file).is_absolute():
            raise ConfigError("the password file path must be absolute")
        ours = {config_path(), cert_path()}
        ours |= {p.with_suffix(".tmp") for p in ours}
        if os.path.realpath(cred_file) in {os.path.realpath(p) for p in ours}:
            raise ConfigError("the password file must not be the config file or the pinned certificate")
    return source, cred_file


def _store_password(args: argparse.Namespace, source: str, cred_file: str | None, username: str) -> bool:
    """Interactive setup: store the password where that is this program's job. True if one was stored."""
    if args.non_interactive:
        return False
    if source == "file":
        assert cred_file is not None
        path = Path(cred_file)
        exists = os.path.lexists(path)
        if exists and not _yes(f"{path} exists. Replace the password in it?", default=False):
            return False
        print(
            "\nType the Bridge password (the one Bridge shows, NOT your Proton password). It is written to "
            f"{path} with mode 0600 and never shown."
        )
        first = getpass.getpass("Bridge password: ")
        if not first or getpass.getpass("Again: ") != first:
            raise ConfigError("the passwords were empty or did not match; nothing was written")
        credentials.write_file(path, first, replace=exists)
        return True
    if source == "macos-keychain":
        if keychain.has_password(username) and not _yes(
            "A Bridge password for this username is already in the Keychain. Replace it?", default=False
        ):
            return False
        print(
            "\nNext, macOS's `security` tool asks for the Bridge password (the one Bridge shows, NOT your Proton "
            "password). It goes straight into your login Keychain; this program never sees it while storing."
        )
        keychain.store_password_interactively(username)
        return True
    print(
        "\nThe password comes from the systemd credential "
        f"{credentials.SYSTEMD_CREDENTIAL!r}; create it yourself, in your own terminal (never through an agent):\n"
        "  sudo -v   # first, so sudo doesn't prompt while the password prompt is open\n"
        f"  systemd-ask-password -n | sudo systemd-creds encrypt --with-key=host "
        f"--name={credentials.SYSTEMD_CREDENTIAL} - /etc/credstore.encrypted/{credentials.SYSTEMD_CREDENTIAL}"
    )
    return False


def _port(value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        raise ConfigError(f"port {value!r} is not a number") from None
    if not 1 <= port <= 65535:
        raise ConfigError(f"port {port} out of range")
    return port


def _port_arg(value: str) -> int:
    try:
        return _port(value)
    except ConfigError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def cmd_setup(args: argparse.Namespace, build: Build = READ_ONLY) -> int:
    refuse_if_managed()
    if not args.non_interactive and not sys.stdin.isatty():
        _err("setup is interactive; run it in a terminal (or pass --non-interactive with the settings).")
        return 2
    try:
        existing: Config | None = load_config()
    except ConfigError as e:
        existing = None
        if config_path().exists():  # never replace a config (and the limits in it) just because it can't be read
            _err(f"The existing config can't be read ({e}). Fix {config_path()} (or remove it to start over).")
            return 1
    if existing is not None:
        try:
            build.validate(existing)
        except ConfigError as e:  # keep the user's limits: fixing a typo beats silently dropping them
            _err(f"The existing config is invalid ({e}). Fix {config_path()} first.")
            return 1
        try:
            check_writable(existing)  # before any prompt: never fail after the password step
        except ConfigError as e:
            _err(f"The existing config can't be written back unchanged ({e}). Fix {config_path()} first.")
            return 1

    print(f"{prog()} {__version__} setup\n")
    host = DEFAULT_HOST
    if args.non_interactive:
        if not args.username or not args.cert_file:
            raise ConfigError("--non-interactive needs --username and --cert-file")
        port = args.port if args.port is not None else (existing.port if existing else DEFAULT_PORT)
    else:
        print("You need Proton Mail Bridge running and its IMAP settings at hand:")
        print("Bridge > your account > Mailbox details (or 'Configure email client').\n")
        port = (
            args.port
            if args.port is not None
            else _port(_ask("Bridge IMAP port", str(existing.port if existing else DEFAULT_PORT)))
        )
    require_loopback(host)

    old_fp = existing.cert_fingerprint if existing else None
    if args.cert_file:
        pinned = _confirm_pem(_pem_from_file(args.cert_file), old_fp, args.non_interactive or args.yes)
    else:
        pinned = _pin(host, port, old_fp)
    if pinned is None:
        _err("Not pinned; setup stopped. Nothing was changed.")
        return 1
    pem, fp = pinned

    username = args.username or _ask(
        "Bridge IMAP username (usually your Proton address)", existing.username if existing else ""
    )
    if not username:
        _err("A username is required.")
        return 1
    source, cred_file = _choose_credentials(args, existing)
    stored = _store_password(args, source, cred_file, username)

    if build.choose_triage is not None and not args.non_interactive:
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
        readable_folders=existing.readable_folders if existing else None,
        cert_fingerprint=fp,
        credential_source=None if source == credentials.default_source() and not args.credential_source else source,
        credential_file=cred_file,
    )
    if args.no_check:
        print("\nSkipping the connection test (--no-check).")
    elif source == "systemd-credential" and not os.environ.get("CREDENTIALS_DIRECTORY"):
        if old_fp and not _same_fp(old_fp, fp):  # replacing a pin that may work: only when asked for explicitly
            _err(
                "The login test can't run here (the systemd credential exists only inside the service), and this "
                "would replace the pinned certificate untested. Pass --no-check to do that."
            )
            return 1
        print(
            "\nSkipping the connection test: the systemd credential exists only inside the service. Check it there "
            f"with `{prog()} status --check` (for example with systemd-run and the same LoadCredential setting)."
        )
    else:
        # Test the new settings before they replace a working configuration.
        print("\nTesting the connection (read-only)...")
        if _check(cfg, pem, build.make_session) != 0:
            kept = " (the password you just stored was kept)" if stored else ""
            _err(
                f"The config and certificate were not saved{kept}. Check the Bridge username and password and run "
                "setup again."
            )
            return 1
    _commit(cfg, pem)
    print("\nDone. Restart Claude Desktop (Claude Code picks it up in new sessions).")
    return 0


def cmd_repin(_: argparse.Namespace) -> int:
    try:
        refuse_if_managed()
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


def cmd_pin(args: argparse.Namespace) -> int:
    """Pin a certificate from a file (Bridge's `cert export`), e.g. on a headless server."""
    refuse_if_managed()
    cfg = load_config()
    check_writable(cfg)
    pinned = _confirm_pem(_pem_from_file(args.from_file), cfg.cert_fingerprint, args.yes)
    if pinned is None:
        _err("Not changed.")
        return 1
    pem, fp = pinned
    new = replace(cfg, cert_fingerprint=fp)
    if args.no_check:
        pass
    elif credentials.source_of(cfg) == "systemd-credential" and not os.environ.get("CREDENTIALS_DIRECTORY"):
        if cfg.cert_fingerprint and not _same_fp(cfg.cert_fingerprint, fp):
            _err(
                "Not changed: the login test can't run here (the systemd credential exists only inside the service). "
                "Pass --no-check to replace the pinned certificate untested."
            )
            return 1
    elif _check(new, pem) != 0:  # test before replacing a working pin
        _err("Not changed: the login test with this certificate failed (use --no-check to pin without it).")
        return 1
    _commit(new, pem)
    return 0


def _check(cfg: Config, pem: str | None = None, make_session: Callable[[Config, str], Session] | None = None) -> int:
    make_session = make_session or READ_ONLY.make_session

    try:
        pem = pem if pem is not None else read_pinned_cert()
        with make_session(cfg, pem) as s:
            folders = [f for f in s.folders() if f.selectable]
            unmatched = s.unmatched_readable
            unmatched_labels = getattr(s, "unmatched_labels", [])
        print(f"OK: logged in to Bridge over pinned TLS; {len(folders)} folders and labels visible.")
        if unmatched:
            print(f"note: readable_folders entries that match no folder: {', '.join(unmatched)}")
        if unmatched_labels:
            print(f"note: allowed_labels entries that match no label: {', '.join(unmatched_labels)}")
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
    if cfg.readable_folders is not None:
        print(f"readable:  only {', '.join(cfg.readable_folders)}")
    print(f"bridge:    {cfg.host}:{cfg.port} (STARTTLS)")
    print(f"username:  {cfg.username}")
    if managed():
        print("managed:   yes (config and certificate maintained by the administrator)")
    pem_file = cert_path()
    try:
        fp = fingerprint_pem(read_pinned_cert())
    except FileNotFoundError:
        print("cert:      not pinned; run setup")
        if managed():
            return 1
    except (ConfigError, OSError, ValueError) as e:
        print(f"cert:      {pem_file}: {e}")
        return 1
    else:
        state = "matches config" if _same_fp(fp, cfg.cert_fingerprint) else "DOES NOT MATCH config; run repin"
        print(f"cert:      {pem_file} ({state})")
        print(f"           {fp}")
    print(f"password:  {credentials.describe(cfg)}")
    for line in build.status_tail(cfg):
        print(line)
    if args.check:
        return _check(cfg, None, build.make_session)
    return 0


def _same_fp(a: str, b: str) -> bool:
    """Fingerprints compare case-insensitively, as the TLS check does."""
    return a.upper() == b.upper()


def _check_pin(cfg: Config, pem: str) -> None:
    """The pinned certificate loads as a trust anchor and matches the fingerprint in the config."""
    try:
        pinned_context(pem)
        fp = fingerprint_pem(pem)
    except (ValueError, ssl.SSLError, TLSPinError):
        raise ConfigError(
            f"the pinned certificate {cert_path()} is not a valid certificate; run `{prog()} repin`"
        ) from None
    if not _same_fp(fp, cfg.cert_fingerprint):
        raise ConfigError(f"the pinned certificate does not match cert_fingerprint in the config; run `{prog()} repin`")


def _configure_logging() -> None:
    """stderr only (stdout is the protocol). Ours at INFO; everything else, including the MCP SDK (which logs
    exception text at INFO), at WARNING. Nothing of ours logs message content or server responses."""
    logging.basicConfig(
        level=logging.WARNING, stream=sys.stderr, format="%(levelname)s %(name)s: %(message)s", force=True
    )
    logging.getLogger().setLevel(logging.WARNING)
    logging.getLogger("proton_bridge_mcp").setLevel(logging.INFO)  # (the full build raises its own logger too)


def cmd_serve(_: argparse.Namespace, build: Build = READ_ONLY) -> int:
    _configure_logging()
    log = logging.getLogger(__name__)
    stage = "config"
    try:
        cfg = load_config()
        build.validate(cfg)
        stage = "setup"
        credentials.source_of(cfg)
        pem = read_pinned_cert()
        _check_pin(cfg, pem)
        server = build.make_server(cfg, pem, None)
    except (ConfigError, OSError) as e:
        if os.environ.get("PROTON_BRIDGE_MCP_MANAGED", "") not in ("", "0"):
            # A managed service with a bad or unsafe config must not start at all (fail closed, visibly).
            log.error("managed mode: refusing to start: %s", e)
            return 1
        # Start anyway (read-only tools only), so Claude shows the server and each call explains what to do.
        if stage == "config" and config_path().exists():
            problem = f"{prog()}'s config is invalid ({e}). Ask the user to fix {config_path()}."
        elif stage == "config" or isinstance(e, FileNotFoundError):
            problem = f"{prog()} is not set up yet ({e}). Ask the user to run `{prog()} setup` in a terminal."
        else:
            problem = f"{prog()} can't start ({e}). Ask the user to fix this in a terminal."
        log.warning("%s", problem)
        server = build.make_server(None, None, problem)
    try:
        server.run("stdio")
    except* (EOFError, BrokenPipeError, ConnectionResetError):  # the client went away: a normal end
        pass
    return 0


def main(argv: list[str] | None = None, build: Build = READ_ONLY) -> int:
    set_prog(build.prog)
    parser = argparse.ArgumentParser(prog=build.prog, description="Proton Mail (via Proton Mail Bridge) MCP server.")
    parser.add_argument("--version", action="version", version=f"{build.prog} {__version__}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("serve", help="run the MCP server on stdio (what Claude launches)").set_defaults(func=cmd_serve)
    p_setup = sub.add_parser("setup", help=build.setup_help)
    p_setup.add_argument("--non-interactive", action="store_true", help="no prompts; needs --username and --cert-file")
    p_setup.add_argument("--username", help="the Bridge IMAP username")
    p_setup.add_argument("--port", type=_port_arg, help="Bridge's IMAP port (from Bridge's `info`)")
    p_setup.add_argument("--cert-file", help="pin this certificate (Bridge's `cert export`) instead of reading it")
    p_setup.add_argument("--credential-source", choices=CREDENTIAL_SOURCES)
    p_setup.add_argument("--credential-file", help="absolute path of the password file (credential source file)")
    p_setup.add_argument("--yes", action="store_true", help="trust the certificate from --cert-file without asking")
    p_setup.add_argument("--no-check", action="store_true", help="don't log in to test (e.g. Bridge not running)")
    p_setup.set_defaults(func=cmd_setup)
    sub.add_parser(
        "repin", help="interactive: pin Bridge's certificate again after Bridge regenerated it"
    ).set_defaults(func=cmd_repin)
    p_pin = sub.add_parser("pin", help="pin a certificate from a file (Bridge's `cert export`)")
    p_pin.add_argument("--from-file", required=True, help="the exported certificate (cert.pem, not key.pem)")
    p_pin.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    p_pin.add_argument("--no-check", action="store_true", help="don't log in to test")
    p_pin.set_defaults(func=cmd_pin)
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
    except (ConfigError, credentials.CredentialError, keychain.KeychainError, ConnectionError, OSError) as e:
        _err(f"error: {e}")
        return 1
