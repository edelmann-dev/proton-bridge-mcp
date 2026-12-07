"""Where the Bridge password comes from: an explicit, closed list of sources.

``macos-keychain``
    Apple's ``/usr/bin/security`` (see ``keychain.py``). The default on macOS, so configs from earlier versions keep
    working.
``systemd-credential``
    ``$CREDENTIALS_DIRECTORY/proton-bridge-password``, provided by a systemd unit with ``LoadCredential=`` or
    ``LoadCredentialEncrypted=`` (or by a container runtime that sets ``CREDENTIALS_DIRECTORY``).
``file``
    An absolute path to a file that holds only the password: a regular file (no symlink), owned by the running user
    with mode 0600 or 0400, or owned by root with no access for others (0640, 0440 or stricter).

There is deliberately no "run this command" source: a config that can name a command to execute would let whoever
edits the config run code, which would undo the read-only build's guarantee. Without a configured source, only
macOS has a default; everywhere else the server refuses to log in (fails closed).
"""

from __future__ import annotations

import os
import stat
import sys
from collections.abc import Callable
from pathlib import Path

from . import keychain
from .config import Config, ConfigError, prog

SYSTEMD_CREDENTIAL = "proton-bridge-password"  # the name in LoadCredential(Encrypted)=
MAX_BYTES = 4096


class CredentialError(Exception):
    """The Bridge password could not be read. The message never contains the password."""


def default_source() -> str | None:
    return "macos-keychain" if sys.platform == "darwin" else None


def source_of(cfg: Config) -> str:
    source = cfg.credential_source or default_source()
    if source is None:
        raise ConfigError(
            f"no credential_source in the config: on this system set it to systemd-credential or file "
            f"(see `{prog()} setup`)"
        )
    return source


def provider(cfg: Config) -> Callable[[str], str]:
    """The function that returns the Bridge password for the configured source (called once per login)."""
    source = source_of(cfg)
    if source == "macos-keychain":
        return _keychain
    if source == "systemd-credential":
        return lambda _username: read_systemd_credential()
    if source == "file":
        path = cfg.credential_file
        assert path is not None
        return lambda _username: read_file(Path(path))
    raise ConfigError(f"unknown credential_source {source!r}")  # pragma: no cover - Config validates it


def _keychain(username: str) -> str:
    try:
        return keychain.get_password(username)
    except keychain.KeychainError as e:
        raise CredentialError(str(e)) from None


def read_systemd_credential() -> str:
    directory = os.environ.get("CREDENTIALS_DIRECTORY")
    if not directory:
        raise CredentialError(
            "credential_source is systemd-credential, but $CREDENTIALS_DIRECTORY is not set: the server must run "
            f"inside a systemd unit with LoadCredential(Encrypted)={SYSTEMD_CREDENTIAL}:…"
        )
    path = Path(directory)  # normalised: a trailing "/" or "/." would make the kernel follow a symlink
    if not path.is_absolute() or ".." in path.parts:
        raise CredentialError("$CREDENTIALS_DIRECTORY must be an absolute path without '..'")
    try:
        dir_fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        raise CredentialError(f"$CREDENTIALS_DIRECTORY can't be opened safely ({e.strerror})") from None
    try:
        return _read_secret(SYSTEMD_CREDENTIAL, f"credential {SYSTEMD_CREDENTIAL}", dir_fd=dir_fd)
    finally:
        os.close(dir_fd)


def read_file(path: Path) -> str:
    """Read a password file safely (see ``_read_secret``)."""
    if not path.is_absolute():
        raise CredentialError("the credential file path must be absolute")
    return _read_secret(str(path), f"credential file {path}")


def _check_secret_stat(st: os.stat_result, what: str) -> None:
    """A regular file only its owner can read: owned by us with no bits beyond 0600, or owned by root with no bits
    beyond 0640 (root-owned secrets reach a service user through a group or an ACL; systemd >= 254 hands out its
    credentials as root-owned 0440 with an ACL, whose mask shows in the group bits)."""
    if not stat.S_ISREG(st.st_mode):
        raise CredentialError(f"{what} is not a regular file")
    mode = stat.S_IMODE(st.st_mode)
    if st.st_uid == os.geteuid():
        if mode & ~0o600:
            raise CredentialError(f"{what} must have mode 0600 or 0400 (it is {mode:04o})")
    elif st.st_uid == 0:
        if mode & ~0o640:
            raise CredentialError(
                f"{what} is owned by root and must not be writable or readable by others ({mode:04o})"
            )
    else:
        raise CredentialError(f"{what} must be owned by this user or root")


def _read_secret(path: str, what: str, *, dir_fd: int | None = None) -> str:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NONBLOCK", 0)  # no symlinks; FIFOs don't block
    try:
        fd = os.open(path, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        raise CredentialError(f"{what} does not exist") from None
    except OSError as e:  # ELOOP for a symlink, EACCES, ...
        raise CredentialError(f"{what} can't be opened safely ({e.strerror})") from None
    try:
        _check_secret_stat(os.fstat(fd), what)
        data = b""
        while len(data) <= MAX_BYTES and (chunk := os.read(fd, MAX_BYTES + 1 - len(data))):
            data += chunk
    finally:
        os.close(fd)
    if len(data) > MAX_BYTES:
        raise CredentialError(f"{what} is too large to hold a password")
    try:
        password = data.decode("utf-8").removesuffix("\n")
    except UnicodeDecodeError:
        raise CredentialError(f"{what} is not UTF-8 text") from None
    if not password:
        raise CredentialError(f"{what} is empty")
    return password


def write_file(path: Path, password: str, *, replace: bool = False) -> None:
    """Write a password file with mode 0600 through a new temporary file (never following a symlink); without
    ``replace``, refuse if the file (or a symlink by that name) exists."""
    if not path.is_absolute():
        raise CredentialError("the credential file path must be absolute")
    if not replace and os.path.lexists(path):
        raise CredentialError(f"credential file {path} already exists")  # (checked again atomically below)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f".{path.name}.tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except FileExistsError:
        raise CredentialError(f"{tmp} exists (left over from an interrupted setup?); remove it and try again") from None
    try:
        try:
            data = password.encode("utf-8")
            if len(data) > MAX_BYTES:
                raise CredentialError(f"the password is longer than {MAX_BYTES} bytes")
            if len(data) < MAX_BYTES:  # the newline is optional; keep the file within what read_file accepts
                data += b"\n"
            while data:
                written = os.write(fd, data)
                if written <= 0:
                    raise OSError("password file write made no progress")
                data = data[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        if replace:
            os.replace(tmp, path)  # replaces a symlink by that name, never writes through it
        else:
            try:
                os.link(tmp, path)  # atomic: fails if anything appeared at the path meanwhile
            except FileExistsError:
                raise CredentialError(f"credential file {path} already exists") from None
            tmp.unlink()
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def describe(cfg: Config) -> str:
    """One line for `status`: the source and whether a password is available, without reading more than needed."""
    try:
        source = source_of(cfg)
    except ConfigError as e:
        return str(e)
    if source == "macos-keychain":
        state = "password stored" if keychain.has_password(cfg.username) else f"no password stored; run {prog()} setup"
        return f"macos-keychain: {state}"
    try:
        provider(cfg)(cfg.username)
    except CredentialError as e:
        return f"{source}: {e}"
    where = cfg.credential_file if source == "file" else f"$CREDENTIALS_DIRECTORY/{SYSTEMD_CREDENTIAL}"
    return f"{source} ({where}): readable"
