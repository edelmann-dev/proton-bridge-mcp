"""Local configuration: where things live and how to reach Bridge.

The config file holds no secrets. The Bridge password comes from the configured credential source (see
``credentials.py``); the pinned Bridge certificate is public data.

Managed mode (``PROTON_BRIDGE_MCP_MANAGED=1``, for system services): the config directory, ``config.toml`` and the
pinned certificate must be owned by root, not writable by group or others, and not symlinks, and the program never
writes them. An unprivileged service can then read its settings but can't change where it sends the password.
"""

from __future__ import annotations

import ipaddress
import os
import stat
import tomllib
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import platformdirs

APP_NAME = "proton-bridge-mcp"  # config and log directories, shared by both builds

# The command users run, for hints in messages: this build's by default; the full build sets its own at start-up.
_prog = ["proton-bridge-mcp-readonly"]


def prog() -> str:
    return _prog[0]


def set_prog(name: str) -> None:
    _prog[0] = name


# The [triage] table holds the full build's write settings. This build keeps it as written (so setup and repin
# never drop it) and never acts on it: no setting of this program can enable writes.
TRIAGE_TABLE = "triage"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 1143

# Output caps. Config may lower or raise the defaults, never above the hard maxima.
DEFAULT_MAX_RESULTS = 25
HARD_MAX_RESULTS = 100
DEFAULT_MAX_BODY_CHARS = 20_000
HARD_MAX_BODY_CHARS = 100_000


class ConfigError(Exception):
    """The local configuration is missing or invalid."""


CREDENTIAL_SOURCES = ("macos-keychain", "systemd-credential", "file")
TOP_LEVEL_KEYS = frozenset(
    {
        "username",
        "host",
        "port",
        "max_results",
        "max_body_chars",
        "cert_fingerprint",
        "credential_source",
        "credential_file",
        "readable_folders",
    }
)


def managed() -> bool:
    """Managed mode, from PROTON_BRIDGE_MCP_MANAGED: "1" on; unset, empty or "0" off; anything else is refused
    (a typo must not silently switch the checks off)."""
    value = os.environ.get("PROTON_BRIDGE_MCP_MANAGED", "")
    if value in ("", "0"):
        return False
    if value == "1":
        return True
    raise ConfigError('PROTON_BRIDGE_MCP_MANAGED must be "1" (on) or "0" (off)')


def config_dir() -> Path:
    override = os.environ.get("PROTON_BRIDGE_MCP_CONFIG_DIR")
    if override:
        return Path(override)
    return Path(platformdirs.user_config_dir(APP_NAME, appauthor=False))


def log_dir() -> Path:
    override = os.environ.get("PROTON_BRIDGE_MCP_LOG_DIR")
    if override:
        return Path(override)
    return Path(platformdirs.user_log_dir(APP_NAME, appauthor=False))


def config_path() -> Path:
    return config_dir() / "config.toml"


def cert_path() -> Path:
    return config_dir() / "bridge-cert.pem"


def audit_log_path() -> Path:
    return log_dir() / "audit.jsonl"


def require_loopback(host: str) -> str:
    """Return ``host`` if it is a literal loopback IP address, else raise.

    Host names (even ``localhost``) are refused: a name can resolve somewhere else.
    """
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        raise ConfigError(
            f"host {host!r} is not a literal IP address; only loopback IPs (127.0.0.1, ::1) are allowed"
        ) from None
    if not addr.is_loopback:
        raise ConfigError(f"host {host!r} is not a loopback address; refusing to connect")
    return host


@dataclass(frozen=True)
class Config:
    username: str
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    max_results: int = DEFAULT_MAX_RESULTS
    max_body_chars: int = DEFAULT_MAX_BODY_CHARS
    cert_fingerprint: str = field(default="")
    credential_source: str | None = None  # None: the platform default (macos-keychain on macOS, none elsewhere)
    credential_file: str | None = None  # absolute path, for credential_source = "file"
    readable_folders: tuple[str, ...] | None = None  # None: every folder; else only these (both builds)
    triage: Mapping[str, Any] = field(default_factory=dict)  # the [triage] table, only for the full build

    def __post_init__(self) -> None:
        require_loopback(self.host)
        if not 1 <= self.port <= 65535:
            raise ConfigError(f"port {self.port} out of range")
        if not 1 <= self.max_results <= HARD_MAX_RESULTS:
            raise ConfigError(f"max_results must be 1..{HARD_MAX_RESULTS}")
        if not 1 <= self.max_body_chars <= HARD_MAX_BODY_CHARS:
            raise ConfigError(f"max_body_chars must be 1..{HARD_MAX_BODY_CHARS}")
        if not self.username:
            raise ConfigError("username is empty")
        if self.credential_source is not None and self.credential_source not in CREDENTIAL_SOURCES:
            raise ConfigError(f"credential_source must be one of: {', '.join(CREDENTIAL_SOURCES)}")
        if self.credential_source == "file":
            if not self.credential_file or not Path(self.credential_file).is_absolute():
                raise ConfigError('credential_source = "file" needs credential_file, an absolute path')
        elif self.credential_file is not None:
            raise ConfigError('credential_file is only used with credential_source = "file"')
        folders = self.readable_folders
        if folders is not None and not (folders and all(isinstance(n, str) and valid_name(n) for n in folders)):
            raise ConfigError("readable_folders must be a non-empty list of folder names (no control characters)")


def valid_name(name: str) -> bool:
    """A folder or label name as a config may list it: non-empty, no control characters or line breaks."""
    return bool(name) and not any(ord(c) < 0x20 or ord(c) == 0x7F or c in "\u0085\u2028\u2029" for c in name)


def nfc(name: str) -> str:
    """Names compare in Unicode NFC, so a config and Bridge agree on how accented letters are encoded."""
    return unicodedata.normalize("NFC", name)


def _check_managed_owner(path: Path, st: os.stat_result, what: str) -> None:
    if st.st_uid != 0:
        raise ConfigError(f"managed mode: {what} {path} must be owned by root")
    if st.st_mode & 0o022:
        raise ConfigError(f"managed mode: {what} {path} must not be writable by group or others")


MAX_CONFIG_BYTES = 1024 * 1024


def _open_managed_dir() -> int:
    """Open the managed config directory without following a symlink and check it; returns its fd."""
    if os.geteuid() == 0:
        raise ConfigError("managed mode: run the service as an unprivileged user, not root")
    override = os.environ.get("PROTON_BRIDGE_MCP_CONFIG_DIR")
    if not override:
        raise ConfigError("managed mode needs a fixed PROTON_BRIDGE_MCP_CONFIG_DIR")
    directory = Path(override)
    if not directory.is_absolute() or ".." in directory.parts:
        raise ConfigError("managed mode: PROTON_BRIDGE_MCP_CONFIG_DIR must be an absolute path without '..'")
    try:
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:  # ELOOP / ENOTDIR for a symlink or a file
        raise ConfigError(f"managed mode: config directory {directory} can't be opened safely ({e.strerror})") from None
    try:
        _check_managed_owner(directory, os.fstat(dir_fd), "config directory")
    except BaseException:
        os.close(dir_fd)
        raise
    return dir_fd


def _read_protected(path: Path, what: str) -> bytes:
    """Read a config file; in managed mode only if it is a root-owned regular file nobody else can change, opened
    relative to the checked config directory (its ancestors must be root-owned too; see the docs)."""
    if not managed():
        return path.read_bytes()
    dir_fd = _open_managed_dir()
    try:
        if path.parent != config_dir():
            raise ConfigError(f"managed mode: {what} must be in {config_dir()}")
        try:
            fd = os.open(
                path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd
            )
        except FileNotFoundError:
            raise
        except OSError as e:  # ELOOP for a symlink
            raise ConfigError(f"managed mode: {what} {path} can't be opened safely ({e.strerror})") from None
    finally:
        os.close(dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError(f"managed mode: {what} {path} must be a regular file")
        _check_managed_owner(path, st, what)
        data = b""
        while len(data) <= MAX_CONFIG_BYTES and (chunk := os.read(fd, 65536)):
            data += chunk
        if len(data) > MAX_CONFIG_BYTES:
            raise ConfigError(f"managed mode: {what} {path} is too large")
        return data
    finally:
        os.close(fd)


def read_pinned_cert() -> str:
    """The pinned Bridge certificate (PEM), with the managed-mode checks."""
    try:
        return _read_protected(cert_path(), "pinned certificate").decode("ascii")
    except UnicodeDecodeError:
        raise ConfigError(f"pinned certificate {cert_path()} is not an ASCII PEM file") from None


def refuse_if_managed() -> None:
    if managed():
        raise ConfigError(
            "managed mode: the config and certificate are maintained by the administrator, not by this program"
        )


def load_config(path: Path | None = None) -> Config:
    path = path or config_path()
    if not path.exists() and not managed():
        raise ConfigError(f"no config at {path}; run `{prog()} setup` in a terminal first")
    try:
        raw = tomllib.loads(_read_protected(path, "config").decode("utf-8"))
    except FileNotFoundError:
        raise ConfigError(f"no config at {path}") from None
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
        raise ConfigError(f"{path} is not valid TOML: {e}") from None
    triage = raw.pop(TRIAGE_TABLE, {})
    if not isinstance(triage, dict):
        raise ConfigError(f"[{TRIAGE_TABLE}] must be a table")
    misplaced = sorted(set(triage) & TOP_LEVEL_KEYS)
    if misplaced:  # TOML puts everything after [triage] into it; the read-only build would never see them
        raise ConfigError(
            f"{', '.join(misplaced)} must be above the [{TRIAGE_TABLE}] line in the config, not inside it"
        )
    if any("password" in k.lower() for k in (*raw, *triage)):
        raise ConfigError("passwords do not belong in the config file; the password comes from the credential source")
    if "mode" in raw:  # written by 0.1.x: move it into the [triage] table
        legacy = raw.pop("mode")
        if legacy not in ("read-only", "triage"):
            raise ConfigError('mode must be "read-only" or "triage"')
        if "enabled" in triage:
            raise ConfigError(f"mode and [{TRIAGE_TABLE}] enabled are both set; keep only [{TRIAGE_TABLE}]")
        triage = {**triage, "enabled": legacy == "triage"}
    unknown = set(raw) - TOP_LEVEL_KEYS
    if unknown:
        raise ConfigError(f"unknown config keys: {', '.join(sorted(unknown))}")
    return Config(
        username=str(raw.get("username", "")),
        host=str(raw.get("host", DEFAULT_HOST)),
        port=_int(raw, "port", DEFAULT_PORT),
        max_results=_int(raw, "max_results", DEFAULT_MAX_RESULTS),
        max_body_chars=_int(raw, "max_body_chars", DEFAULT_MAX_BODY_CHARS),
        cert_fingerprint=str(raw.get("cert_fingerprint", "")),
        credential_source=_opt_str(raw, "credential_source"),
        credential_file=_opt_str(raw, "credential_file"),
        readable_folders=_opt_str_list(raw, "readable_folders"),
        triage=triage,
    )


def _int(raw: Mapping[str, Any], key: str, default: int) -> int:
    value = raw.get(key, default)
    if not isinstance(value, int) or isinstance(value, bool):
        raise ConfigError(f"{key} must be a whole number")
    return value


def _opt_str_list(raw: Mapping[str, Any], key: str) -> tuple[str, ...] | None:
    value = raw.get(key)
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{key} must be a list of strings")
    return tuple(value)


def _opt_str(raw: Mapping[str, Any], key: str) -> str | None:
    value = raw.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ConfigError(f"{key} must be a string")
    return value


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return _toml_str(value)
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return "[" + ", ".join(_toml_str(v) for v in value) + "]"
    raise ConfigError(f"unsupported value in [{TRIAGE_TABLE}]: {type(value).__name__}")


def _toml_key(key: str) -> str:
    if not key.replace("_", "").replace("-", "").isalnum() or not key.isascii():
        raise ConfigError(f"unsupported key in [{TRIAGE_TABLE}]")
    return key


def _toml_str(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in escaped):
        raise ConfigError("control characters are not allowed in config values")
    return f'"{escaped}"'


def check_writable(cfg: Config) -> None:
    """Raise ConfigError if save_config couldn't write this config (for example a [triage] value of a type this
    build doesn't know). Interactive commands call it before their first prompt."""
    _render(cfg)


def _render(cfg: Config) -> str:
    text = (
        "# proton-bridge-mcp configuration, shared by both builds. No secrets here: the Bridge password comes from\n"
        "# the credential source (the macOS Keychain by default on macOS).\n"
        f"username = {_toml_str(cfg.username)}\n"
        f"host = {_toml_str(cfg.host)}\n"
        f"port = {cfg.port}\n"
        f"max_results = {cfg.max_results}\n"
        f"max_body_chars = {cfg.max_body_chars}\n"
        f"cert_fingerprint = {_toml_str(cfg.cert_fingerprint)}\n"
    )
    if cfg.credential_source is not None:
        text += f"credential_source = {_toml_str(cfg.credential_source)}\n"
    if cfg.credential_file is not None:
        text += f"credential_file = {_toml_str(cfg.credential_file)}\n"
    if cfg.readable_folders is not None:
        text += f"readable_folders = {_toml_value(list(cfg.readable_folders))}\n"
    if cfg.triage:
        text += (
            f"\n[{TRIAGE_TABLE}]\n"
            "# Write settings of the full build (proton-bridge-mcp); the read-only build ignores this table.\n"
            "# enabled = true registers the reversible write tools (triage mode).\n"
        )
        text += "".join(f"{_toml_key(k)} = {_toml_value(v)}\n" for k, v in cfg.triage.items())
    return text


def save_config(cfg: Config, path: Path | None = None) -> Path:
    refuse_if_managed()
    path = path or config_path()
    text = _render(cfg)  # before touching anything
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(path)
    return path
