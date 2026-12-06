"""Local configuration: where things live, what mode the server runs in.

The config file holds no secrets. The Bridge password lives in the macOS
Keychain (see ``keychain.py``); the pinned Bridge certificate is public data.
"""

from __future__ import annotations

import ipaddress
import os
import tomllib
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

import platformdirs

APP_NAME = "proton-bridge-mcp"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 1143

# Output and write caps. Config may lower or raise the defaults, never above the hard maxima.
DEFAULT_MAX_RESULTS = 25
HARD_MAX_RESULTS = 100
DEFAULT_MAX_BODY_CHARS = 20_000
HARD_MAX_BODY_CHARS = 100_000
WRITE_CAP = 25


class Mode(StrEnum):
    READ_ONLY = "read-only"
    TRIAGE = "triage"


class ConfigError(Exception):
    """The local configuration is missing or invalid."""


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
    mode: Mode = Mode.READ_ONLY
    max_results: int = DEFAULT_MAX_RESULTS
    max_body_chars: int = DEFAULT_MAX_BODY_CHARS
    cert_fingerprint: str = field(default="")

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


def load_config(path: Path | None = None) -> Config:
    path = path or config_path()
    if not path.exists():
        raise ConfigError(f"no config at {path}; run `{APP_NAME} setup` in a terminal first")
    with path.open("rb") as f:
        raw = tomllib.load(f)
    known = {"username", "host", "port", "mode", "max_results", "max_body_chars", "cert_fingerprint"}
    unknown = set(raw) - known
    if unknown:
        raise ConfigError(f"unknown config keys: {', '.join(sorted(unknown))}")
    if "password" in {k.lower() for k in raw}:  # pragma: no cover - caught by `unknown` above
        raise ConfigError("passwords do not belong in the config file")
    try:
        mode = Mode(raw.get("mode", Mode.READ_ONLY))
    except ValueError:
        raise ConfigError(f"mode must be one of: {', '.join(m.value for m in Mode)}") from None
    return Config(
        username=str(raw.get("username", "")),
        host=str(raw.get("host", DEFAULT_HOST)),
        port=int(raw.get("port", DEFAULT_PORT)),
        mode=mode,
        max_results=int(raw.get("max_results", DEFAULT_MAX_RESULTS)),
        max_body_chars=int(raw.get("max_body_chars", DEFAULT_MAX_BODY_CHARS)),
        cert_fingerprint=str(raw.get("cert_fingerprint", "")),
    )


def _toml_str(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    if any(ord(c) < 0x20 for c in escaped):
        raise ConfigError("control characters are not allowed in config values")
    return f'"{escaped}"'


def save_config(cfg: Config, path: Path | None = None) -> Path:
    path = path or config_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    text = (
        "# proton-bridge-mcp configuration. No secrets here: the Bridge password is in the macOS Keychain.\n"
        '# mode: "read-only" (default) or "triage" (registers the reversible write tools).\n'
        f"mode = {_toml_str(cfg.mode.value)}\n"
        f"username = {_toml_str(cfg.username)}\n"
        f"host = {_toml_str(cfg.host)}\n"
        f"port = {cfg.port}\n"
        f"max_results = {cfg.max_results}\n"
        f"max_body_chars = {cfg.max_body_chars}\n"
        f"cert_fingerprint = {_toml_str(cfg.cert_fingerprint)}\n"
    )
    tmp = path.with_suffix(".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(path)
    return path
