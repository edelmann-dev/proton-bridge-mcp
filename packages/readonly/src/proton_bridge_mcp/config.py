"""Local configuration: where things live, what mode the server runs in.

The config file holds no secrets. The Bridge password lives in the macOS
Keychain (see ``keychain.py``); the pinned Bridge certificate is public data.
"""

from __future__ import annotations

import ipaddress
import os
import tomllib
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


def load_config(path: Path | None = None) -> Config:
    path = path or config_path()
    if not path.exists():
        raise ConfigError(f"no config at {path}; run `{prog()} setup` in a terminal first")
    with path.open("rb") as f:
        raw = tomllib.load(f)
    triage = raw.pop(TRIAGE_TABLE, {})
    if not isinstance(triage, dict):
        raise ConfigError(f"[{TRIAGE_TABLE}] must be a table")
    if any("password" in k.lower() for k in (*raw, *triage)):
        raise ConfigError("passwords do not belong in the config file; the password lives in the Keychain")
    if "mode" in raw:  # written by 0.1.x: move it into the [triage] table
        legacy = raw.pop("mode")
        if legacy not in ("read-only", "triage"):
            raise ConfigError('mode must be "read-only" or "triage"')
        if "enabled" in triage:
            raise ConfigError(f"mode and [{TRIAGE_TABLE}] enabled are both set; keep only [{TRIAGE_TABLE}]")
        triage = {**triage, "enabled": legacy == "triage"}
    known = {"username", "host", "port", "max_results", "max_body_chars", "cert_fingerprint"}
    unknown = set(raw) - known
    if unknown:
        raise ConfigError(f"unknown config keys: {', '.join(sorted(unknown))}")
    return Config(
        username=str(raw.get("username", "")),
        host=str(raw.get("host", DEFAULT_HOST)),
        port=int(raw.get("port", DEFAULT_PORT)),
        max_results=int(raw.get("max_results", DEFAULT_MAX_RESULTS)),
        max_body_chars=int(raw.get("max_body_chars", DEFAULT_MAX_BODY_CHARS)),
        cert_fingerprint=str(raw.get("cert_fingerprint", "")),
        triage=triage,
    )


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
        "# proton-bridge-mcp configuration, shared by both builds. No secrets here: the Bridge password is in the\n"
        "# macOS Keychain.\n"
        f"username = {_toml_str(cfg.username)}\n"
        f"host = {_toml_str(cfg.host)}\n"
        f"port = {cfg.port}\n"
        f"max_results = {cfg.max_results}\n"
        f"max_body_chars = {cfg.max_body_chars}\n"
        f"cert_fingerprint = {_toml_str(cfg.cert_fingerprint)}\n"
    )
    if cfg.triage:
        text += (
            f"\n[{TRIAGE_TABLE}]\n"
            "# Write settings of the full build (proton-bridge-mcp); the read-only build ignores this table.\n"
            "# enabled = true registers the reversible write tools (triage mode).\n"
        )
        text += "".join(f"{_toml_key(k)} = {_toml_value(v)}\n" for k, v in cfg.triage.items())
    return text


def save_config(cfg: Config, path: Path | None = None) -> Path:
    path = path or config_path()
    text = _render(cfg)  # before touching anything
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(path)
    return path
