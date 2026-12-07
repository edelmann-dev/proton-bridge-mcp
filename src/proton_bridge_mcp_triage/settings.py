"""The full build's write settings: the [triage] table of the shared config file.

The read-only build keeps that table as written and never reads it. This module is the only place that turns
it into settings, and it refuses anything it doesn't know.
"""

from __future__ import annotations

from dataclasses import replace
from enum import StrEnum

from proton_bridge_mcp.config import TRIAGE_TABLE, Config, ConfigError


class Mode(StrEnum):
    READ_ONLY = "read-only"
    TRIAGE = "triage"


KNOWN_KEYS = frozenset({"enabled"})


def mode_of(cfg: Config) -> Mode:
    """Triage mode only if [triage] enabled is exactly true; unknown keys or wrong types are errors."""
    unknown = set(cfg.triage) - KNOWN_KEYS
    if unknown:
        raise ConfigError(f"unknown keys in [{TRIAGE_TABLE}]: {', '.join(sorted(unknown))}")
    enabled = cfg.triage.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ConfigError(f"[{TRIAGE_TABLE}] enabled must be true or false")
    return Mode.TRIAGE if enabled else Mode.READ_ONLY


def with_mode(cfg: Config, mode: Mode) -> Config:
    return replace(cfg, triage={**cfg.triage, "enabled": mode is Mode.TRIAGE})
