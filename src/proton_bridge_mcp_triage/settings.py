"""The full build's write settings: the [triage] table of the shared config file.

The read-only build keeps that table as written and never acts on it. This module is the only place that turns
it into settings, and it refuses anything it doesn't know.

    [triage]
    enabled = true                       # triage mode: register write tools (default false)
    tools = ["add_label"]                # only these write tools (default: all of them)
    allowed_labels = ["Claude: Action"]  # add_label/remove_label only for these labels (default: any label)
    audit_subjects = false               # leave subjects out of the audit log (default true)

Limits are enforced three times: only the allowed tools are registered, each tool checks them again, and the IMAP
guard allows only the commands those tools need (and only on the allowed labels).
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import StrEnum

from proton_bridge_mcp.bridge import LABELS_PREFIX
from proton_bridge_mcp.config import TRIAGE_TABLE, Config, ConfigError, nfc, valid_name


class Mode(StrEnum):
    READ_ONLY = "read-only"
    TRIAGE = "triage"


WRITE_TOOLS = (
    "mark_read",
    "mark_unread",
    "flag",
    "unflag",
    "archive",
    "trash",
    "move_to_folder",
    "add_label",
    "remove_label",
)
KNOWN_KEYS = frozenset({"enabled", "tools", "allowed_labels", "audit_subjects"})


@dataclass(frozen=True)
class TriageSettings:
    mode: Mode
    tools: frozenset[str]  # write tools to register
    allowed_labels: frozenset[str] | None  # full names ("Labels/X"), None: any existing label
    audit_subjects: bool


def _str_list(key: str, value: object) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) and valid_name(v) for v in value):
        raise ConfigError(f"[{TRIAGE_TABLE}] {key} must be a list of names (no control characters)")
    return value


def label_folder(name: str) -> str:
    """The Labels/ folder name (NFC) for a label given with or without the prefix."""
    name = nfc(name)
    return name if name.startswith(LABELS_PREFIX) else f"{LABELS_PREFIX}{name}"


def settings_of(cfg: Config) -> TriageSettings:
    """Parse and validate the [triage] table; unknown keys or wrong types are errors."""
    table = cfg.triage
    unknown = set(table) - KNOWN_KEYS
    if unknown:
        raise ConfigError(f"unknown keys in [{TRIAGE_TABLE}]: {', '.join(sorted(unknown))}")
    enabled = table.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ConfigError(f"[{TRIAGE_TABLE}] enabled must be true or false")
    tools = frozenset(WRITE_TOOLS)
    if "tools" in table:
        listed = _str_list("tools", table["tools"])
        bad = sorted(set(listed) - set(WRITE_TOOLS))
        if bad:
            raise ConfigError(f"[{TRIAGE_TABLE}] tools: unknown {', '.join(bad)} (known: {', '.join(WRITE_TOOLS)})")
        tools = frozenset(listed)
    labels = None
    if "allowed_labels" in table:
        labels = frozenset(label_folder(n) for n in _str_list("allowed_labels", table["allowed_labels"]))
        if LABELS_PREFIX in labels:
            raise ConfigError(f"[{TRIAGE_TABLE}] allowed_labels: {LABELS_PREFIX!r} names no label")
    audit_subjects = table.get("audit_subjects", True)
    if not isinstance(audit_subjects, bool):
        raise ConfigError(f"[{TRIAGE_TABLE}] audit_subjects must be true or false")
    return TriageSettings(
        mode=Mode.TRIAGE if enabled else Mode.READ_ONLY,
        tools=tools,
        allowed_labels=labels,
        audit_subjects=audit_subjects,
    )


def mode_of(cfg: Config) -> Mode:
    """Triage mode only if [triage] enabled is exactly true (and the whole table is valid)."""
    return settings_of(cfg).mode


def with_mode(cfg: Config, mode: Mode) -> Config:
    return replace(cfg, triage={**cfg.triage, "enabled": mode is Mode.TRIAGE})
