"""Bridge password storage in the macOS Keychain, through Apple's ``security`` tool.

Why ``/usr/bin/security`` and not a Python Keychain binding: an item is trusted
for the app that created it. Created by ``security``, it stays readable by
``security`` without a Keychain dialog, even after Homebrew upgrades Python
(which would otherwise pop an "allow access" dialog and stall the MCP server).

The password never passes through this process when it is stored: ``security
add-generic-password ... -w`` with no value prompts for it on the terminal
itself. It is read back only to log in to Bridge, never logged or printed.
"""

from __future__ import annotations

import subprocess

SECURITY = "/usr/bin/security"
SERVICE = "proton-bridge-mcp"
LABEL = "proton-bridge-mcp (Proton Mail Bridge IMAP password)"


class KeychainError(Exception):
    pass


TIMEOUT = 15


def _check_username(username: str) -> None:
    if not username or username.startswith("-") or any(ord(c) < 0x20 for c in username):
        raise KeychainError("invalid username")


def store_password_interactively(username: str) -> None:
    """Let ``security`` prompt the user for the password on the terminal and store it.

    ``-w`` must stay the last argument: with no value after it, ``security`` prompts for the password.
    ``-T /usr/bin/security`` trusts only Apple's tool to read the item without a dialog.
    """
    _check_username(username)
    result = subprocess.run(  # noqa: S603 - fixed binary, no shell, no secret in argv
        [SECURITY, "add-generic-password", "-U", "-s", SERVICE, "-a", username, "-l", LABEL, "-T", SECURITY, "-w"],
        check=False,
    )
    if result.returncode != 0:
        raise KeychainError(f"`security add-generic-password` failed (exit {result.returncode})")


def get_password(username: str) -> str:
    _check_username(username)
    try:
        result = subprocess.run(  # noqa: S603
            [SECURITY, "find-generic-password", "-s", SERVICE, "-a", username, "-w"],
            capture_output=True,
            check=False,
            timeout=TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        raise KeychainError("the Keychain did not answer (is it locked?)") from None
    except FileNotFoundError:
        raise KeychainError(f"{SECURITY} not found; this server needs the macOS Keychain") from None
    if result.returncode != 0:
        raise KeychainError(
            "no Bridge password in the Keychain for this username; run `proton-bridge-mcp setup` in a terminal"
        )
    password = result.stdout.decode("utf-8", "strict").removesuffix("\n")
    if not password:
        raise KeychainError("the Keychain item is empty; run `proton-bridge-mcp setup` again")
    return password


def has_password(username: str) -> bool:
    _check_username(username)
    try:
        result = subprocess.run(  # noqa: S603
            [SECURITY, "find-generic-password", "-s", SERVICE, "-a", username],
            capture_output=True,
            check=False,
            timeout=TIMEOUT,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return False
    return result.returncode == 0
