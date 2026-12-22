"""``scripts/upgrade.sh``, run for real against stub ``uv`` and ``curl`` commands (no network, nothing installed)."""

from __future__ import annotations

import os
import pty
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parent.parent / "scripts" / "upgrade.sh"
REPO = "https://github.com/edelmann-dev/proton-bridge-mcp"
FULL = f"proton-bridge-mcp v{{}} [required:  git+{REPO}@v{{}}]\n- proton-bridge-mcp\n"
# uv prints the closing bracket of a subdirectory requirement on its own line.
READONLY = (
    f"proton-bridge-mcp-readonly v{{}} [required:  git+{REPO}@v{{}}#subdirectory=packages/readonly\n]\n"
    "- proton-bridge-mcp-readonly\n"
)
CHANGELOG = """# CHANGELOG

## v1.10.0 (2026-01-03)

- newest \x1b[31mchange

## v1.9.0 (2026-01-02)

- middle change

## v1.2.0 (2026-01-01)

- old change
"""

UV = """#!/bin/sh
if [ "$2" = list ]; then cat "$STUB_DIR/installed"; else echo "$*" >> "$STUB_DIR/calls"; fi
"""
CURL = """#!/bin/sh
case "$*" in
  *releases/latest) cat "$STUB_DIR/latest" ;;
  */v1.10.0/CHANGELOG.md) cat "$STUB_DIR/changelog" ;;
  *) exit 22 ;;
esac
"""


class Runner:
    def __init__(self, path: Path) -> None:
        self.path = path
        for name, body in {"uv": UV, "curl": CURL}.items():
            (path / name).write_text(body)
            (path / name).chmod(0o755)
        (path / "changelog").write_text(CHANGELOG)
        self.latest(f"{REPO}/releases/tag/v1.10.0")

    def latest(self, url: str) -> None:
        (self.path / "latest").write_text(url)

    def run(self, installed: str, answer: str | None) -> subprocess.CompletedProcess[str]:
        """Run the script; ``answer`` is typed on a terminal, ``None`` means stdin is not a terminal."""
        (self.path / "installed").write_text(installed)
        env = {**os.environ, "PATH": f"{self.path}:{os.environ['PATH']}", "STUB_DIR": str(self.path)}
        master, slave = pty.openpty()
        try:
            if answer is not None:
                os.write(master, f"{answer}\n".encode())
            stdin = subprocess.DEVNULL if answer is None else slave
            return subprocess.run([SCRIPT], stdin=stdin, capture_output=True, text=True, env=env, timeout=30)
        finally:
            os.close(master)
            os.close(slave)

    @property
    def installs(self) -> list[str]:
        calls = self.path / "calls"
        return calls.read_text().splitlines() if calls.exists() else []


@pytest.fixture
def runner(tmp_path: Path) -> Runner:
    return Runner(tmp_path)


def test_upgrades_both_builds_after_confirmation(runner: Runner) -> None:
    result = runner.run(FULL.format("1.9.0", "1.9.0") + READONLY.format("1.2.0", "1.2.0"), "y")
    assert result.returncode == 0, result.stderr
    assert runner.installs == [
        f"tool install git+{REPO}@v1.10.0",
        f"tool install git+{REPO}@v1.10.0#subdirectory=packages/readonly",
    ]
    # Everything since the older of the two, and no terminal escapes.
    assert "newest [31mchange" in result.stdout
    assert "middle change" in result.stdout
    assert "old change" not in result.stdout


@pytest.mark.parametrize("answer", ["", "n", "yikes", None])
def test_installs_nothing_without_a_yes_on_a_terminal(runner: Runner, answer: str | None) -> None:
    result = runner.run(FULL.format("1.9.0", "1.9.0"), answer)
    assert result.returncode == 1
    assert "newest" in result.stdout
    assert runner.installs == []


@pytest.mark.parametrize("version", ["1.10.0", "1.11.0"])
def test_up_to_date_or_newer_is_left_alone(runner: Runner, version: str) -> None:
    result = runner.run(FULL.format(version, version), "y")
    assert result.returncode == 0, result.stderr
    assert "up to date" in result.stdout
    assert runner.installs == []


@pytest.mark.parametrize(
    "source",
    ["", "==1.9.0", "git+https://github.com/someone/proton-bridge-mcp@v1.9.0", f"git+{REPO}-other@v1.9.0"],
)
def test_never_replaces_another_project_of_the_same_name(runner: Runner, source: str) -> None:
    result = runner.run(f"proton-bridge-mcp v1.9.0 [required: {source}]\n- proton-bridge-mcp\n", "y")
    assert result.returncode == 1
    assert "does not come from" in result.stderr
    assert runner.installs == []


def test_not_installed_with_uv(runner: Runner) -> None:
    result = runner.run("ruff v0.17.7 [required: ]\n- ruff\n", "y")
    assert result.returncode == 1
    assert "no uv tool install found" in result.stderr


@pytest.mark.parametrize(
    "url", ["", f"{REPO}/releases", f"{REPO}/releases/tag/v1.10.0#x", "https://example.com/v1.10.0"]
)
def test_refuses_an_unexpected_latest_release(runner: Runner, url: str) -> None:
    runner.latest(url)
    result = runner.run(FULL.format("1.9.0", "1.9.0"), "y")
    assert result.returncode == 1
    assert "unexpected latest release" in result.stderr
    assert runner.installs == []
