"""Local MCP server for Proton Mail through Proton Mail Bridge: read-only by default, opt-in triage."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("proton-bridge-mcp")
except PackageNotFoundError:  # pragma: no cover - running from a source tree without metadata
    __version__ = "0.0.0"


def main() -> None:
    from .cli import main as cli_main

    raise SystemExit(cli_main())
