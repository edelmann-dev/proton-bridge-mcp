"""Read-only MCP server for Proton Mail through Proton Mail Bridge (the read-only build; no write code)."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("proton-bridge-mcp-readonly")
except PackageNotFoundError:  # pragma: no cover - running from a source tree without metadata
    __version__ = "0.0.0"


def main() -> None:
    from .cli import main as cli_main

    raise SystemExit(cli_main())
