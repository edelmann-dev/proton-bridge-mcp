"""The full build of proton-bridge-mcp: the read-only server plus the opt-in, reversible triage tools.

This package builds on ``proton_bridge_mcp`` (the read-only server); that package never imports this one.
"""

from proton_bridge_mcp import __version__

__all__ = ["__version__", "main"]


def main() -> None:
    from .cli import main as cli_main

    raise SystemExit(cli_main())
