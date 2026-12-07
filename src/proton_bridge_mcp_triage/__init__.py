"""The full build of proton-bridge-mcp: the read-only server plus the opt-in, reversible triage tools.

This package builds on ``proton_bridge_mcp`` (the read-only build, its own distribution); that package never
imports this one.
"""

from importlib.metadata import PackageNotFoundError, version

from proton_bridge_mcp import __version__ as readonly_version

try:
    __version__ = version("proton-bridge-mcp")
except PackageNotFoundError:  # pragma: no cover - running from a source tree without metadata
    __version__ = "0.0.0"

__all__ = ["__version__", "main"]


def main() -> None:
    if __version__ != readonly_version:  # the release pins both to the same version; a mix is a broken install
        raise SystemExit(
            f"proton-bridge-mcp {__version__} needs proton-bridge-mcp-readonly {__version__}, "
            f"found {readonly_version}; reinstall proton-bridge-mcp"
        )
    from .cli import main as cli_main

    raise SystemExit(cli_main())
