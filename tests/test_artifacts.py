"""What each build ships: the read-only wheel holds only the read-only package, the full wheel only the triage
package (it depends on the read-only one), and both carry the same version."""

from __future__ import annotations

import subprocess
import tomllib
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
READ_ONLY_FILES = {
    "__init__.py",
    "__main__.py",
    "bridge.py",
    "cli.py",
    "client.py",
    "config.py",
    "content.py",
    "credentials.py",
    "guard.py",
    "imap_text.py",
    "keychain.py",
    "server.py",
    "tls.py",
    "tools.py",
}


def _pyproject(path: Path) -> dict:
    return tomllib.loads(path.read_text(encoding="utf-8"))


VERSION = _pyproject(ROOT / "pyproject.toml")["project"]["version"]
READ_ONLY_REF = (
    f"proton-bridge-mcp-readonly @ git+https://github.com/edelmann-dev/proton-bridge-mcp@v{VERSION}"
    "#subdirectory=packages/readonly"
)


def test_versions_and_references_agree() -> None:
    """Everything the release bumps carries the same version."""
    full = _pyproject(ROOT / "pyproject.toml")["project"]
    ro = _pyproject(ROOT / "packages/readonly/pyproject.toml")["project"]
    assert full["version"] == ro["version"] == VERSION
    assert READ_ONLY_REF in full["dependencies"]  # by URL and tag, never by an index name
    for formula in ("proton-bridge-mcp", "proton-bridge-mcp-readonly"):
        text = (ROOT / "Formula" / f"{formula}.rb").read_text()
        assert f'tag: "v{VERSION}"' in text and f'version "{VERSION}"' in text, formula
    readme = (ROOT / "README.md").read_text()
    assert readme.count(f"proton-bridge-mcp@v{VERSION}") == 2


@pytest.fixture(scope="module")
def wheels(tmp_path_factory: pytest.TempPathFactory) -> dict[str, zipfile.ZipFile]:
    out = tmp_path_factory.mktemp("dist")
    for package in ("proton-bridge-mcp-readonly", "proton-bridge-mcp"):
        subprocess.run(
            ["uv", "build", "--quiet", "--wheel", "--package", package, "--out-dir", str(out)],
            cwd=ROOT,
            check=True,
        )
    found = {w.name.split("-")[0]: zipfile.ZipFile(w) for w in out.glob("*.whl")}
    assert set(found) == {"proton_bridge_mcp_readonly", "proton_bridge_mcp"}
    return found


def _code(whl: zipfile.ZipFile) -> set[str]:
    return {n for n in whl.namelist() if ".dist-info/" not in n and not n.endswith("/")}


def test_read_only_wheel_holds_only_the_read_only_package(wheels: dict[str, zipfile.ZipFile]) -> None:
    whl = wheels["proton_bridge_mcp_readonly"]
    assert _code(whl) == {f"proton_bridge_mcp/{f}" for f in READ_ONLY_FILES}
    assert not any("triage" in n for n in whl.namelist())
    entry_points = whl.read(next(n for n in whl.namelist() if n.endswith("entry_points.txt"))).decode()
    assert "proton-bridge-mcp-readonly = proton_bridge_mcp:main" in entry_points
    assert "proton_bridge_mcp_triage" not in entry_points
    metadata = whl.read(next(n for n in whl.namelist() if n.endswith("METADATA"))).decode()
    requires = [line for line in metadata.splitlines() if line.startswith("Requires-Dist:")]
    assert requires and not any("proton-bridge-mcp" in r for r in requires)  # nothing pulls in the full build


def test_full_wheel_holds_only_the_triage_package(wheels: dict[str, zipfile.ZipFile]) -> None:
    whl = wheels["proton_bridge_mcp"]
    assert {n.split("/")[0] for n in _code(whl)} == {"proton_bridge_mcp_triage"}
    metadata = whl.read(next(n for n in whl.namelist() if n.endswith("METADATA"))).decode()
    assert f"Requires-Dist: {READ_ONLY_REF}" in metadata
    entry_points = whl.read(next(n for n in whl.namelist() if n.endswith("entry_points.txt"))).decode()
    scripts = [line for line in entry_points.splitlines() if " = " in line]
    assert scripts == ["proton-bridge-mcp = proton_bridge_mcp_triage:main"]
