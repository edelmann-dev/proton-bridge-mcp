"""Credential sources, managed mode, pinning from a file, non-interactive setup, logging hygiene."""

from __future__ import annotations

import logging
import os
import stat
from pathlib import Path

import pytest

from proton_bridge_mcp import config as config_mod
from proton_bridge_mcp import credentials
from proton_bridge_mcp.config import Config, ConfigError, load_config, save_config
from proton_bridge_mcp.credentials import CredentialError
from proton_bridge_mcp.tls import fingerprint_pem

from .fakebridge import FakeBridge

REAL_DEFAULT_SOURCE = credentials.default_source  # captured before the autouse fixture patches it

# -- the file source --------------------------------------------------------------------------


def _pw_file(tmp_path: Path, content: bytes = b"s3cret\n", mode: int = 0o600) -> Path:
    p = tmp_path / "bridge-password"
    p.write_bytes(content)
    p.chmod(mode)
    return p


@pytest.mark.parametrize("mode", [0o600, 0o400])
def test_file_source_reads_owner_only_files(tmp_path, mode):
    assert credentials.read_file(_pw_file(tmp_path, mode=mode)) == "s3cret"


def test_file_source_strips_exactly_one_newline(tmp_path):
    assert credentials.read_file(_pw_file(tmp_path, b"s3cret\n\n")) == "s3cret\n"
    assert credentials.read_file(_pw_file(tmp_path, b"s3cret")) == "s3cret"


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o660, 0o700, 0o602])
def test_file_source_refuses_loose_modes(tmp_path, mode):
    with pytest.raises(CredentialError, match="mode 0600 or 0400"):
        credentials.read_file(_pw_file(tmp_path, mode=mode))


def test_file_source_refuses_symlinks_directories_and_relative_paths(tmp_path):
    target = _pw_file(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(CredentialError, match="opened safely"):
        credentials.read_file(link)
    d = tmp_path / "dir"
    d.mkdir(mode=0o700)
    with pytest.raises(CredentialError):
        credentials.read_file(d)
    with pytest.raises(CredentialError, match="absolute"):
        credentials.read_file(Path("relative/path"))
    with pytest.raises(CredentialError, match="does not exist"):
        credentials.read_file(tmp_path / "missing")


def test_file_source_refuses_empty_or_huge_files(tmp_path):
    with pytest.raises(CredentialError, match="empty"):
        credentials.read_file(_pw_file(tmp_path, b"\n"))
    with pytest.raises(CredentialError, match="too large"):
        credentials.read_file(_pw_file(tmp_path, b"x" * 5000))


def test_file_source_messages_never_contain_the_password(tmp_path):
    p = _pw_file(tmp_path, b"s3cret-value\n", mode=0o644)
    with pytest.raises(CredentialError) as e:
        credentials.read_file(p)
    assert "s3cret" not in str(e.value)


def test_write_file_creates_0600_and_never_overwrites_or_follows_links(tmp_path):
    p = tmp_path / "sub" / "bridge-password"
    credentials.write_file(p, "pw")
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert credentials.read_file(p) == "pw"
    with pytest.raises(CredentialError, match="already exists"):
        credentials.write_file(p, "other")
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "elsewhere")
    with pytest.raises((CredentialError, OSError)):
        credentials.write_file(link, "pw")
    assert not (tmp_path / "elsewhere").exists()


# -- systemd credentials and the default -------------------------------------------------------------


def test_systemd_credential_needs_the_unit(tmp_path, monkeypatch):
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    with pytest.raises(CredentialError, match="CREDENTIALS_DIRECTORY"):
        credentials.read_systemd_credential()
    (tmp_path / credentials.SYSTEMD_CREDENTIAL).write_text("from-systemd\n")
    (tmp_path / credentials.SYSTEMD_CREDENTIAL).chmod(0o400)
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    cfg = Config(username="u", credential_source="systemd-credential")
    assert credentials.provider(cfg)("u") == "from-systemd"


def test_no_default_source_outside_macos(monkeypatch):
    monkeypatch.setattr(credentials, "default_source", REAL_DEFAULT_SOURCE)
    monkeypatch.setattr(credentials.sys, "platform", "linux")
    with pytest.raises(ConfigError, match="no credential_source"):
        credentials.provider(Config(username="u"))
    monkeypatch.setattr(credentials.sys, "platform", "darwin")
    assert credentials.source_of(Config(username="u")) == "macos-keychain"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"credential_source": "command"},
        {"credential_source": "file"},
        {"credential_source": "file", "credential_file": "relative"},
        {"credential_file": "/abs/path"},
        {"credential_source": "macos-keychain", "credential_file": "/abs/path"},
    ],
)
def test_bad_credential_settings_refused(kwargs):
    with pytest.raises(ConfigError):
        Config(username="u", **kwargs)


def test_credential_settings_round_trip(tmp_path):
    p = tmp_path / "config.toml"
    cfg = Config(username="u", credential_source="file", credential_file="/etc/pbm/bridge-password")
    save_config(cfg, p)
    assert load_config(p) == cfg


# -- managed mode -----------------------------------------------------------------------------------


@pytest.fixture
def managed_dir(tmp_path, monkeypatch):
    d = tmp_path / "etc"
    d.mkdir(mode=0o755)
    save_config(Config(username="u", cert_fingerprint="AA"), d / "config.toml")
    (d / "config.toml").chmod(0o644)
    (d / "bridge-cert.pem").write_text("PEM")
    (d / "bridge-cert.pem").chmod(0o644)
    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(d))
    monkeypatch.setenv("PROTON_BRIDGE_MCP_MANAGED", "1")
    return d


def _as_root_owned(monkeypatch):
    """Pretend files are owned by root (tests can't chown)."""

    def fake(st: os.stat_result) -> os.stat_result:
        values = list(st)
        values[stat.ST_UID] = 0
        return os.stat_result(values)

    real_lstat, real_fstat = os.lstat, os.fstat
    monkeypatch.setattr(config_mod.os, "lstat", lambda p: fake(real_lstat(p)))
    monkeypatch.setattr(config_mod.os, "fstat", lambda fd: fake(real_fstat(fd)))


def test_managed_mode_refuses_files_not_owned_by_root(managed_dir):
    with pytest.raises(ConfigError, match="owned by root"):
        load_config()


def test_managed_mode_reads_root_owned_files(managed_dir, monkeypatch):
    _as_root_owned(monkeypatch)
    assert load_config().username == "u"
    assert config_mod.read_pinned_cert() == "PEM"


@pytest.mark.parametrize("target", ["config.toml", "bridge-cert.pem", "."])
def test_managed_mode_refuses_group_or_world_writable(managed_dir, monkeypatch, target):
    _as_root_owned(monkeypatch)
    (managed_dir / target).chmod(0o775 if target == "." else 0o664)
    with pytest.raises(ConfigError, match="writable by group or others"):
        load_config() if target != "bridge-cert.pem" else config_mod.read_pinned_cert()


def test_managed_mode_refuses_symlinks(managed_dir, monkeypatch, tmp_path):
    _as_root_owned(monkeypatch)
    real = tmp_path / "real.toml"
    (managed_dir / "config.toml").rename(real)
    (managed_dir / "config.toml").symlink_to(real)
    with pytest.raises(ConfigError, match="opened safely"):
        load_config()


def test_managed_mode_refuses_to_run_as_root(managed_dir, monkeypatch):
    _as_root_owned(monkeypatch)
    monkeypatch.setattr(config_mod.os, "geteuid", lambda: 0)
    with pytest.raises(ConfigError, match="not root"):
        load_config()


def test_managed_mode_needs_a_fixed_config_dir(managed_dir, monkeypatch):
    monkeypatch.delenv("PROTON_BRIDGE_MCP_CONFIG_DIR")
    with pytest.raises(ConfigError, match="fixed PROTON_BRIDGE_MCP_CONFIG_DIR"):
        load_config()


def test_managed_mode_never_writes(managed_dir, monkeypatch, capsys):
    from proton_bridge_mcp import cli

    _as_root_owned(monkeypatch)
    before = (managed_dir / "config.toml").read_bytes()
    with pytest.raises(ConfigError, match="managed mode"):
        save_config(load_config())
    for argv in (["repin"], ["pin", "--from-file", str(managed_dir / "bridge-cert.pem"), "--yes"], ["setup"]):
        assert cli.main(argv) != 0, argv
    assert (managed_dir / "config.toml").read_bytes() == before


# -- pin --from-file and non-interactive setup -------------------------------------------------------------


def _cert_file(bridge: FakeBridge, tmp_path: Path) -> Path:
    p = tmp_path / "cert.pem"
    p.write_bytes(bridge.cert_pem)
    return p


def test_non_interactive_setup_then_pin_from_file(bridge, tmp_path, monkeypatch):
    from proton_bridge_mcp import cli

    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path / "cfg"))
    pw = tmp_path / "bridge-password"
    credentials.write_file(pw, FakeBridge.PASSWORD)
    argv = [
        "setup",
        "--non-interactive",
        "--username",
        FakeBridge.USER,
        "--port",
        str(bridge.port),
        "--cert-file",
        str(_cert_file(bridge, tmp_path)),
        "--credential-source",
        "file",
        "--credential-file",
        str(pw),
    ]
    assert cli.main(argv) == 0  # includes a real login against the fake Bridge
    cfg = load_config()
    assert (cfg.credential_source, cfg.credential_file) == ("file", str(pw))
    assert cfg.cert_fingerprint == fingerprint_pem(bridge.cert_pem.decode())
    # pin again from the exported file: no prompt with --yes, and the login check passes
    assert cli.main(["pin", "--from-file", str(_cert_file(bridge, tmp_path)), "--yes"]) == 0


def test_pin_from_file_refuses_keys_and_bundles(bridge, tmp_path, monkeypatch):
    from proton_bridge_mcp import cli

    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path))
    save_config(Config(username="u", cert_fingerprint="OLD"))
    with_key = tmp_path / "with-key.pem"
    with_key.write_bytes(bridge.cert_pem + b"-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n")
    bundle = tmp_path / "bundle.pem"
    bundle.write_bytes(bridge.cert_pem + bridge.cert_pem)
    for path in (with_key, bundle):
        assert cli.main(["pin", "--from-file", str(path), "--yes", "--no-check"]) == 1
    assert load_config().cert_fingerprint == "OLD"


def test_non_interactive_setup_needs_its_settings(tmp_path, monkeypatch, capsys):
    from proton_bridge_mcp import cli

    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path))
    assert cli.main(["setup", "--non-interactive"]) == 1
    assert "--username and --cert-file" in capsys.readouterr().err


# -- logging and shutdown ----------------------------------------------------------------------------------


def test_logging_keeps_third_party_loggers_quiet():
    from proton_bridge_mcp.cli import _configure_logging

    _configure_logging()
    assert logging.getLogger("mcp.server.lowlevel").getEffectiveLevel() >= logging.WARNING
    assert logging.getLogger("proton_bridge_mcp.server").getEffectiveLevel() == logging.INFO


@pytest.mark.parametrize("error", [BrokenPipeError, ConnectionResetError, EOFError])
def test_serve_exits_cleanly_when_the_client_goes_away(tmp_path, monkeypatch, error):
    from proton_bridge_mcp import cli

    class Server:
        def run(self, transport: str) -> None:
            raise error()

    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path / "none"))
    build = cli.Build(make_server=lambda cfg, pem, problem: Server())  # type: ignore[arg-type,return-value]
    assert cli.main(["serve"], build) == 0


# -- review round 1: ownership/mode rules, FIFOs, directories --------------------------------------------------


def _fake_owner(monkeypatch, uid: int, mode: int | None = None):
    real_fstat = os.fstat

    def fstat(fd):
        values = list(real_fstat(fd))
        values[stat.ST_UID] = uid
        if mode is not None:
            values[stat.ST_MODE] = stat.S_IFREG | mode
        return os.stat_result(values)

    monkeypatch.setattr(credentials.os, "fstat", fstat)


@pytest.mark.parametrize("mode", [0o440, 0o400, 0o640, 0o600])
def test_root_owned_secrets_may_be_group_readable(tmp_path, monkeypatch, mode):
    """systemd >= 254 hands a User= service its credential as root-owned 0440 plus an ACL."""
    p = _pw_file(tmp_path)
    _fake_owner(monkeypatch, 0, mode)
    assert credentials.read_file(p) == "s3cret"


@pytest.mark.parametrize("mode", [0o444, 0o660, 0o644, 0o604])
def test_root_owned_secrets_must_not_be_writable_or_world_readable(tmp_path, monkeypatch, mode):
    p = _pw_file(tmp_path)
    _fake_owner(monkeypatch, 0, mode)
    with pytest.raises(CredentialError, match="owned by root"):
        credentials.read_file(p)


def test_secrets_owned_by_someone_else_are_refused(tmp_path, monkeypatch):
    p = _pw_file(tmp_path)
    _fake_owner(monkeypatch, os.geteuid() + 4242)
    with pytest.raises(CredentialError, match="owned by this user or root"):
        credentials.read_file(p)


def test_a_fifo_is_refused_without_blocking(tmp_path):
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(CredentialError, match="not a regular file"):
        credentials.read_file(fifo)


def test_systemd_credentials_directory_must_not_be_a_symlink_or_relative(tmp_path, monkeypatch):
    real = tmp_path / "real"
    real.mkdir()
    (real / credentials.SYSTEMD_CREDENTIAL).write_text("pw\n")
    (real / credentials.SYSTEMD_CREDENTIAL).chmod(0o400)
    (tmp_path / "link").symlink_to(real)
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path / "link"))
    with pytest.raises(CredentialError, match="opened safely"):
        credentials.read_systemd_credential()
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path / "link") + "/")  # a trailing slash must not follow
    with pytest.raises(CredentialError, match="opened safely"):
        credentials.read_systemd_credential()
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", "relative/dir")
    with pytest.raises(CredentialError, match="absolute"):
        credentials.read_systemd_credential()


def test_write_file_replaces_through_a_new_file(tmp_path):
    p = tmp_path / "bridge-password"
    credentials.write_file(p, "old")
    credentials.write_file(p, "new", replace=True)
    assert credentials.read_file(p) == "new"
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert sorted(x.name for x in tmp_path.iterdir()) == ["bridge-password"]  # no temp file left


# -- review round 1: managed mode edges ---------------------------------------------------------------------


@pytest.mark.parametrize("value", ["true", "yes", "1 ", "on"])
def test_managed_flag_typos_fail_closed(managed_dir, monkeypatch, value):
    monkeypatch.setenv("PROTON_BRIDGE_MCP_MANAGED", value)
    with pytest.raises(ConfigError, match="PROTON_BRIDGE_MCP_MANAGED"):
        load_config()


def test_managed_mode_refuses_a_symlinked_directory_relative_dir_and_fifo(managed_dir, monkeypatch, tmp_path):
    _as_root_owned(monkeypatch)
    (tmp_path / "dirlink").symlink_to(managed_dir)
    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path / "dirlink"))
    with pytest.raises(ConfigError, match="opened safely"):
        load_config()
    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", "relative/etc")
    with pytest.raises(ConfigError, match="absolute"):
        load_config()
    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(managed_dir))
    (managed_dir / "bridge-cert.pem").unlink()
    os.mkfifo(managed_dir / "bridge-cert.pem", 0o644)
    with pytest.raises(ConfigError, match="regular file"):
        config_mod.read_pinned_cert()


def test_managed_mode_refuses_a_symlinked_certificate(managed_dir, monkeypatch, tmp_path):
    _as_root_owned(monkeypatch)
    real = tmp_path / "cert.pem"
    (managed_dir / "bridge-cert.pem").rename(real)
    (managed_dir / "bridge-cert.pem").symlink_to(real)
    with pytest.raises(ConfigError, match="opened safely"):
        config_mod.read_pinned_cert()


def test_managed_serve_refuses_to_start_on_a_bad_config(managed_dir, capsys):
    from proton_bridge_mcp import cli

    def must_not_build(*args):
        pytest.fail("a managed service with a bad config must not serve")

    assert cli.main(["serve"], cli.Build(make_server=must_not_build)) == 1  # files aren't root-owned


def test_full_build_mode_command_refuses_in_managed_mode(managed_dir, monkeypatch):
    from proton_bridge_mcp_triage import cli as full_cli

    _as_root_owned(monkeypatch)
    before = (managed_dir / "config.toml").read_bytes()
    assert full_cli.main(["mode", "triage"]) == 1
    assert (managed_dir / "config.toml").read_bytes() == before


# -- review round 1: serve shutdown, logs, setup and pin flows ----------------------------------------------------


def test_serve_exits_cleanly_on_a_real_broken_pipe(tmp_path):
    import subprocess
    import sys

    proc = subprocess.Popen(
        [sys.executable, "-I", "-m", "proton_bridge_mcp", "serve"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={"PROTON_BRIDGE_MCP_CONFIG_DIR": str(tmp_path / "none"), "PATH": os.environ.get("PATH", "")},
    )
    assert proc.stdout is not None and proc.stdin is not None
    proc.stdout.close()  # the client stops reading: the server's next write hits a broken pipe
    request = (
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18",'
        '"capabilities":{},"clientInfo":{"name":"t","version":"1"}}}\n'
    )
    proc.stdin.write(request.encode())
    proc.stdin.flush()
    proc.stdin.close()
    assert proc.stderr is not None
    proc.wait(timeout=30)  # a hung server fails the test instead of stalling CI
    err = proc.stderr.read()
    assert proc.returncode == 0, err.decode()
    assert b"Traceback" not in err


async def test_unexpected_tool_errors_never_carry_their_text(caplog):
    from mcp.server.mcpserver.exceptions import ToolError

    from proton_bridge_mcp.server import run_tool

    def boom() -> None:
        raise ValueError("* 1 FETCH (BODY[] {5} SERVER-TEXT)")

    with caplog.at_level(logging.DEBUG), pytest.raises(ToolError) as e:
        await run_tool(boom)
    assert "SERVER-TEXT" not in str(e.value) and "ValueError" in str(e.value)
    assert "SERVER-TEXT" not in caplog.text


def _interactive(monkeypatch, answers: list[str], secrets: list[str]):
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    it, sec = iter(answers), iter(secrets)
    monkeypatch.setattr("builtins.input", lambda *a: next(it))
    monkeypatch.setattr("getpass.getpass", lambda *a: next(sec))


def test_interactive_linux_setup_writes_nothing_on_a_mismatch(bridge, tmp_path, monkeypatch):
    from proton_bridge_mcp import cli

    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path / "cfg"))
    pw = tmp_path / "bridge-password"
    # trust cert, source, password file; then two different passwords
    _interactive(monkeypatch, ["y", "file", str(pw)], ["one", "two"])
    argv = ["setup", "--username", FakeBridge.USER, "--port", str(bridge.port), "--cert-file"]
    assert cli.main([*argv, str(_cert_file(bridge, tmp_path))]) == 1
    assert not pw.exists() and not (tmp_path / "cfg" / "config.toml").exists()


def test_interactive_linux_setup_creates_and_later_replaces_the_password_file(bridge, tmp_path, monkeypatch):
    from proton_bridge_mcp import cli

    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path / "cfg"))
    pw = tmp_path / "bridge-password"
    argv = ["setup", "--username", FakeBridge.USER, "--port", str(bridge.port), "--cert-file"]
    cert = str(_cert_file(bridge, tmp_path))
    _interactive(monkeypatch, ["y", "file", str(pw)], [FakeBridge.PASSWORD, FakeBridge.PASSWORD])
    assert cli.main([*argv, cert]) == 0
    assert credentials.read_file(pw) == FakeBridge.PASSWORD
    # rerun after a wrong password got stored: setup offers to replace it
    credentials.write_file(pw, "wrong", replace=True)
    _interactive(monkeypatch, ["y", "file", str(pw), "y"], [FakeBridge.PASSWORD, FakeBridge.PASSWORD])
    assert cli.main([*argv, cert]) == 0
    assert credentials.read_file(pw) == FakeBridge.PASSWORD


def test_systemd_setup_skips_the_login_test_outside_the_unit(bridge, tmp_path, monkeypatch, capsys):
    from proton_bridge_mcp import cli

    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    argv = ["setup", "--non-interactive", "--username", FakeBridge.USER, "--port", str(bridge.port)]
    argv += ["--cert-file", str(_cert_file(bridge, tmp_path)), "--credential-source", "systemd-credential"]
    assert cli.main(argv) == 0
    assert "exists only inside the service" in capsys.readouterr().out
    assert load_config().credential_source == "systemd-credential"


@pytest.mark.parametrize(
    "content", [b"\x30\x82\x01\x0a\xff\xfe", b"junk\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"]
)
def test_pin_refuses_files_that_are_not_a_certificate(tmp_path, monkeypatch, content):
    from proton_bridge_mcp import cli

    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path))
    save_config(Config(username="u", cert_fingerprint="OLD"))
    bad = tmp_path / "bad.pem"
    bad.write_bytes(content)
    assert cli.main(["pin", "--from-file", str(bad), "--yes", "--no-check"]) == 1
    assert load_config().cert_fingerprint == "OLD"


def test_pin_tests_before_replacing_a_working_pin(bridge, tmp_path, monkeypatch):
    from proton_bridge_mcp import cli

    other = FakeBridge().start()  # a different self-signed certificate
    try:
        monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path))
        pw = tmp_path / "bridge-password"
        credentials.write_file(pw, FakeBridge.PASSWORD)
        good = fingerprint_pem(bridge.cert_pem.decode())
        save_config(
            Config(
                username=FakeBridge.USER,
                port=bridge.port,
                cert_fingerprint=good,
                credential_source="file",
                credential_file=str(pw),
            )
        )
        wrong = tmp_path / "wrong.pem"
        wrong.write_bytes(other.cert_pem)
        assert cli.main(["pin", "--from-file", str(wrong), "--yes"]) == 1
        assert load_config().cert_fingerprint == good
    finally:
        other.stop()


@pytest.mark.parametrize(
    "extra",
    [["--port", "0"], ["--port", "70000"], ["--port", "x"]],
)
def test_setup_rejects_bad_ports_before_anything_else(tmp_path, monkeypatch, extra):
    from proton_bridge_mcp import cli

    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path))
    with pytest.raises(SystemExit) as e:
        cli.main(["setup", "--non-interactive", *extra])
    assert e.value.code == 2


def test_setup_rejects_a_credential_file_for_another_source(bridge, tmp_path, monkeypatch, capsys):
    from proton_bridge_mcp import cli

    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path / "cfg"))
    argv = ["setup", "--non-interactive", "--username", "u", "--cert-file", str(_cert_file(bridge, tmp_path))]
    argv += ["--credential-source", "systemd-credential", "--credential-file", "/abs/pw"]
    assert cli.main(argv) == 1
    assert "only used with --credential-source file" in capsys.readouterr().err


def test_write_file_without_replace_never_overwrites_a_late_file(tmp_path, monkeypatch):
    p = tmp_path / "bridge-password"
    real_link = os.link

    def racing_link(src, dst):
        pathlib_path = Path(dst)
        pathlib_path.write_text("someone else's\n")  # appears between the check and the link
        return real_link(src, dst)

    monkeypatch.setattr(credentials.os, "link", racing_link)
    with pytest.raises(CredentialError, match="already exists"):
        credentials.write_file(p, "mine")
    assert p.read_text() == "someone else's\n"
    assert sorted(x.name for x in tmp_path.iterdir()) == ["bridge-password"]


def test_macos_setup_stores_in_the_keychain_and_writes_no_source_key(bridge, tmp_path, monkeypatch):
    from proton_bridge_mcp import cli, keychain

    monkeypatch.setattr(credentials, "default_source", REAL_DEFAULT_SOURCE)
    monkeypatch.setattr(credentials.sys, "platform", "darwin")
    monkeypatch.setattr(cli.sys, "platform", "darwin")
    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path / "cfg"))
    stored: list[str] = []
    monkeypatch.setattr(keychain, "has_password", lambda u: False)
    monkeypatch.setattr(keychain, "store_password_interactively", stored.append)
    monkeypatch.setattr(keychain, "get_password", lambda u: FakeBridge.PASSWORD)
    _interactive(monkeypatch, ["y"], [])
    argv = ["setup", "--username", FakeBridge.USER, "--port", str(bridge.port)]
    assert cli.main([*argv, "--cert-file", str(_cert_file(bridge, tmp_path))]) == 0
    assert stored == [FakeBridge.USER]
    assert "credential_source" not in (tmp_path / "cfg" / "config.toml").read_text()


def test_keychain_source_is_refused_off_macos(bridge, tmp_path, monkeypatch, capsys):
    from proton_bridge_mcp import cli

    monkeypatch.setattr(cli.sys, "platform", "linux")
    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path / "cfg"))
    argv = ["setup", "--non-interactive", "--username", "u", "--cert-file", str(_cert_file(bridge, tmp_path))]
    assert cli.main([*argv, "--credential-source", "macos-keychain", "--no-check"]) == 1
    assert "only available on macOS" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("text", "match"),
    [('username = "u"\nport = "abc"\n', "whole number"), ('username = "u"\nport = true\n', "whole number")],
)
def test_bad_number_types_are_config_errors(tmp_path, text, match):
    p = tmp_path / "config.toml"
    p.write_text(text)
    with pytest.raises(ConfigError, match=match):
        load_config(p)


def test_a_non_ascii_pinned_certificate_is_a_config_error(tmp_path, monkeypatch):
    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path))
    (tmp_path / "bridge-cert.pem").write_bytes(b"\xff\xfe")
    with pytest.raises(ConfigError, match="ASCII PEM"):
        config_mod.read_pinned_cert()


# -- CodeRabbit review on the PR ---------------------------------------------------------------------------------


def test_pin_refuses_a_pem_with_bytes_after_the_certificate(bridge, tmp_path, monkeypatch):
    import base64
    import ssl as ssl_mod

    from proton_bridge_mcp import cli

    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path))
    save_config(Config(username="u", cert_fingerprint="OLD"))
    der = ssl_mod.PEM_cert_to_DER_cert(bridge.cert_pem.decode()) + b"\x00extra"
    body = base64.encodebytes(der).decode()
    padded = tmp_path / "padded.pem"
    padded.write_text(f"-----BEGIN CERTIFICATE-----\n{body}-----END CERTIFICATE-----\n")
    assert cli.main(["pin", "--from-file", str(padded), "--yes", "--no-check"]) == 1
    assert load_config().cert_fingerprint == "OLD"


@pytest.mark.parametrize("target", ["config.toml", "bridge-cert.pem", "bridge-cert.tmp"])
def test_setup_refuses_a_password_file_at_its_own_output_paths(bridge, tmp_path, monkeypatch, capsys, target):
    from proton_bridge_mcp import cli

    cfg_dir = tmp_path / "cfg"
    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(cfg_dir))
    argv = ["setup", "--non-interactive", "--username", "u", "--cert-file", str(_cert_file(bridge, tmp_path))]
    argv += ["--credential-source", "file", "--credential-file", str(cfg_dir / target), "--no-check"]
    assert cli.main(argv) == 1
    assert "must not be the config file or the pinned certificate" in capsys.readouterr().err


def test_non_interactive_setup_never_replaces_an_unreadable_config(bridge, tmp_path, monkeypatch):
    from proton_bridge_mcp import cli

    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path))
    (tmp_path / "config.toml").write_text("this is = not [valid toml\n")
    before = (tmp_path / "config.toml").read_bytes()
    argv = ["setup", "--non-interactive", "--username", "u", "--cert-file", str(_cert_file(bridge, tmp_path))]
    assert cli.main([*argv, "--credential-source", "systemd-credential", "--no-check"]) == 1
    assert (tmp_path / "config.toml").read_bytes() == before


def test_systemd_pin_outside_the_unit_needs_no_check_to_replace_a_pin(bridge, tmp_path, monkeypatch):
    from proton_bridge_mcp import cli

    other = FakeBridge().start()
    try:
        monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path))
        monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
        good = fingerprint_pem(bridge.cert_pem.decode())
        save_config(Config(username="u", cert_fingerprint=good, credential_source="systemd-credential"))
        new = tmp_path / "new.pem"
        new.write_bytes(other.cert_pem)
        assert cli.main(["pin", "--from-file", str(new), "--yes"]) == 1
        assert load_config().cert_fingerprint == good
        assert cli.main(["pin", "--from-file", str(new), "--yes", "--no-check"]) == 0
        assert load_config().cert_fingerprint == fingerprint_pem(other.cert_pem.decode())
    finally:
        other.stop()


@pytest.mark.parametrize("bad", ["not a certificate", "mismatch"])
def test_serve_checks_the_pinned_certificate_before_starting(bridge, tmp_path, monkeypatch, bad):
    from proton_bridge_mcp import cli

    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path))
    save_config(
        Config(
            username="u",
            cert_fingerprint=fingerprint_pem(bridge.cert_pem.decode()),
            credential_source="file",
            credential_file="/x/pw",
        )
    )
    other = FakeBridge() if bad == "mismatch" else None
    (tmp_path / "bridge-cert.pem").write_bytes(other.cert_pem if other else b"not a certificate\n")
    problems: list[str | None] = []

    class Server:
        def run(self, transport: str) -> None:
            pass

    def make(cfg, pem, problem):
        problems.append(problem)
        return Server()

    assert cli.main(["serve"], cli.Build(make_server=make)) == 0
    assert problems and problems[0] is not None and "repin" in problems[0]


def test_write_file_keeps_a_maximum_length_password_readable(tmp_path):
    p = tmp_path / "bridge-password"
    credentials.write_file(p, "x" * credentials.MAX_BYTES)
    assert credentials.read_file(p) == "x" * credentials.MAX_BYTES
    with pytest.raises(CredentialError, match="longer than"):
        credentials.write_file(tmp_path / "too-long", "x" * (credentials.MAX_BYTES + 1))


def test_serve_accepts_a_lowercase_fingerprint(bridge, tmp_path, monkeypatch):
    from proton_bridge_mcp import cli

    monkeypatch.setenv("PROTON_BRIDGE_MCP_CONFIG_DIR", str(tmp_path))
    fp = fingerprint_pem(bridge.cert_pem.decode()).lower()
    save_config(Config(username="u", cert_fingerprint=fp, credential_source="file", credential_file="/x/pw"))
    (tmp_path / "bridge-cert.pem").write_bytes(bridge.cert_pem)
    problems: list[str | None] = []

    class Server:
        def run(self, transport: str) -> None:
            pass

    def make(cfg, pem, problem):
        problems.append(problem)
        return Server()

    assert cli.main(["serve"], cli.Build(make_server=make)) == 0
    assert problems == [None]
