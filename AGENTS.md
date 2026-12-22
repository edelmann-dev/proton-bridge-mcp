# Agent guide

Instructions for AI coding agents working on this repository. Humans: see [CONTRIBUTING.md](CONTRIBUTING.md).
Read that file and [docs/security.md](docs/security.md) before changing guard, credential, config or write code.

This is a local MCP server that gives an AI agent access to a real Proton Mail mailbox through Proton Mail Bridge.
Treat every change as security-relevant.

## Layout

- `packages/readonly/src/proton_bridge_mcp/` is the **read-only build** (`proton-bridge-mcp-readonly`). It's a
  complete server: IMAP guard, config, credentials, TLS pinning, CLI and read tools.
- `src/proton_bridge_mcp_triage/` is the **full build** (`proton-bridge-mcp`). It extends the read-only package
  with opt-in triage writes: a guard subclass, policy rules, the write tools, the audit log and the `mode` command.
- `tests/` covers both builds. They run against the in-process fake Bridge in `tests/fakebridge.py`.
  `tests/live/` is opt-in and runs against a real Bridge.
- `fuzz/` holds the Atheris fuzz harnesses (`fuzz.yml` runs them; x86_64 Linux only). They may import both
  builds; keep them out of both packages.
- `scripts/upgrade.sh` upgrades `uv tool` installs for users. It isn't part of either package: the server itself
  must never check for updates or go online.
- `Formula/` holds the two Homebrew formulae. `docs/plans/` holds the roadmap.

## Invariants (never break these)

- The server never sends mail, deletes permanently, creates/renames/deletes folders or labels, or appends
  messages. Writes are opt-in (triage mode), limited to an allow-list and reversible. Each write is recorded in
  the audit log. If the audit write fails after the mailbox change succeeded, the tool result carries
  `audit_error` instead, so a completed write isn't guaranteed to have an entry.
- The read-only package never imports `proton_bridge_mcp_triage`, and never sends anything but read commands.
  Write code belongs only in the triage package. `tests/test_structure.py` checks each read-only file for direct
  imports of triage modules and for the literal package name. It doesn't follow transitive imports (for example
  through a third-party module), so don't rely on it alone.
- The IMAP guards (`guard.py` in each package) deny by default. They check the exact command, the argument
  shapes and the folder/label policy. Never loosen a check to make a feature work. Add a precise rule and add
  tests that show what it still refuses.
- Loopback only, with TOFU-pinned TLS. The password comes only from the Keychain, a systemd credential or a
  permission-checked file. It never comes from config files, CLI arguments, environment variables or logs.
  Logs go to stderr.
- Email content is untrusted input. `content.py` strips control and format characters from headers, filenames
  and links. Message bodies keep them and are only wrapped in the untrusted-content envelope, so treat bodies
  as hostile. Don't bypass `content.py`.
- Managed mode (`PROTON_BRIDGE_MCP_MANAGED=1`) fails closed and never writes config.

## Commands

```sh
uv sync
uv run pytest                       # all non-live tests (fake Bridge); must pass on 3.12–3.14
uv run ruff check . && uv run ruff format --check . && uv run mypy   # mypy is strict
uv lock --check                     # CI fails if uv.lock is stale
```

Live tests run only against a maintainer's own test mailbox: `PBM_LIVE=1 uv run pytest -m live tests/live`.
Never run them, or any tool that writes, against a mailbox without the owner's explicit go-ahead.

## Conventions

- Commits and PR titles use [Conventional Commits](https://www.conventionalcommits.org/). Releases are generated
  from them, so the type matters: `feat` is a minor release, `fix`/`perf` a patch, `!` a breaking change.
- Changes land through PRs to `main`; follow `.github/pull_request_template.md`.
- Don't edit version numbers by hand. python-semantic-release bumps both `pyproject.toml` files, the formulae,
  the README and the pinned `proton-bridge-mcp-readonly @ git+…@vX.Y.Z` dependency together (see
  `[tool.semantic_release]`).
- Nothing is published to PyPI or npm (`Private :: Do Not Upload`). The full build depends on the read-only build
  through a git URL, not a bare package name, to prevent dependency confusion. Keep it that way.
- GitHub Actions: only GitHub-owned actions and `astral-sh/setup-uv` are allowed, pinned to a full commit SHA.
- Tests use made-up data only. Never put real mail, addresses or credentials in code, tests, logs or PRs.
- Behaviour changes need tests and doc updates (README, `docs/security.md`, `docs/triage.md` as relevant).
