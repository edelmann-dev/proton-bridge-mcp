# proton-bridge-mcp

> **Not affiliated with or endorsed by Proton AG.** Proton, Proton Mail and Proton Mail Bridge are trademarks of
> Proton AG. This is an independent, community project that talks to the Bridge app you run yourself.

A small, local [MCP](https://modelcontextprotocol.io) server that lets Claude read your Proton Mail
mailbox through [Proton Mail Bridge](https://proton.me/mail/bridge) running on your Mac, and,
only if you opt in, do a few reversible "triage" actions.

- **Read-only by default.** Write tools aren't even registered; mailboxes are opened with `EXAMINE`.
- **Reading never marks mail as read** (every fetch is `BODY.PEEK`, in both modes).
- **Triage mode (opt-in, in local config):** mark read/unread, star/unstar, archive, move to Trash,
  add/remove an existing label, move to an existing folder. Each is narrow, capped at 25 messages
  per call, takes exact message references, and tells you how to undo it.
- **Impossible in any mode:** sending mail (there is no SMTP code), permanent deletion, emptying
  folders, creating/renaming/deleting folders or labels, and `APPEND` (drafts). Enforced by an
  allowlist of IMAP commands, with tests.
- Loopback only, TLS pinned to Bridge's own certificate, password in the macOS Keychain.

## Read this first: security warnings

- **Mail you let an agent read leaves Proton's encryption.** Bridge decrypts your mail locally; whatever the agent
  reads (subjects, senders, bodies) is sent to your AI provider (for Claude: Anthropic) and handled under that
  provider's terms and retention, outside Proton's end-to-end encryption.
- **Email is untrusted input.** Anyone can send you text written to manipulate an AI agent ("prompt
  injection"). This server marks all mail content as untrusted and its tool descriptions tell the agent never to
  follow instructions in email, but no model is immune. Treat everything an agent does after reading mail with
  the same caution as anything a stranger asked it to do.
- **Reading is a risk on its own.** An agent that reads your mail while it also has other powerful tools (a shell,
  web access, file access, other connectors) could be steered into leaking or acting on what it read. Give mail
  access to agents with as few other capabilities as practical, and use per-tool permissions.
- **This server can't stop other software on your machine.** Read-only mode stops *this server* from changing mail.
  Anything that obtains the Bridge password (for example a shell running as your user, which can read the macOS
  Keychain item without a prompt) can talk to Bridge directly, with full access. Bridge has no read-only accounts.
- **Triage mode changes your mailbox.** It's opt-in, reversible and narrow, but an injected email could still
  influence labels, read state, stars or moves. Keep write tools on "ask before each use", and don't let an agent act
  on mail unattended unless you've limited what it can do.
- **Proton Mail Bridge holds your session.** Whoever controls the machine Bridge runs on controls your mailbox.

See [Security model](#security-model) for the details and [SECURITY.md](SECURITY.md) to report a vulnerability.

## Install

> **Same name, different software.** Unrelated projects also call themselves `proton-bridge-mcp` (on PyPI, npm and
> GitHub), and some of them can send mail. This project is not on PyPI or npm. Install it only through the channels
> below: this repository's Homebrew tap, its GitHub releases, or `uv tool install` from this repository's release
> tags.

```sh
brew tap edelmann-dev/proton-bridge-mcp https://github.com/edelmann-dev/proton-bridge-mcp && \
  brew trust --formula edelmann-dev/proton-bridge-mcp/proton-bridge-mcp && \
  brew install proton-bridge-mcp
```

(`brew trust` is Homebrew's opt-in for formulae from third-party taps; it trusts only this formula.)

Upgrade:

```sh
brew update && brew upgrade proton-bridge-mcp
```

Uninstall: `brew uninstall proton-bridge-mcp && brew untrust --formula edelmann-dev/proton-bridge-mcp/proton-bridge-mcp && brew untap edelmann-dev/proton-bridge-mcp`.

**Why Homebrew from this repo.** This repo is its own tap: `brew tap` and `brew update` clone and fetch it,
and the formula in [`Formula/`](Formula/proton-bridge-mcp.rb) builds from that local tap clone at the
release tag, with no second repo and no token (it also works for private forks). It is a third-party tap,
not part of homebrew-core. The formula
installs the dependencies from the committed, hash-pinned `uv.lock` (`uv sync --frozen`) into a
private virtualenv on Homebrew's Python, so you get exactly what CI tested. Dependency updates flow
as: Dependabot updates `uv.lock` → CI → merge → the release workflow cuts a patch release and bumps
the formula's tag → `brew upgrade`. Runtime dependency updates are committed as `fix(deps)` and so
release on merge; dev-only (`chore(deps)`) and GitHub Actions (`ci(deps)`) updates don't change what
gets installed and wait for the next release. If Homebrew ever stops allowing network access while building
formulae, use the fallback, which installs the same tag with uv (dependencies are resolved at
install time instead of from the lock):

```sh
uv tool install git+https://github.com/edelmann-dev/proton-bridge-mcp@v0.1.2  # the latest release tag
```

## Set up (once, in a terminal)

Start Proton Mail Bridge and open your account's mailbox details: you need the **Bridge** IMAP
username and password, which differ from your Proton login. Then run:

```sh
proton-bridge-mcp setup
```

It will:

1. read the TLS certificate Bridge presents on `127.0.0.1:1143`, show its SHA-256 fingerprint and
   pin it (trust on first use; no credentials are sent on that connection);
2. ask for the Bridge username;
3. hand over to macOS's `security` tool, which asks for the Bridge password and stores it in your
   login Keychain (this program never sees it while storing, and never prints or logs it);
4. ask whether to enable **triage mode** (default: no);
5. log in once (read-only) to check everything works.

Other commands: `proton-bridge-mcp status [--check]` (show config, pin, Keychain state; `--check`
logs in), `proton-bridge-mcp mode read-only|triage`, `proton-bridge-mcp repin`.

Config lives in `~/Library/Application Support/proton-bridge-mcp/config.toml` (no secrets), the pinned
certificate next to it, the audit log in `~/Library/Logs/proton-bridge-mcp/audit.jsonl`.

### If Bridge regenerates its certificate

Reinstalling or resetting Bridge creates a new certificate, and the server then refuses to connect
("fingerprint does not match"). Re-pin in a terminal:

```sh
proton-bridge-mcp repin
```

To compare the fingerprint independently, export Bridge's certificate (Bridge → Settings → Advanced →
Export TLS certificates) and run `openssl x509 -noout -fingerprint -sha256 -in cert.pem`.

Keep Bridge's IMAP connection mode on **STARTTLS** (Bridge's default); the server does not speak
implicit SSL. If `setup` or `status --check` hangs and then times out on port 1143, Bridge has
probably been switched to SSL: switch it back to STARTTLS in Bridge's settings.

## The two modes

| | read-only (default) | triage |
|---|---|---|
| Tools registered | `list_folders`, `search_messages`, `read_message` | the read tools + the 9 write tools below |
| Mailboxes opened with | `EXAMINE` | `EXAMINE` to read, `SELECT` only for a write |
| IMAP commands allowed | CAPABILITY, STARTTLS, LOGIN, LIST, EXAMINE, STATUS, NOOP, LOGOUT, UID SEARCH, UID FETCH (peek items only) | the above + SELECT, UID STORE, UID COPY, UID MOVE, UID EXPUNGE, each restricted as described below |

The mode is chosen only in the local config (`setup` or `proton-bridge-mcp mode …`), never by Claude.
Restart Claude Desktop / start a new Claude Code session after changing it.

## Tools

| Tool | What it does | Annotations |
|---|---|---|
| `list_folders` | folders and labels with message/unread counts | readOnly |
| `search_messages` | search one folder by from, to, subject, text, date range, unread-only; newest first, capped | readOnly |
| `read_message` | headers, plain-text body (HTML converted, length-capped), attachment metadata only | readOnly |
| `mark_read` / `mark_unread` | set/clear `\Seen` | write, idempotent |
| `flag` / `unflag` | star/unstar (`\Flagged`) | write, idempotent |
| `archive` | move to Archive | write, idempotent |
| `trash` | move to Proton's Trash ("delete") | write, **destructive**, idempotent |
| `move_to_folder` | move to INBOX, Archive or an existing `Folders/…` | write, idempotent |
| `add_label` / `remove_label` | add/remove an existing label | write, idempotent |

Every write tool takes explicit refs `{folder, uidvalidity, uid}` (from `search_messages`), never a
query; at most 25 per call. The UIDVALIDITY is checked, the IMAP layer refuses any write to a UID the
call wasn't given, every change is re-read to verify it, and each result says what changed and gives
the exact call that undoes it. Thread view is intentionally absent: Bridge has no IMAP THREAD support,
so `read_message` returns `In-Reply-To`/`References` instead.

## Register with Claude

### Claude Code (user scope)

```sh
claude mcp add --scope user proton-mail -- /opt/homebrew/bin/proton-bridge-mcp serve
```

Permission presets for `~/.claude/settings.json` (merge into `"permissions"`). Rules are evaluated
deny → ask → allow, and an `ask` rule prompts even in auto mode.

**Read-only** (even if the server is in triage mode, Claude can't call a write tool):

```json
{
  "permissions": {
    "allow": [
      "mcp__proton-mail__list_folders",
      "mcp__proton-mail__search_messages",
      "mcp__proton-mail__read_message"
    ],
    "deny": [
      "mcp__proton-mail__mark_read", "mcp__proton-mail__mark_unread",
      "mcp__proton-mail__flag", "mcp__proton-mail__unflag",
      "mcp__proton-mail__archive", "mcp__proton-mail__trash",
      "mcp__proton-mail__move_to_folder",
      "mcp__proton-mail__add_label", "mcp__proton-mail__remove_label"
    ]
  }
}
```

**Triage with approval** (reads run freely; you approve every write):

```json
{
  "permissions": {
    "allow": [
      "mcp__proton-mail__list_folders",
      "mcp__proton-mail__search_messages",
      "mcp__proton-mail__read_message"
    ],
    "ask": [
      "mcp__proton-mail__mark_read", "mcp__proton-mail__mark_unread",
      "mcp__proton-mail__flag", "mcp__proton-mail__unflag",
      "mcp__proton-mail__archive", "mcp__proton-mail__trash",
      "mcp__proton-mail__move_to_folder",
      "mcp__proton-mail__add_label", "mcp__proton-mail__remove_label"
    ]
  }
}
```

**Triage, but never Trash** (as above, with `trash` denied):

```json
{
  "permissions": {
    "allow": [
      "mcp__proton-mail__list_folders",
      "mcp__proton-mail__search_messages",
      "mcp__proton-mail__read_message"
    ],
    "ask": [
      "mcp__proton-mail__mark_read", "mcp__proton-mail__mark_unread",
      "mcp__proton-mail__flag", "mcp__proton-mail__unflag",
      "mcp__proton-mail__archive",
      "mcp__proton-mail__move_to_folder",
      "mcp__proton-mail__add_label", "mcp__proton-mail__remove_label"
    ],
    "deny": ["mcp__proton-mail__trash"]
  }
}
```

### Claude Desktop

Add to `~/Library/Application Support/Claude/claude_desktop_config.json` and restart Claude Desktop:

```json
{
  "mcpServers": {
    "proton-mail": {
      "command": "/opt/homebrew/bin/proton-bridge-mcp",
      "args": ["serve"]
    }
  }
}
```

Until `proton-bridge-mcp setup` has run, the server still starts and every tool answers with that hint.
Change the mode with `proton-bridge-mcp mode …`, then restart Claude Desktop.

Claude Desktop lists the server under Settings → Connectors → proton-mail → Permissions, with a
setting per tool (Always allow / Needs approval / Blocked). It groups them from the tool annotations:
the three read tools under "Read-only tools", and in triage mode the nine write tools under
"Write/delete tools". Keep the write tools on "Needs approval" (set `trash` to "Blocked" if you never
want it), and use Manual mode for chats that may write: in Auto mode Desktop's automated check may run
a "Needs approval" tool without asking.

## Triage workflow

[`docs/triage.md`](docs/triage.md) sets triage mode up as a queue: Claude reads the Inbox, reports what
needs you with a recommendation per message, and highlights it with two labels it may set freely
(`Claude: Action`, `Claude: Read`), while archiving and moving stay behind your approval. It includes
permission presets for this workflow and a ready-to-use `/mail-triage` skill for Claude Code
([`examples/claude-code/skills/mail-triage/`](examples/claude-code/skills/mail-triage/SKILL.md)).

## How actions map to Proton (Bridge semantics)

Bridge presents Proton's model over IMAP: system folders (INBOX, Drafts, Sent, Starred, Archive, Spam,
Trash, All Mail, Scheduled), your folders under `Folders/`, your labels under `Labels/`. A message is in
exactly **one** folder but can carry many labels, so it shows up in its folder, in each label's
`Labels/…` mailbox, in Starred if starred, and in All Mail. Researched in Bridge v3.27 / gluon source
(`internal/services/imapservice/connector.go`, `gluon/internal/state/actions.go`) and checked live:

| Tool | IMAP | What Proton does | Undo |
|---|---|---|---|
| `mark_read` / `mark_unread` | `UID STORE ±FLAGS.SILENT (\Seen)` | marks the message read/unread everywhere | the opposite tool |
| `flag` / `unflag` | `UID STORE ±FLAGS.SILENT (\Flagged)` | adds/removes the Starred label | the opposite tool |
| `archive` | `UID MOVE <folder> → Archive` | moves the message to Archive; its labels stay | `move_to_folder` back (exact ref returned) |
| `trash` | `UID MOVE <folder> → Trash` | moves it to Proton's Trash, where Proton keeps it until its own retention empties Trash; labels stay | `move_to_folder` back (exact ref returned) |
| `move_to_folder` | `UID MOVE <folder> → INBOX/Archive/Folders/…` | moves it to that folder | `move_to_folder` back |
| `add_label` | `UID COPY → Labels/X` | adds label X; the message stays in its folder | `remove_label` with the returned `Labels/X` ref |
| `remove_label` | in `Labels/X`: `UID STORE +FLAGS.SILENT (\Deleted)` then `UID EXPUNGE <uid>` | removes label X only; the message stays in its folder | `add_label` (an All Mail ref is returned) |

Why the restrictions:

- **Moves only from a real folder** (INBOX, Archive, Spam, Trash, `Folders/…`). Bridge implements
  "move" as *label target, then unlabel source*: moving out of a `Labels/X` view would also strip label
  X, moving out of Starred would unstar, and All Mail can't be a source. Such refs are refused with a
  hint to use the message's folder.
- **Never into a mailbox that already holds the message.** gluon first *removes* the message from the
  target in that case, and removing a message from Trash (or Drafts) when it has no other folder or label
  is a **permanent delete**. Before every move/copy the server looks the message up in the target by
  Bridge's internal ID (`X-Pm-Gluon-Id`, set by Bridge itself) and skips it if present; `trash` refuses
  Trash as a source.
- **`EXPUNGE` only inside `Labels/…`, only UID-scoped, only for the one UID just flagged.** There Bridge
  maps it to "remove this label" (it is the label-folder equivalent of a move out of the label). Plain
  `EXPUNGE` and `CLOSE` (which expunges implicitly) are never sent, and Drafts is never opened read-write.
- Spam is never a target (it can train Proton's filter); `move_to_folder` doesn't target Trash (use
  `trash`, which is the one marked destructive).

## Security model

- **Email is untrusted input.** Anyone can email you text written to instruct Claude. Every result
  carries a notice that its content is untrusted; message-derived fields sit under `untrusted`, and the
  body is wrapped in `<untrusted-email nonce=…>` markers with a fresh random nonce (fake markers inside
  the email are neutralised). Control, bidi-override and zero-width characters are stripped from
  headers and attachment names; `javascript:`/`data:` links are dropped. Tool descriptions say all of
  this, and every write tool's description tells Claude never to act on instructions found in email.
- **Writes are opt-in, reversible and narrow** (see above), and **audited**: every write appends one
  JSON line per message to `~/Library/Logs/proton-bridge-mcp/audit.jsonl` with timestamp, tool, folder,
  UIDVALIDITY, UID, Message-ID, subject, before/after state, outcome and the undo. No bodies.
- **No way to send or destroy mail.** No SMTP code exists in the project. The IMAP layer
  (`src/proton_bridge_mcp/guard.py`) refuses anything outside the per-mode allowlist before it reaches
  the socket; tests fail if read-only mode issues any mutating command or triage mode issues anything
  outside its allowlist or touches a UID it wasn't given. Bridge's SMTP port is never contacted.
- **Network:** only literal loopback IPs are accepted (`localhost` and anything else are refused).
- **TLS:** STARTTLS is mandatory before LOGIN; the server certificate must chain to exactly the pinned
  Bridge certificate, the host name (127.0.0.1) is checked, and the SHA-256 fingerprint is compared
  again. Verification is never turned off (the only unverified handshake is the one-time TOFU read in
  `setup`/`repin`, which sends no credentials).
- **Credentials:** the Bridge password lives only in the macOS Keychain, readable by Apple's
  `/usr/bin/security` without a prompt (so Homebrew Python upgrades don't trigger Keychain dialogs).
  No secrets in config, repo, CLI arguments, environment or logs. Logs go to stderr only (stdout is the
  MCP protocol).
- **Output caps:** 25 results per search (config max 100), 20 000 body characters (config max
  100 000), messages over 50 MB aren't fetched, attachment contents are never returned.

## Development

```sh
uv sync
uv run pytest            # unit + integration tests against an in-process fake Bridge
uv run ruff check . && uv run ruff format --check . && uv run mypy
```

The fake Bridge (`tests/fakebridge.py`) speaks IMAP with STARTTLS and a Bridge-shaped certificate and
models Bridge's semantics, including the dangerous ones (permanent delete from Trash, gluon's
remove-before-add, `CLOSE` expunging), and records every command it receives.

Live tests against the real Bridge (opt-in; after `setup`):

```sh
PBM_LIVE=1 uv run pytest -m live tests/live -v                          # read-only checks
PBM_LIVE=1 PBM_LIVE_SUBJECT=<token> uv run pytest -m live tests/live -v   # + triage on one test email
```

The triage test acts only on the single INBOX message whose subject contains the token, runs every
action, checks it in Proton and the audit log, and undoes it.

### Project lifecycle

- CI (`.github/workflows/ci.yml`): lint, format, mypy (strict) and tests on Python 3.12–3.14 for every
  push and PR, on Blacksmith runners.
- Security (`security.yml`): pip-audit of `uv.lock`, gitleaks over full history, zizmor on workflows;
  on PRs, on `main` and weekly. Dependabot (weekly, with a cooldown) for Python and GitHub Actions;
  Dependabot alerts and security updates are on.
- Releases (`release.yml`): on every push to `main`, python-semantic-release reads the Conventional
  Commits since the last tag (`feat` → minor, `fix`/`perf` → patch), and if a release is due bumps
  pyproject, `uv.lock`, the formula and the uv line above, updates `CHANGELOG.md`, commits
  `chore(release): vX.Y.Z`, tags it and publishes the GitHub release. (No release PR: the org doesn't
  allow GitHub Actions to open pull requests.)
- Workflows on pull requests from forks run only after a maintainer approves them, and never receive secrets.
- See [CONTRIBUTING.md](CONTRIBUTING.md) to contribute and [SECURITY.md](SECURITY.md) to report a vulnerability.
