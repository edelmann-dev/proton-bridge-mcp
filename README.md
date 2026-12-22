# proton-bridge-mcp

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/edelmann-dev/proton-bridge-mcp/badge)](https://scorecard.dev/viewer/?uri=github.com/edelmann-dev/proton-bridge-mcp)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18400/badge)](https://www.bestpractices.dev/projects/18400)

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
- Loopback only, TLS pinned to Bridge's own certificate, password in the macOS Keychain (or, on Linux, a systemd
  credential or an owner-only file).
- **Two builds.** `proton-bridge-mcp` is the full build (read-only by default, triage opt-in).
  `proton-bridge-mcp-readonly` contains **no write code at all**: no setting of this program can enable writes.
  See [Builds and modes](#builds-and-modes).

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

See [docs/security.md](docs/security.md) for the threat model and [SECURITY.md](SECURITY.md) to report a vulnerability.

## Install

> **Same name, different software.** Unrelated projects also call themselves `proton-bridge-mcp` (on PyPI, npm and
> GitHub), and some of them can send mail. This project is not on PyPI or npm. Install it only through the channels
> below: this repository's Homebrew tap, its GitHub releases, or `uv tool install` from this repository's release
> tags.

Pick a build (see [Builds and modes](#builds-and-modes)). If you only ever want Claude to read mail, take the
read-only build.

```sh
brew tap edelmann-dev/proton-bridge-mcp https://github.com/edelmann-dev/proton-bridge-mcp

# the full build: read-only by default, triage mode opt-in
brew trust --formula edelmann-dev/proton-bridge-mcp/proton-bridge-mcp && brew install proton-bridge-mcp

# or the read-only build: no write code at all
brew trust --formula edelmann-dev/proton-bridge-mcp/proton-bridge-mcp-readonly && brew install proton-bridge-mcp-readonly
```

(`brew trust` is Homebrew's opt-in for formulae from third-party taps; it trusts only the named formula.) Both
builds can be installed side by side; they share the config, the pinned certificate and the Keychain item.

Upgrade: `brew update && brew upgrade proton-bridge-mcp` (or `proton-bridge-mcp-readonly`). Uninstall: `brew uninstall <formula> && brew untrust --formula
edelmann-dev/proton-bridge-mcp/<formula>`, then `brew untap edelmann-dev/proton-bridge-mcp` once none is left.

**Why Homebrew from this repo.** This repo is its own tap: `brew tap` and `brew update` clone and fetch it.
The formulae in [`Formula/`](Formula/) build from this public repository at the release tag (tags can't be moved
or deleted). It is a third-party tap, not part of homebrew-core. Each formula installs its package and the
dependencies from the committed, hash-pinned `uv.lock` (`uv sync --frozen`) into a private virtualenv on
Homebrew's Python, so you get exactly what CI tested, and its command starts Python isolated (`python -I`), so
`PYTHONPATH` and your user site directory can't load code into it. Dependency updates flow
as: Dependabot updates `uv.lock` → CI → merge → the release workflow cuts a patch release and bumps
the formulae's tags → `brew upgrade`. Runtime dependency updates are committed as `fix(deps)` and so
release on merge; dev-only (`chore(deps)`) and GitHub Actions (`ci(deps)`) updates don't change what
gets installed and wait for the next release. If Homebrew ever stops allowing network access while building
formulae, use the fallback, which installs the same tag with uv (dependencies are resolved at
install time instead of from the lock):

```sh
uv tool install git+https://github.com/edelmann-dev/proton-bridge-mcp@v1.0.3  # full build, latest release tag
uv tool install "git+https://github.com/edelmann-dev/proton-bridge-mcp@v1.0.3#subdirectory=packages/readonly"  # read-only build
```

(Commands installed with `uv tool` don't start Python isolated. `pipx install` with the same URLs works too, from release tags
only: the full build names the read-only build by this repository's URL and tag, never by a package-index name.)

### Upgrade a uv or pipx install

`uv tool upgrade` answers "Nothing to upgrade", because the install is pinned to a release tag. Install the new tag
instead, in either of two ways:

- **By hand:** run the `uv tool install` line above again. It names the latest release and replaces the installed
  version. With pipx, use `pipx install --force` with the same URL.
- **With [`scripts/upgrade.sh`](scripts/upgrade.sh)** (uv only): it looks up the latest release, shows what changed since your
  version, asks, and then runs that install for whichever builds you have. Download it once, read it, and keep it:

  ```sh
  curl -fsSLO https://raw.githubusercontent.com/edelmann-dev/proton-bridge-mcp/main/scripts/upgrade.sh
  less upgrade.sh
  bash upgrade.sh
  ```

Then run `proton-bridge-mcp status --check` (or `proton-bridge-mcp-readonly status --check`) and restart whatever
runs the server (a new Claude session, or the service); until then the old version keeps running. The config, pinned certificate and password stay as they are. To go
back, install the older tag the same way.

The server has no update command and never checks for updates, because the process that holds the Bridge password only
connects to loopback. To hear about releases, use **Watch → Custom → Releases** on GitHub. Don't automate the upgrade:
read what changed first, since this program can read your mail.

## Set up (once, in a terminal)

Start Proton Mail Bridge and open your account's mailbox details: you need the **Bridge** IMAP
username and password, which differ from your Proton login. Then run (with the read-only build, the command is
`proton-bridge-mcp-readonly`, here and below):

```sh
proton-bridge-mcp setup
```

It will:

1. read the TLS certificate Bridge presents on `127.0.0.1:1143`, show its SHA-256 fingerprint and
   pin it (trust on first use; no credentials are sent on that connection);
2. ask for the Bridge username;
3. hand over to macOS's `security` tool, which asks for the Bridge password and stores it in your
   login Keychain (this program never sees it while storing, and never prints or logs it);
4. full build only: ask whether to enable **triage mode** (default: no);
5. log in once (read-only) to check everything works.

Other commands: `status [--check]` (show config, pin, password source; `--check` logs in), `repin` (read
Bridge's certificate again), `pin --from-file cert.pem` (pin a certificate exported with Bridge's `cert export`;
pin only `cert.pem`, delete `key.pem`), and in the full build `mode read-only|triage`.

**Where the password comes from** (`credential_source` in the config):

| Source | Where | Notes |
|---|---|---|
| `macos-keychain` | your login Keychain, through `/usr/bin/security` | the default on macOS |
| `systemd-credential` | `$CREDENTIALS_DIRECTORY/proton-bridge-password` | for system services: a unit with `LoadCredentialEncrypted=proton-bridge-password:…` |
| `file` | `credential_file`, an absolute path | a regular file (no symlink), owned by you with mode 0600 or 0400, or owned by root with no access for others; interactive `setup` can create it |

On Linux there is no default: without a configured source the server refuses to log in. There is no "run a command
to get the password" source on purpose: a config that can run commands would let whoever edits it run code.

On a server without a terminal session for prompts, run setup without them. With the `file` source, create the
password file first (it must already hold the Bridge password and follow the rules above):

```sh
proton-bridge-mcp-readonly setup --non-interactive --username you@proton.me --port 1143 \
  --cert-file cert.pem --credential-source file --credential-file /home/you/.config/proton-bridge-mcp/bridge-password
```

**Managed mode** (for system services): with `PROTON_BRIDGE_MCP_MANAGED=1` and a fixed, absolute
`PROTON_BRIDGE_MCP_CONFIG_DIR`, `serve` exits with an error unless that directory, `config.toml` and the pinned
certificate are owned by root, not writable by group or others, and not symlinks; it refuses to run as root; and
`setup`, `repin`, `pin` and `mode` refuse to write. Keep every parent directory of the config directory root-owned
too (for example `/etc/proton-bridge-mcp`). The service can read its settings but can't change where it sends the
password. Any other value than `1` or `0` for `PROTON_BRIDGE_MCP_MANAGED` is refused.

Config lives in `~/Library/Application Support/proton-bridge-mcp/config.toml` (no secrets; shared by both
builds), the pinned certificate next to it, the full build's audit log in
`~/Library/Logs/proton-bridge-mcp/audit.jsonl`. The full build's write settings sit in a `[triage]` table, which
the read-only build keeps as written and never acts on (configs from 0.1.x with a top-level `mode = …` are read and
rewritten in the new form).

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

## Builds and modes

| | `proton-bridge-mcp-readonly` | `proton-bridge-mcp`, read-only mode (default) | `proton-bridge-mcp`, triage mode |
|---|---|---|---|
| Write code installed | **none** | yes, unused | yes |
| Tools registered | `list_folders`, `search_messages`, `read_message` | the same three | the read tools + the 9 write tools below |
| Mailboxes opened with | `EXAMINE` | `EXAMINE` | `EXAMINE` to read, `SELECT` only for a write |
| IMAP commands allowed | CAPABILITY, STARTTLS, LOGIN, LIST, EXAMINE, STATUS, NOOP, LOGOUT, UID SEARCH, UID FETCH (non-marking items only) | the same | the above + SELECT, UID STORE, UID COPY, UID MOVE, UID EXPUNGE, each restricted as described below |

The read-only build is a separate package that doesn't contain the triage code; the full build is built on top
of it and, in read-only mode, uses only its classes. The mode of the full build is chosen only in the local config
(`setup` or `proton-bridge-mcp mode …`), never by Claude. Restart Claude Desktop / start a new Claude Code session
after changing it.

### Limits for unattended use

Narrow what the server can touch, independently of what Claude is told:

```toml
# top level, both builds: the only folders the server can see and read (INBOX is case-insensitive)
readable_folders = ["INBOX", "Labels/Claude: Action", "Labels/Claude: Read"]

[triage]                                           # full build only
enabled = true
tools = ["add_label", "remove_label"]              # only these write tools exist (default: all nine)
allowed_labels = ["Claude: Action", "Claude: Read"] # add_label/remove_label only for these (default: any label)
audit_subjects = false                             # keep subjects out of the audit log (default: true)
```

Disabled tools aren't registered, and every limit is enforced in the tool logic and again by the IMAP guard, which
allows only the commands the enabled tools need, only on the allowed labels and readable folders (`audit_subjects`
only affects the log). In triage mode with a label tool enabled, the allowed labels are readable even if
`readable_folders` doesn't list them. With the example above, an agent can read the Inbox and the two triage labels
and add or remove those two labels, and nothing else: no archiving, moving, marking or other labels, whatever it is
told. A limit with a typo makes the server explain the error instead of serving; `status` shows the active limits,
and `status --check` names `readable_folders` entries that match no folder. Restart the MCP client after changing
the config.

## Tools

| Tool | What it does | Annotations |
|---|---|---|
| `list_folders` | folders and labels with message/unread counts | readOnly |
| `search_messages` | search one folder by from, to, subject, text, date range, unread-only; most recently received first, capped | readOnly |
| `read_message` | headers, plain-text body (HTML converted, length-capped), attachment metadata only | readOnly |
| `mark_read` / `mark_unread` | set/clear `\Seen` | write, idempotent |
| `flag` / `unflag` | star/unstar (`\Flagged`) | write, idempotent |
| `archive` | move to Archive | write, idempotent |
| `trash` | move to Proton's Trash ("delete") | write, **destructive**, idempotent |
| `move_to_folder` | move to INBOX, Archive or an existing `Folders/…` | write, idempotent |
| `add_label` / `remove_label` | add/remove an existing label | write, idempotent |

Every write tool takes explicit refs `{subject, sender, folder, uidvalidity, uid}` (from
`search_messages`; `sender` is its `from` list joined with `, `), never a query; at most 25 per call.
Subject and sender make your client's approval prompt readable, and the server skips any message whose
subject or sender doesn't match, so every message that changes has the subject and sender the prompt
showed (two messages with the same subject and sender can't be told apart this way). The UIDVALIDITY
is checked, the IMAP layer refuses any write to a UID the call wasn't given, every change is re-read to
verify it, and each result says what changed and gives the exact call that undoes it. Thread view is
intentionally absent: Bridge has no IMAP THREAD support, so `read_message` returns
`In-Reply-To`/`References` instead.

## Register with Claude

### Claude Code (user scope)

```sh
claude mcp add --scope user proton-mail -- /opt/homebrew/bin/proton-bridge-mcp serve
# or, with the read-only build:
claude mcp add --scope user proton-mail -- /opt/homebrew/bin/proton-bridge-mcp-readonly serve
```

Register only one of them under the name `proton-mail` (the permission rules below are keyed by that name).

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

(For the read-only build, use `/opt/homebrew/bin/proton-bridge-mcp-readonly`.) Until `setup` has run, the server
still starts and every tool answers with that hint.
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

The full threat model, with what each kind of adversary can and can't do, is in
[docs/security.md](docs/security.md). In short:

- **No sending, no permanent deletion, in any mode.** No SMTP code exists; every IMAP command the server sends passes
  an allowlist per mode ([`guard.py`](packages/readonly/src/proton_bridge_mcp/guard.py)) before it reaches the socket, with tests.
- **Writes are opt-in, reversible, narrow and audited**: at most 25 exact message references per call, one JSON line
  per message in `audit.jsonl` with the undo. (Trash is reversible until Proton's Trash retention deletes it.)
- **Email is untrusted input**: message fields sit under `untrusted`, bodies are wrapped in nonce markers; Unicode
  control and format characters (bidi, zero-width, ...) are stripped from headers and attachment names. Text hidden in HTML with CSS is not
  removed, and plain-text bodies are returned as written.
- **Loopback only, TLS pinned** to Bridge's own certificate; **password from the macOS Keychain, a systemd credential or an owner-only file**, never in config,
  arguments, environment or logs; logs go to stderr only.
- **Limits of all this**: read-only is a property of this server, not of your machine. Anything that gets the Bridge
  password (a shell running as you, for example) has full access. Everything an agent reads goes to its model
  provider.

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
  push and PR, on GitHub-hosted runners.
- Fuzzing (`fuzz.yml`): Atheris fuzzes the untrusted-mail parser and both IMAP allowlists (harnesses in `fuzz/`)
  for a minute per target on PRs and `main`, ten minutes weekly.
- Security (`security.yml`): pip-audit of `uv.lock`, gitleaks over full history, zizmor on workflows;
  on PRs, on `main` and weekly. Outside PRs each job uploads its JSON report as a `security-report-<job>` artifact
  (secrets redacted) for an automated weekly review. Dependency review (`dependency-review.yml`) fails a PR that adds a dependency or
  action with a known vulnerability of moderate severity or higher (for Python dependencies, pip-audit also fails on any known vulnerability). CodeQL code scanning and secret scanning with push protection are on. OpenSSF Scorecard
  (`scorecard.yml`) rates the repository weekly and on `main` (badge above). Dependabot (weekly, with a cooldown) for Python and GitHub Actions;
  Dependabot alerts and security updates are on.
- Releases (`release.yml`): on every push to `main`, python-semantic-release reads the Conventional
  Commits since the last tag (`feat` → minor, `fix`/`perf` → patch), and if a release is due bumps
  both pyprojects (and the full build's reference to the read-only build's tag), `uv.lock`, both formulae and the
  uv lines above, updates `CHANGELOG.md`, commits
  `chore(release): vX.Y.Z`, tags it and publishes the GitHub release, as a dedicated release GitHub App (the
  only actor allowed to push to `main` directly; its key is usable only from `main`). The tests run first, in a
  separate job that can't reach that key, and the release tool is installed from `uv.lock`. (No release PR: the org
  doesn't allow GitHub Actions to open pull requests.) Releases are immutable, and `v*` tags can't be moved or
  deleted.
- `main` takes changes only through pull requests with green CI (the checks above, plus no new high-severity
  CodeQL alerts); it can't be force-pushed or deleted.
- Workflows on pull requests from forks run only after a maintainer approves them, and never receive secrets.
- Actions allow-list: only GitHub-owned actions, `astral-sh/setup-uv` and `ossf/scorecard-action` may run, each pinned
  to a full commit SHA
  (enforced in the repository settings).
- See [CONTRIBUTING.md](CONTRIBUTING.md) to contribute and [SECURITY.md](SECURITY.md) to report a vulnerability.
