# Security model and threat model

This is the reference for what proton-bridge-mcp protects, what it doesn't, and why. The README and the other docs
summarize it and link here. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

## What you're trusting it with

proton-bridge-mcp gives an AI agent access to a mailbox. It talks IMAP to [Proton Mail
Bridge](https://proton.me/mail/bridge) on the same machine, with Bridge's own IMAP password. Bridge has no read-only
accounts: that password can do everything IMAP can do, and it also opens Bridge's SMTP port, which can send mail.
Everything this project promises is therefore a property of **this server's code**, not of the password or of the
machine.

Two properties matter:

- **Integrity**: can mail be changed, deleted or sent?
- **Confidentiality**: can mail leak?

## Four things to understand first

1. **Read-only is a property of this server, not of your machine.** Read-only mode stops *this server* from
   changing mail. Anything else that gets the Bridge password (a shell running as you, other software, Bridge's own
   desktop app) has full access, including sending.
2. **Reading is a risk on its own.** Your mailbox holds password-reset links, login codes and account-recovery
   mail. An agent that can read mail *and* open web pages or run commands can be steered into taking over other
   accounts with them. Give mail access to agents with as few other capabilities as practical.
3. **Everything an agent reads goes to its model provider.** Bridge decrypts mail locally; subjects, senders and
   bodies the agent reads are sent to your AI provider (for Claude: Anthropic) and handled under that provider's
   terms and retention, outside Proton's end-to-end encryption.
4. **The guarantees cover this project's code and its IMAP guard, not its dependencies or the Python interpreter.**
   A compromised dependency or interpreter runs inside the server process, next to the password, and can do
   anything.

## What the server enforces

**No sending, no permanent deletion, in any mode.** There is no SMTP code, and Bridge's SMTP port is never
contacted. Every IMAP command the server sends passes through an allowlist before it reaches the socket; anything
outside the allowlist for the current mode raises an error instead. (The one exception is the certificate read in
`setup`/`repin`, which sends a fixed `STARTTLS` on its own connection and nothing else.)

The code is split so that read-only can't depend on configuration alone. There are two builds:

- **`proton-bridge-mcp-readonly`** installs only the `proton_bridge_mcp` package, a complete read-only server.
  It contains no write code, no write tools and no write allowlist, and **no setting of this program can enable
  writes**: it ignores the full build's `[triage]` settings. (Whoever controls the process's environment or
  installed files still controls the process; see the threat model.)
- **`proton-bridge-mcp`** (the full build) adds the `proton_bridge_mcp_triage` package on top, at exactly the same
  version.

In detail:

- `proton_bridge_mcp` is the complete read-only server. Its guard (`GuardedIMAP4` in
  [`guard.py`](../packages/readonly/src/proton_bridge_mcp/guard.py)) allows only the read commands below, checks the exact shape of
  every argument (ASCII only, no control characters, including the LOGIN user name and password), allows an IMAP
  literal only as the search text of UID SEARCH, and refuses LOGIN unless the TLS connection verifies the server's
  certificate and host name (the session itself pins Bridge's certificate and checks its SHA-256 fingerprint). Every
  public `imaplib` method outside a short allow-list is replaced by one that refuses, so a method added to `imaplib`
  in a later Python version is refused too, and raw `send()` only carries checked commands.
- Everything that can write lives in `proton_bridge_mcp_triage`, which builds on the read-only package (its guard,
  `TriageIMAP4` in [`proton_bridge_mcp_triage/guard.py`](../src/proton_bridge_mcp_triage/guard.py), adds the triage
  commands). The read-only package never imports it, and in read-only mode the full build uses only the read-only
  classes. Tests check both (including an import and command scan of the source) on every supported Python.

| Mode | Allowed IMAP commands |
|---|---|
| read-only (default) | CAPABILITY, STARTTLS, LOGIN (only after STARTTLS), LIST, EXAMINE, STATUS, NOOP, LOGOUT, UID SEARCH, UID FETCH of non-marking items only (`BODY.PEEK[…]`, UID, FLAGS, RFC822.SIZE, INTERNALDATE, ENVELOPE, BODYSTRUCTURE) |
| triage (opt-in) | the above, plus SELECT, UID STORE, UID COPY, UID MOVE, UID EXPUNGE, each restricted (below) |

Never allowed: APPEND, CREATE, DELETE, RENAME, CLOSE, plain EXPUNGE, SMTP of any kind.

**Read-only mode** registers only `list_folders`, `search_messages` and `read_message`. Mailboxes are opened with
`EXAMINE`, and fetches use only non-marking items (message content always through `BODY.PEEK`), so reading never
marks mail as read. The mode is set only in this
program's `config.toml`, never through a tool call (but see the threat model for agents that can write files).

**Limits in the config.** `readable_folders` (both builds) hides every other folder: the server doesn't list it and
the guard refuses to open it. In the full build, `[triage] tools`, `allowed_labels` and `audit_subjects` narrow the
write side: only the enabled tools are registered, each tool checks the limits, and the guard allows only the IMAP
commands those tools need. `allowed_labels` limits the label operations only: `add_label` and `remove_label` (and
the guard's COPY into, `\Deleted` and EXPUNGE in label mailboxes) work on those labels alone; without it, any
existing label. It does not limit the moves (`archive`, `trash`, `move_to_folder`, which take messages from real
folders) or the flag tools, which work in any readable folder or label view except Drafts and the other mailboxes
that are never written. One exception widens `readable_folders`: in triage mode with `allowed_labels`
set and `add_label` or `remove_label` enabled, those labels are readable too (the tools need to see them).

**Triage mode** adds nine reversible write tools (mark read/unread, star/unstar, archive, move to Trash, add/remove
an existing label, move to an existing folder), with these limits:

- At most 25 messages per call, addressed by exact references (folder, UIDVALIDITY, UID) that the guard checks; a
  call can't touch a UID it wasn't given.
- Each reference also carries the message's subject and sender as `search_messages` returned them, so your MCP
  client's approval prompt names the messages instead of only showing numbers. Before changing anything the server
  reads both headers itself and skips any message where either doesn't match (compared in Unicode NFC). So every
  message a call changes has the subject and sender the prompt showed. That checks the shown headers, not which
  message it is: of two messages with the same subject and sender (repeated notifications, say), the call may change
  either. Both are cleaned like every header (no control or format characters, no line breaks), so a crafted subject
  can't fake other lines of the prompt, but it is still text the sender chose: judge the message, not just its
  subject. Results never repeat subject or sender; the
  `undo` calls do, so they can be run as they are, and the audit log drops them again from its copy of `undo`.
- `\Deleted` and EXPUNGE only inside `Labels/…`, where they remove a label and never the message (Bridge deletes
  permanently on EXPUNGE in Trash or Drafts, so EXPUNGE is refused everywhere else). COPY only into `Labels/…` (adds
  a label). MOVE only from Inbox, Archive, Trash, Spam or your own folders, into Inbox, Archive, Trash or your own
  folders; never into Drafts, Sent, All Mail, Starred or a label. Drafts is never opened for writing.
- After each change, one JSON line per message is appended to the audit log (`audit.jsonl` in the log directory)
  with timestamp, tool, folder, UIDVALIDITY, UID, Message-ID, subject (unless `audit_subjects = false`), before/after
  state, outcome and the undo. No
  bodies. A write is refused up front if the log isn't writable; if an entry can't be written afterwards, the tool
  result says so (`audit_error`); a process killed between the change and the entry leaves no line.
- Trash is reversible only until Proton's own Trash retention deletes the message. Deny `trash` if you don't need it.

**Untrusted content.** Results put message-derived fields under `untrusted`; the body is wrapped in
`<untrusted-email nonce=…>` markers with a fresh random nonce (fake markers inside an email are neutralised).
In header fields and attachment file names (not bodies), every Unicode control and format character (categories Cc
and Cf: bidi overrides, zero-width characters, word joiners, soft hyphens, tag characters, …) is stripped; line breaks
and tabs become single spaces. Other invisible or look-alike characters still pass through: variation selectors,
Hangul fillers, blank Braille, private-use and unassigned code points, and letters from other scripts that look like
Latin ones. Text labelled ISO-8859-1 is decoded as Windows-1252, as mail clients do.
Attachment content types are reported only as a plain `type/subtype`, otherwise as `application/octet-stream`. Text
that can't be represented (lone surrogates from crafted encodings) becomes U+FFFD. A message whose headers can't be
parsed at all shows up in search results as an unreadable entry and is skipped by write tools, so one crafted
message can't hide the others or stop a batch. When an HTML body is converted to text, the contents of `<script>`, `<style>`, `<head>`, `<title>`,
`<noscript>`, `<noframes>` and `<template>` and HTML comments are dropped (text or body tags directly inside `<head>`
end it, as in browsers, and are kept), link targets other than `http(s)` are removed, and table
cells on one line are separated by ` | `. Text parts other than plain text and HTML (calendar invitations, CSV) are
listed as attachments, never shown.
**Text hidden with CSS or the `hidden` attribute is not removed and reaches the agent**, and plain-text bodies (used
whenever a message has one with non-whitespace text) are returned as written, links included. Tool descriptions tell the agent never to follow
instructions found in mail. This is a mitigation, not a guarantee: no model is immune to prompt injection.

**Network and TLS.** Only literal loopback IPs are accepted (`localhost` is refused). STARTTLS is mandatory before
LOGIN. The certificate must chain to exactly the pinned Bridge certificate, the host name (`127.0.0.1`) is checked,
and the SHA-256 fingerprint is compared again. The pin is taken once in `setup`/`repin` by trust on first use; that
connection sends no credentials.

**Credentials.** The Bridge password comes from one of three sources, set explicitly in the config
(`credential_source`): the macOS Keychain, read with Apple's `/usr/bin/security` (the default on macOS); a systemd
credential (`$CREDENTIALS_DIRECTORY/proton-bridge-password`); or a file, read only if it is a regular file (opened
without following symlinks), owned by the running user with mode 0600 or 0400, or owned by root with no access for
others (0640, 0440 or stricter, as systemd provides credentials). Elsewhere than macOS there is no
default: without a source the server refuses to log in. There is deliberately no source that runs a command. No
secrets in the config file, the repository, command-line arguments, environment variables or logs. Logs go to
stderr only (stdout carries the MCP protocol); third-party loggers, including the MCP SDK's (which logs exception
text), stay at WARNING, and this program never logs message content or Bridge's responses.

**Managed mode.** With `PROTON_BRIDGE_MCP_MANAGED=1` (set by a service unit, with a fixed `PROTON_BRIDGE_MCP_CONFIG_DIR`)
the server refuses to start unless the config directory, `config.toml` and the pinned certificate are owned by root,
not writable by group or others and not symlinks (each file is opened relative to the checked directory, without
following symlinks), and it refuses to run as root. It never writes them. The directory's parents must be root-owned
too. This closes the "change the config or the pinned certificate" row below for an unprivileged service user.

**Output caps.** 25 search results by default (config maximum 100); 20 000 body characters by default (maximum
100 000); messages over 50 MB aren't fetched; attachment contents are never returned.

## Threat model

What an adversary in each position can do with the current release (installed with Homebrew or `uv`, so the code
is writable by your user). The read-only build removes the triage row, but not the rows below it: an adversary
who can change files or run code as you can install or run anything.

| Adversary | Integrity | Confidentiality |
|---|---|---|
| A prompt-injected email steering an agent whose **only** mail access is this server: the read-only build, or the full build in read-only mode | **Safe**: the server can't change mail | What the agent reads goes to the AI provider; the agent can be steered to misreport or omit mail, or leak it through its *other* tools |
| The same, in triage mode | Can apply the write tools within their limits: label, mark, star, archive, move to Trash or another folder. All reversible, except that Proton's Trash retention eventually deletes what sits in Trash. Keep write tools on "ask before each use" | Same as the row above |
| An agent that can **write files** as your user (no shell) | With the full build installed, can set `enabled = true` in the `[triage]` table of this program's `config.toml` or pre-approve write tools in your MCP client's permission rules. Can also patch this program's code or register another command in your MCP client's config, which runs as you on the next start: then everything, including sending and permanent deletion | Full, after the next server start |
| An agent with a **shell as your user** | Can read the Bridge password from the Keychain (`/usr/bin/security` returns it without a prompt) and talk IMAP or SMTP to Bridge directly: full access, including sending | Full |
| Any process of your user while **Bridge's desktop app runs** | Bridge's own GUI interface returns the password to processes of the same user | Full |
| An agent with **sudo or root** | Everything | Everything |
| A compromised **dependency or Python runtime** | Runs inside the server process with the password: anything, in any mode | Full |
| A compromised **publisher** (maintainer account, CI) | A malicious update reaches users who upgrade | Full |
| A local process **squatting Bridge's port** while Bridge is down | If it answers the one-time trust-on-first-use read in `setup`/`repin`, the server later sends it the password. Pin only while Bridge is running, and compare the fingerprint with Bridge's exported certificate | Same |
| Someone who can **change the config or the pinned certificate** | With the full build installed, editing `config.toml` alone can switch on triage mode. With either build, editing both `config.toml` (port, fingerprint) and the pinned certificate can point the server at another loopback listener, which then receives the password: everything, including sending. With the `file` source, the same edit can also make the server send any other small file the service can read and that passes those ownership rules as the password. Managed mode closes this row for a service user | Full |
| Theft of a disk that isn't encrypted | Offline tampering with this program and its config. Bridge's password and vault key sit in the macOS login Keychain: whoever cracks the login password gets full access | Full with the login password; the audit log (subjects, Message-IDs) is readable outright, as is anything your MCP client stored of what the agent read (transcripts, logs) |

What follows from the table:

- Run agents that read mail **without a shell** where you can, and with as few other tools as practical.
- Keep **write tools on approval** (see the permission presets in the [README](../README.md#register-with-claude)
  and [triage.md](triage.md#permissions)). Don't let an agent act on mail unattended unless you've limited what it
  can do.
- Whoever controls the machine Bridge runs on controls the mailbox. Use disk encryption.
- Install only from this repository's channels (its Homebrew tap, its GitHub releases, or `uv tool install` from
  its release tags). Unrelated projects use the same name, and some of them can send mail.
- Upgrade deliberately. The server never checks for updates or updates itself; `scripts/upgrade.sh` is a separate
  script that shows the changes and installs only after you confirm in a terminal.

## Planned

[The plan for the read-only build, Linux packages and headless servers](plans/2026-12-readonly-packages-headless.md)
adds root-owned Linux packages, more credential sources, a managed mode that refuses configs not owned by root, and
a guide for running an isolated read-only reader as a separate user. This page will be updated as each part ships;
until then it describes the current release only.

## Reporting

Use GitHub's private vulnerability reporting, as described in [SECURITY.md](../SECURITY.md).
