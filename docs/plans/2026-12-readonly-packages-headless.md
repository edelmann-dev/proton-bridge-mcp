# Plan: read-only build, Linux packages, and headless servers (v4)

Status: **v4, reviewed and decided; implementation in progress** (see §10).

History: v1/v2 targeted one specific server; v3 made the plan generic. v3 was reviewed by Gemini 4 Neon, Claude Fable
5.2 and Claude Opus 5.5 (all xhigh): all three **approve with changes**. v4 folds their findings in; §16 lists them.

Done already (P0): repository public; disclaimer, security warnings (incl. "mail read by an agent goes to the AI
provider"), `SECURITY.md`, `CONTRIBUTING.md`, templates; approval required for workflows of all outside contributors;
secret scanning + push protection; private vulnerability reporting; CodeQL default setup; rulesets: `main` no
deletion/force-push, `v*` tags immutable (creation allowed).

## 1. Goals

1. **Two builds, on every platform, from every release**
   - **read-only** (`proton-bridge-mcp-readonly`): no write tools, no triage mode, no write primitives of ours, no write
     allowlist. **No setting of this program can enable writes.** (Whoever controls the process's environment or
     installed files controls the process; see §2.)
   - **full** (`proton-bridge-mcp`): today's server (read-only by default, opt-in triage mode) plus limits for
     automation (`triage_tools`, `allowed_labels`, `readable_folders`).
2. **Linux packages**: Debian/Ubuntu (.deb, apt repo), Red Hat family (.rpm, dnf repo), Arch (.pkg.tar.zst); macOS via
   Homebrew (own tap).
3. **Headless Linux servers**: a tested guide next to a headless Proton Mail Bridge, incl. isolated read-only access
   for agents.
4. **Thorough, agent-ready docs**: install, setup, builds, security model, recipes, written to be handed to an agent.

Non-goals: PyPI and npm publishing (see §14 D4), Windows, network MCP transports, homebrew-core,
redistributing Proton Mail Bridge.

## 2. Threat model

Two properties: **integrity** (can mail be changed/deleted/sent?) and **confidentiality** (can mail leak?).

| Adversary | Read-only build, user-writable install (Homebrew, uv) | Read-only build, root-owned install (deb/rpm/pacman) + isolation (§7) |
|---|---|---|
| Prompt-injected email steering an agent whose only mail access is this server | integrity: **safe**; confidentiality: what the agent reads goes to the AI provider; the agent can be steered to misreport/omit mail or leak it through its other tools | same |
| Agent that can **write files** as the user (no shell) | can patch our code or the client's MCP config (e.g. register the full build) | cannot (code root-owned; config managed) |
| Agent with a **shell as the same user** as the MCP server | can read the Bridge password (macOS Keychain via `/usr/bin/security`, `file`, Secret Service) and talk IMAP/SMTP itself | same if it runs as the server's user; **cannot** if it runs as a separate user with only socket access to the reader |
| Any process of the user while **Bridge's desktop app runs** | Bridge's own GUI interface returns the password to any process of that user (token in the user's config dir) | isolation only possible with Bridge running headless **as another user** |
| Agent with **sudo/root** | everything | everything (root reads every secret, removes firewall rules) |
| Compromised **dependency or Python runtime** | runs in-process with the password: can do anything, in both builds | same |
| Compromised **publisher** (maintainer account, CI, signing key) | malicious updates reach users | same; mitigated by attestations, pinned versions, no auto-upgrade |
| **Local process squatting Bridge's port** while Bridge is down | if it answers the very first TOFU pin, it receives the password later | prevented by pinning from Bridge's exported certificate (`pin --from-file`) |
| **Tampered config/cert** (port, fingerprint) | sends the password to an attacker's listener | managed mode refuses configs/certs not root-owned (§3.4) |
| Theft of an unencrypted disk | Bridge's vault, session tokens, cache key; `systemd-creds --with-key=host` key is on the same disk | same; only disk encryption helps |

Statements the docs must make: read-only is a property of this server's code, not of the machine; reading is a risk
in itself (it includes password-reset links and login codes: read access plus web access can take over other
accounts); everything read goes to the model provider; the guarantee covers our code and guard, not dependencies or
the interpreter.

## 3. Two builds from one source tree

### 3.1 Layout (uv workspace)

```
pyproject.toml                          -> dist "proton-bridge-mcp" (full; repo root)
src/proton_bridge_mcp_triage/           write tools + session, RW guard, limits, audit, triage CLI
packages/readonly/pyproject.toml        -> dist "proton-bridge-mcp-readonly" (a complete read-only server)
packages/readonly/src/proton_bridge_mcp/ config, tls, credentials, imap_text, content, bridge (read parts),
                                        guard (read-only allowlist), client (read session), read tools, server, cli
uv.lock                                 one lock
```

- Triage imports the read-only package; never the reverse; **no plugin/entry-point discovery**.
- Module names set per package (`[tool.uv.build-backend] module-name`); `Private :: Do Not Upload` on both (no PyPI).
- Each package reads its own version; the full build asserts equal versions at start-up.
- Write-only constants, `audit.py`, `Mode.TRIAGE`, write config keys: triage only.
- The full build in read-only mode instantiates the **read-only guard class**, never the RW subclass.

### 3.2 The read-only guarantee, precisely

- No code of ours in the read-only artifact issues `SELECT`, `UID STORE/COPY/MOVE/EXPUNGE`, `APPEND`, `CREATE`,
  `DELETE`, `RENAME`, `CLOSE`, `EXPUNGE`; no write tools.
- Python's `imaplib` still contains mutators, so the guarantee rests on the **guard** (`GuardedIMAP4._command`), hardened:
  - exact allowlist (CAPABILITY, STARTTLS, LOGIN after STARTTLS, LIST, EXAMINE, STATUS, NOOP, LOGOUT, UID SEARCH, UID
    FETCH with peek items only); zero-argument commands must have zero arguments;
  - NUL/CR/LF rejected in every argument **including LOGIN** (Python 3.12/3.13 imaplib doesn't quote or check the
    user name; 3.14 does) — tested on every supported Python;
  - IMAP literal only for UID SEARCH, only `bytes`, size-capped (imaplib also accepts a callable literal);
  - LIST/STATUS/UID SEARCH argument validation; FETCH item list non-empty, `BODY.PEEK[...]` section syntax strict;
  - `readable_folders` enforced in this guard (EXAMINE/STATUS, and LIST filtered);
  - `send()` refuses data not produced by `_command`; every inherited mutator raises (incl. 3.14's `idle`).
- Second layer (cited, verified in gluon at Bridge's pinned commit, not relied on): STORE/COPY/MOVE/EXPUNGE return
  read-only errors in an EXAMINE'd mailbox; FETCH never sets `\Seen` there.
- Entry points run the interpreter isolated (`-I`, also in Homebrew), so `PYTHONPATH`/user site don't load code.

### 3.3 Enforcement tests

Exact-set test of the allowlist; behavioural test that **enumerates imaplib's public methods dynamically** and calls
each mutating one against the fake Bridge (must raise before the socket); import-graph and AST checks (read-only never
imports triage; only read methods send commands); artifact checks (file allowlist of the read-only wheel/packages, no
triage module); stdio lists exactly 3 tools; existing invariant tests per build; all on Python 3.12–3.14.

### 3.4 Config

- One file for both builds. Write settings live in a **`[triage]` table** that the read-only build skips as a whole
  (with a warning if it would grant something). Restrictions (`readable_folders`) and unknown keys stay errors in both.
- Missing config: start and answer every call with the setup hint (today's behaviour).
- **Managed mode** (switched on by the service unit, e.g. `PROTON_BRIDGE_MCP_MANAGED=1` with a fixed
  `PROTON_BRIDGE_MCP_CONFIG_DIR`): refuse unless the config directory, `config.toml` and the pinned cert are root-owned,
  not writable by the running user/group/others, and not symlinks (`O_NOFOLLOW`, `lstat`).
- Round-trip: every key survives `setup`/`repin`/`mode`; managed configs are never written by the program.

### 3.5 Names

| | read-only | full |
|---|---|---|
| Python dist / binary | `proton-bridge-mcp-readonly` | `proton-bridge-mcp` |
| Linux packages, Homebrew formula | `proton-bridge-mcp-readonly` | `proton-bridge-mcp` (side by side; the full package never ships/links the read-only binary) |
| Suggested MCP server name | `proton-mail` | `proton-mail` (register one per client; renaming voids existing permission rules) |

## 4. Code changes

1. Split and guard hardening (§3).
2. Credential sources (`credential_source`, explicit; fail closed on Linux if missing; key names never contain
   "password"):
   - `macos-keychain` (default on macOS; existing configs keep working);
   - `systemd-credential` (`$CREDENTIALS_DIRECTORY/proton-bridge-password`, strip one trailing newline) — for services
     and the socket unit. Note: a server spawned directly by an MCP client has no `$CREDENTIALS_DIRECTORY`; per-user
     encrypted credentials need systemd ≥ 256 (Debian 12/EL9 ship 252);
   - `file` (absolute path; opened with `O_NOFOLLOW`, `fstat`: regular file, mode `0600`/`0400`, owned by the running
     user, or root-owned with no access for others) — the practical source for "simplest" setups and containers
     (`CREDENTIALS_DIRECTORY=/run/secrets` also works if the secret is mounted 0400/0440 for the right uid/gid;
     Docker/Podman default to 0444, which is refused);
   - `secret-service` deferred (later via `/usr/bin/secret-tool`, no new Python dependency).
   - Never a "credential command" source (config-controlled command execution would break the read-only guarantee).
3. Pinning: `pin --from-file <pem>` (from Bridge's `cert export`; the guide deletes the exported `key.pem`); network
   TOFU stays for interactive desktop setup; ports read from Bridge's `info` (Bridge picks free ports at vault creation).
4. Logging: root logger at WARNING, our logger at INFO; never log message content or exception text that can contain
   server lines (the MCP SDK logs `str(exc)` at INFO — keep it off); exit 0 on EOF/`BrokenPipeError`/
   `ConnectionResetError`.
5. Server-side limits (full build): `triage_tools`, `allowed_labels` (normalized to `Labels/` + modified UTF-7),
   `audit_subjects`; enforced at registration, in the tool logic and in the RW guard; `readable_folders` (both builds)
   interacts with triage pre-checks and undo lookups (All Mail, Archive, Trash, label folders): allowed label folders
   are implicitly readable, other cases documented or refused.
6. `setup` on Linux works headless; `status --check` documented for services.

## 5. Linux packaging

### 5.1 Portable runtime

- python-build-standalone CPython 3.14, **pinned by URL + sha256** in one versions file, baseline `x86_64` (never
  `x86_64_v3`) and `aarch64`, `install_only_stripped`; trimmed (`test/`, `idlelib`, `tkinter`, Tcl/Tk, `ensurepip`,
  headers, static lib).
- Dependencies installed `--only-binary :all:` / `--no-build` for `manylinux_2_28` into the runtime (relocatable; no
  venv needed); HTTP-only dependencies (starlette, uvicorn, sse-starlette, cryptography via pyjwt) excluded **only if
  tests prove** the stdio server works without them.
- `.pyc` precompiled with `--invalidation-mode unchecked-hash`; entry shims `python -I -B`.
- glibc floor asserted in CI (highest `GLIBC_` symbol across all ELF files ≤ 2.28); packages declare `glibc`/`libc6`
  and `libgcc` dependencies.
- **Size (to measure first): estimates are ~110–140 MB installed, 35–45 MB compressed per package.** Option (§14 D5):
  one shared `proton-bridge-mcp-runtime` package + two thin code packages, halving the bytes.
- Third-party licenses shipped (CPython, OpenSSL, the wheels).

### 5.2 Formats and targets

- **nfpm** builds unsigned .deb, .rpm, .pkg.tar.zst (no maintainer scripts, root ownership, example units under
  `/usr/share/doc/…/examples/`, never enabled).
- Install-tested in containers, both builds: Ubuntu 24.04/26.04, Debian 12/13, Fedora (current), Rocky/Alma 9 and 10
  (x86_64 + aarch64); **Arch x86_64 only** (Arch Linux has no official aarch64). SELinux-enforcing check on a Fedora/
  Rocky VM before claiming support. Full matrix on release and nightly; PRs only when packaging paths change.
- Proton ships Bridge for Linux x86_64 only; aarch64 users must build Bridge themselves (documented).

### 5.3 Signing

- One OpenPGP **v4 RSA-4096** key (RHEL 9's rpm 4.16 rejects ed25519; works with apt/sqv, gpgv, rpm-sequoia, pacman),
  generated by the maintainer; primary key offline; a **signing subkey** in CI; revocation certificate and rotation
  runbook.
- Signing happens in one isolated job with native tools only: `rpmsign --addsign` (.rpm), `gpg --detach-sign`
  (.pkg.tar.zst, repo metadata), `gpg --clearsign` (apt `InRelease`). Fedora 45+ rejects unsigned RPMs, so release
  assets are signed too (key needed in P3a).
- The subkey lives in an Actions **environment** secret with a required reviewer and a `v*` tag policy (free for public
  repos), used by that one job only.
- What isolation buys: it protects the key. A compromised build job still produces a malicious package that gets
  signed; build provenance attestations (`actions/attest-build-provenance`) and SBOMs let users verify what was built
  from which commit.

### 5.4 Package repositories (GitHub Pages)

- **Release assets are the store of record.** A **pull-model publisher in a separate public repo**
  (`edelmann-dev/packages`): a maintainer-dispatched workflow downloads the release assets, verifies their attestations
  (`gh attestation verify`), signs metadata, builds the apt and rpm trees and deploys Pages from an artifact
  (`actions/deploy-pages`). No binaries in git; no cross-repo credential or signing key in this repo.
- Keep the latest 1–2 versions; assert the site stays well under Pages' 1 GB limit; `createrepo_c --baseurl` may point
  RPMs at release assets to save space; `.nojekyll`; no symlinks.
- apt: `apt-ftparchive` with `-o APT::FTPArchive::DoByHash=true`, `Acquire-By-Hash: yes`, inline-signed `InRelease`,
  previous generation kept; one generic suite. rpm: `createrepo_c`, signed `repomd.xml`. Pages' 10-minute cache can
  briefly pair a new `repomd.xml` with an old signature: documented ("retry / `dnf clean metadata`").
- **Arch**: signed `.pkg.tar.zst` on the release; an AUR `-bin` PKGBUILD later; no pacman repo (pacman trusts keys
  globally and a third-party repo can shadow core packages).
- Client docs: apt deb822 `.sources` with `Signed-By` + `preferences.d` (origin `-1`, the two packages `500`); dnf
  `.repo` with `includepkgs=`, `gpgcheck=1`, `repo_gpgcheck=1`, key imported after fingerprint check; fingerprint
  published in this repo too. Updates: recommend **notify-only** (apticron, `dnf-automatic` download-only, watching
  releases) over silent auto-upgrade, and explain why (a tool with mail access vs timely CPython/OpenSSL fixes).

### 5.5 Homebrew (macOS)

Formulae stay in this repo's tap and use the public git URL with the release tag (`url "https://github.com/…git",
tag: "vX.Y.Z"`), bumped by python-semantic-release in the release commit itself: no checksum cycle, no second commit;
tags are immutable by ruleset. `proton-bridge-mcp-readonly` installs only the read-only package
(`uv sync --frozen --package proton-bridge-mcp-readonly`); the full formula doesn't link the read-only binary. Shims run
`python -I`. (Rejected alternative, §14 D1: a separate tap repo with release tarballs.)

## 6. Release flow (CI/CD)

1. **Pre-flight** (`release.yml`, on push to `main`): python-semantic-release creates the release commit and tag
   **locally** (`version --no-push --no-vcs-release`; if no release is due, i.e. no new tag was created, the
   workflow stops here successfully) and hands them to the other jobs of the same run as a
   `git bundle` artifact; the build and install-test matrix (x86_64 + aarch64) runs from exactly that commit.
   Failure → nothing is pushed, nothing is public; recovery is a fix on `main` (the next push runs pre-flight again)
   or re-running `release.yml` (`workflow_dispatch`); no tag exists yet, so `package.yml` is not involved.
2. **Push** with `git push --atomic origin HEAD:main refs/tags/vX.Y.Z` (both or neither, so a moved `main` can never
   leave an orphan, immutable tag); create a **draft** GitHub release; dispatch the release build with
   `gh workflow run package.yml --ref vX.Y.Z` (this one job gets `actions: write`; `workflow_dispatch` is allowed with
   `GITHUB_TOKEN`, a tag push is not).
3. **Release build** (`package.yml` on the tag ref; asserts `github.ref_type == 'tag'`): rebuilds and re-tests from the
   tag commit, generates SBOMs, attests the **unsigned** build outputs and SBOMs, creates the draft release if it
   is missing (so a run that stopped after the push recovers), and uploads them under distinct names
   (`*.rpm.unsigned`, …, `--clobber` on re-runs).
4. **Signing** (same workflow, environment with reviewer and `v*` tag policy): downloads the unsigned outputs from the
   draft release and verifies them with `gh attestation verify` (this repository, `package.yml`, source commit = the
   tag commit), which works the same on first runs and retries; signs (`rpmsign` changes the RPM's bytes); then
   **attests the final, signed assets** too, uploads them under their final names plus checksums and SBOMs, removes
   the `*.unsigned` staging assets, and publishes the release. Users verify exactly what they download.
5. The maintainer dispatches the packages-repo publisher (a separate repository), which verifies the final assets'
   attestations.
- **Recovery** is always a `workflow_dispatch` of `package.yml` **on the tag ref** (never on `main` with a tag input,
  which the signing environment's tag policy would refuse), with input `sign_only`: `false` re-runs steps 3–4 (e.g.
  the tag was pushed but the dispatch or build failed), `true` re-runs step 4 only (already-signed assets are
  verified by attestation, then skipped). "Artifacts only from the same run" applies to workflow artifacts between jobs of one run;
  release assets are always verified by attestation. No caches in release jobs; never `pull_request_target`.
- Rulesets: as set in P0 (no PR requirement on `main`, because `GITHUB_TOKEN` can't be a bypass actor). Requiring PRs
  later means a deploy key or own GitHub App as bypass actor plus a loop guard.
- Runtime updates: a weekly job compares the pinned python-build-standalone release and its component versions
  (OpenSSL, SQLite, expat, zlib, libffi) with upstream and **opens an issue** when behind; bumps are committed as
  `fix(runtime)` so they release; scanners run on the extracted runtime (not just the package). `SECURITY.md` states a
  rebuild promise for CPython/OpenSSL security releases.
- Actions allow-list (GitHub-owned + named actions, SHA pinning required).
- PSR bumps both pyprojects, both formulae; `build_command` syncs the dependency pin, `git add`s and runs `uv lock`;
  CI checks equality; a PSR dry run is part of P1b.
- `security.yml`: pip-audit over the workspace (`--all-packages --no-emit-workspace`), gitleaks, zizmor.
- Example systemd units tested on the runner VM (real systemd): `systemd-analyze verify` + a socket-activation test.

## 7. Headless Linux servers (guide + example files)

- **Bridge headless** (Proton's package, x86_64): dedicated **static** system user; `pass` with a GPG key without
  passphrase and **without expiry**; one-time `--cli` session (stop the service first: a running instance makes
  `--cli` exit silently) inside the service's sandbox: `updates autoupdates disable`, `telemetry disable`, `login`
  (2FA), `info` (ports), `cert export` (keep `cert.pem`, delete `key.pem`); never `--log-imap`; verify Proton's
  download signature.
- Example unit: start the real `bridge` binary `--noninteractive`; `Restart=always` with start limits and backoff (don't
  hammer Proton's login); `Environment=BRIDGE_CRASH_COUNT=10` so systemd owns restarts; `ExecStartPre` that decrypts
  the actual vault key entry via `pass` (not just `pass ls`; otherwise Bridge silently creates an empty insecure
  vault); generous `MemoryMax` (first sync); sandboxing (`ProtectSystem=strict`, `ReadWritePaths=`, `ReadOnlyPaths=`
  its updates dir, `NoNewPrivileges`, `PrivateTmp`, `PrivateDevices`, `ProtectKernel*`, `RestrictNamespaces`,
  `CapabilityBoundingSet=`, `SystemCallFilter=@system-service`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`);
  gluon cache size; removal: stop, `--cli` `logout` (revokes the session), purge.
- **Credentials**: `systemd-ask-password -n | systemd-creds encrypt --with-key=host --name=proton-bridge-password -
  /etc/credstore.encrypted/proton-bridge-password` (name must match `LoadCredentialEncrypted=`). Marked
  **human-only, own terminal, never paste into an agent**.
- **Isolated read-only access** (example units): `proton-mail-ro.socket` (`Accept=yes`, `SocketMode=0660`,
  `SocketUser=root`, `SocketGroup=mailreaders`, `MaxConnections=`) + `proton-mail-ro@.service` (static user,
  `StandardInput=socket`, `StandardOutput=socket`, **`StandardError=journal`**, `LoadCredentialEncrypted=`, managed
  config, `IPAddressDeny=any` + `IPAddressAllow=localhost` (needs cgroup v2), `MemoryMax`, `TasksMax`,
  `CollectMode=inactive-or-failed`, full sandboxing); client: `socat STDIO UNIX-CONNECT:/run/proton-mail-ro.sock`.
  Membership of `mailreaders` = full mailbox read: stated plainly.
- **nftables** example: own `inet` table and own oneshot unit loaded before Bridge (never `flush ruleset`),
  `output` hook, `meta skuid` with static users, `reject` (not drop), **ports taken from Bridge's `info`** (Bridge may
  pick others than the defaults) and verified after loading: SMTP closed to everyone except Bridge, IMAP
  only for the reader/automation users. Defense in depth (no password, no login anyway).
- **Monitoring**: a real read-only login check (Bridge can run with zero logged-in accounts, logged only at info level
  in its own files).

## 8. Agent integration and use cases (docs)

Claude Code (permission presets), Claude Desktop (macOS/Windows only; per-tool permissions; Manual vs Auto), generic
MCP clients; binary paths per platform (`/opt/homebrew/bin`, `/usr/local/bin`, `/usr/bin`). Recipes as examples: the
triage queue with `Claude: Action`/`Claude: Read` labels and the skill; a read-only daily digest; the unattended
labelling pattern as a design (zero-tool classifier, *your* code reads and labels, counts-only reports, privilege
separation, shadow labels for a trial week). Agent-ready format: prerequisites/decisions, numbered steps with exact
commands and a verification command after each, troubleshooting table; steps touching the password marked human-only.

## 9. Documentation set

README (concise), and `docs/`: `install.md`, `setup.md`, `builds.md`, `security.md` (**single source of truth** for the
threat model; others summarize and link), `headless-linux.md`, `agents.md`, `triage.md`, `recipes/`, `development.md`,
`releasing.md`; supported Proton Mail Bridge versions (the server relies on gluon's MOVE/COPY semantics); a note that
distro updates don't patch the bundled runtime.

## 10. Phases (PRs in this repo; each: CI green on Blacksmith, neon-loop, CodeRabbit)

| Phase | Delivers |
|---|---|
| P0 ✅ | public repo, P0 docs, settings (done 2026-12-07) |
| P0b ✅ | `docs/security.md` with the §2 threat model; README summary; Actions allow-list |
| P1a ✅ | read/write separation in place; guard hardening (§3.2) incl. LOGIN; behavioural tests on 3.12–3.14; also (found in review) sanitized attachment content types, lone surrogates and malformed headers degrade per message, all Cc/Cf characters stripped from headers |
| P1b ✅ | workspace + `proton-bridge-mcp-readonly` dist; `[triage]` config table; isolated entry points; two formulae with git-tag URLs; PSR dry run |
| P2a ✅ | credential sources, managed mode, `pin --from-file`, logging/EOF hygiene; non-interactive `setup` |
| P2b ✅ | `triage_tools` (as `[triage] tools`), `allowed_labels`, `readable_folders`, `audit_subjects` |
| Spike | measure runtime/package sizes; glibc floor; key compatibility matrix; socket-unit behaviour; ruleset + PSR; Pages cache windows |
| P3a | release-flow restructure (§6), portable runtime, nfpm packages, signing (key + environment), attestations/SBOM, install-test matrix, runtime-update check |
| P3b | `edelmann-dev/packages` publisher + Pages repos (apt, rpm), client docs |
| P4 | docs set (§9), headless guide + example units tested on a fresh VM with headless Bridge, recipes |
| P5 | live verification on macOS and one Linux host, both builds; release |

## 11. Verify first (spike, before P3a)

1. Real sizes of all packages (pruned), and the Pages budget at N retained versions.
2. Key: v4 RSA-4096 + subkey verifies with sqv (Debian 13, Ubuntu 26.04), gpgv (Ubuntu 24.04), rpm on Rocky 9 (incl.
   FIPS), Rocky 10, Fedora 45 (`gpgcheck=1`, `rpm -K`); pacman accepts the detached signature.
3. Highest `GLIBC_` symbol across the runtime and wheels; SELinux enforcing on a Fedora/Rocky VM.
4. Socket unit: stderr routing, EOF, client kill, two sessions, no failed instances; the MCP SDK exits cleanly on EOF.
5. `cert export` → `pin --from-file` on a headless Bridge; `ExecStartPre` vault-key decryption; `BRIDGE_CRASH_COUNT`.
6. PSR push and tag creation with the current rulesets; PSR with two pyprojects (dry run).
7. Pages cache window for `repomd.xml`/signature after two quick deploys.
8. The stdio server without the HTTP-only dependencies.

## 12. Risks

Package sizes vs hosting limits (mitigated by the spike, pull publisher, retention, shared runtime); bundled runtime
security lag (weekly check, rebuild promise); publisher compromise (key isolation, environment reviewer,
attestations, pinning advice); Bridge changes (supported-version note, live tests); scope (P3b and Arch AUR can slip
without blocking the rest).

## 13. Open items needing a human

The signing key (maintainer generates; backup + revocation cert); the environment reviewer for the signing job.

## 14. Maintainer decisions (2026-12-07)

- **D1 Homebrew**: formulae stay in this repo's tap with git-tag URLs (no checksum cycle, no extra repo).
- **D2 Arch**: signed release assets now, an AUR `-bin` PKGBUILD later; no own pacman repo.
- **D3 Signing job**: runs on Blacksmith like every other job.
- **D4 Name and registries**: the name stays `proton-bridge-mcp`. It is also used by unrelated projects (PyPI, several
  GitHub repos; on npm it was published and unpublished in April 2026, so the name is claimable), some of which can
  send mail; the README must tell users to install only from this repository's channels. **No PyPI and no npm
  publishing.** npm was considered (scoped `@edelmann-dev/…` platform packages bundling the Python runtime) and
  rejected: a standard mechanism, but an unusual payload for npm and a second packaging world for little gain over
  Homebrew and the Linux packages. The npm org `@edelmann-dev` exists and stays unused.
- **D5 Runtime packaging**: decided after the size spike (default: two self-contained packages).

## 15. Decisions already made

Name stays (with disclaimer); public repo; Blacksmith runners for everything incl. CodeQL; fork workflows need
approval; own Homebrew tap; no PyPI, no npm; Debian/Ubuntu, Red Hat family, Arch (release assets); the unattended job
documented as a pattern, not shipped; a specific deployment is out of scope here.

## 16. Review findings folded into v4 (v3 review: Neon, Fable, Opus, all xhigh)

- Rulesets can't exempt `GITHUB_TOKEN`: kept minimal rulesets; PR requirement needs a deploy key/App (all three).
- Homebrew checksum cycle: git-tag URLs or a separate tap (all three).
- Signing: nfpm unsigned, native `rpmsign`/`gpg` in one isolated job, RSA-4096 v4, subkey, environment with reviewer;
  Fedora 45 rejects unsigned RPMs (all three; Fable on Fedora 45).
- Pages: 1 GB limit, no binaries in git, no symlinks, `.nojekyll`; pull-model publisher; real sizes 2–3× higher (all
  three; Opus A1 for the publisher).
- Socket unit: `StandardError=journal`, `SocketMode=0660`, `MaxConnections`, `CollectMode`, static users, clean EOF
  (all three).
- Threat model: same-user vs separate-user rows, Bridge GUI exposes the password (Opus), user-writable installs (Opus),
  dependencies/runtime, publisher compromise, confidentiality incl. reset links (Fable), config tampering (Neon), port
  squatting at first pin (Fable, Opus), "no setting of this program" wording (Opus, Fable).
- Guard: LOGIN control characters on 3.12/3.13 (Fable), callable literals and zero-arg commands (Neon), dynamic method
  enumeration incl. `idle` (Fable), `readable_folders` in the core guard (Neon).
- Config: `[triage]` table, restrictions stay errors (Fable); managed-mode file checks (Neon, Opus).
- Release order: build/test before tagging, draft releases, attestations/SBOM (Opus, Fable).
- Runtime: pinned URL+sha, baseline x86_64, trimming, glibc floor, unchecked-hash pycs, licenses, weekly update check
  opening issues, `fix(runtime)` (all three).
- Credentials: `file` with `O_NOFOLLOW`/`fstat`, secret-service via `secret-tool` later, no command source, systemd
  ≥ 256 for per-user credentials (all three).
- Bridge: no official aarch64 build, vault-key decryption pre-check, `BRIDGE_CRASH_COUNT`, `--cli` silent exit,
  `cert export`, restart limits, never `--log-imap` (Neon, Fable, Opus).
- Arch: x86_64 only; AUR instead of a pacman repo (all three).
- Dist name `-readonly` instead of `-core` (Opus, Fable).
- PyPI name reservation (Fable): not adopted; the name is already taken on PyPI and no PyPI publishing is planned (§14 D4).
