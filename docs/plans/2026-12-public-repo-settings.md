# Plan: public-repository settings and free security extras (v3)

Status: **v3, approved; execution in progress.** v1 was reviewed by Gemini 4 Neon (high) and Claude Fable 5.2: both
**CHANGES**. v2 was re-reviewed: both **APPROVE** (Neon with one should, fixed in v3, and nits). §10 lists every finding
and what was done with it.

Repo: `edelmann-dev/proton-bridge-mcp` (public, org on the GitHub Free plan, one member/admin). Executor: the
maintainer's `gh` CLI (admin, `repo` + `workflow` scope), plus one web-UI step by the maintainer (§3).

## 0. Current state (audited 2026-12-07/09)

Already in place, unchanged by this plan: secret scanning + push protection; Dependabot alerts, security updates and
weekly version updates (uv + github-actions, 7-day cooldown); private vulnerability reporting; CodeQL default setup
(actions, python, ruby; weekly; runner label `blacksmith-2vcpu-ubuntu-2404`); Actions allow-list (GitHub-owned +
`astral-sh/setup-uv@*`, SHA pinning required); default `GITHUB_TOKEN` read-only, Actions can't approve PRs; fork-PR
workflows need approval for all outside contributors; squash-only merges, delete branch on merge; ruleset
`main: no deletion or force-push` (id 28895672, no bypass); ruleset `release tags: immutable` (id 28895673, `v*`,
no bypass); 0 open code-scanning / Dependabot / secret alerts; no repo secrets, environments, deploy keys or webhooks.

Gaps this plan closes: `main` accepts direct pushes and merges of red PRs; secret-scanning non-provider patterns and
validity checks off; immutable releases off; no topics; Projects enabled but unused; no "update branch" button; no
Code of Conduct (community profile 75%); no OpenSSF Scorecard; no dependency review on PRs; all CI (and CodeQL) runs on
Blacksmith runners although GitHub-hosted runners are free for public repos.

**Constraint (verified 2026-12-09):** `release.yml` (python-semantic-release, PSR) pushes `chore(release): vX.Y.Z`
directly to `main` with `GITHUB_TOKEN`; the org forbids Actions from creating PRs. The GitHub Actions app **cannot** be a
ruleset bypass actor: `POST /rulesets` with `{actor_id: 15368, actor_type: Integration}` returned
`422 Actor GitHub Actions integration must be part of the ruleset source or owner organization` (test ruleset on a
non-existent ref; nothing was created). Decision **D2 (maintainer): release with a dedicated org-owned GitHub App**,
which is a supported bypass actor and is narrower than any `GITHUB_TOKEN` bypass would have been.

Backup of the current settings (JSON): scratchpad `backup/` (repo, both rulesets, CodeQL default setup, selected
actions, topics). Old values are also listed per step under "Rollback".

## 1. Repository settings via API (no code changes)

| # | Change | Call (exact payload) | Rollback |
|---|---|---|---|
| 1.1 | Topics | `PUT /repos/{r}/topics` `{"names":["mcp","mcp-server","model-context-protocol","proton-mail","proton-mail-bridge","imap","email","python"]}` | `{"names":[]}` |
| 1.2 | Projects off; "always suggest updating PR branches" on | `PATCH /repos/{r}` `{"has_projects":false,"allow_update_branch":true}` | inverse values |
| 1.3 | Secret scanning: generic patterns + validity checks | `PATCH /repos/{r}` `{"security_and_analysis":{"secret_scanning_non_provider_patterns":{"status":"enabled"},"secret_scanning_validity_checks":{"status":"enabled"}}}` | `"disabled"` for both |
| 1.4 | Immutable releases | `PUT /repos/{r}/immutable-releases` | `DELETE` same path — stops *new* releases being locked; releases published meanwhile stay immutable |
| 1.5 | CodeQL default setup on GitHub-hosted runners (free for public repos) | `PATCH /repos/{r}/code-scanning/default-setup` `{"state":"configured","runner_type":"standard","runner_label":null}` | `{"state":"configured","runner_type":"labeled","runner_label":"blacksmith-2vcpu-ubuntu-2404"}` |
| 1.6 | Actions allow-list: add `ossf/scorecard-action@*` (§2.3). `actions/create-github-app-token` is GitHub-owned, already allowed | `PUT /repos/{r}/actions/permissions/selected-actions` `{"github_owned_allowed":true,"verified_allowed":false,"patterns_allowed":["astral-sh/setup-uv@*","ossf/scorecard-action@*"]}` | patterns `["astral-sh/setup-uv@*"]` |

Notes:
- 1.3: GitHub's docs don't say clearly whether these are free on public repos without Secret Protection. If the API
  refuses or ignores it (read back), skip and report; gitleaks in CI already covers generic secrets.
- 1.4: compatible with PSR: it publishes the release in one step and attaches no assets (all releases have 0 assets).
  Side effect: a published release's tag name can never be reused.
- 1.5: CodeQL check names (`Analyze (…)`, `CodeQL`) don't change.

## 2. Workflow and file changes (one PR from `chore/review-public-repo-settings`)

PR title `ci: release via a github app, github-hosted runners, scorecard, dependency review, code of conduct` — a `ci:`
commit cuts **no release** (patch tags are only `fix`/`perf`; only a `docs:` commit sits on `main` since v0.4.0).

2.1 **Runner switch** in `ci.yml`, `release.yml`, `security.yml`: `blacksmith-2vcpu-ubuntu-2404-arm` →
`ubuntu-24.04-arm` (GitHub-hosted, free for public repos). Same arch (arm64): the gitleaks `linux_arm64` checksum stays
valid. Header comments that mention Blacksmith updated. Job names (= check names) unchanged.

2.2 **`release.yml` releases as the GitHub App** (§3):
- job gets `environment: release` (secret only reachable from `main`, §3.3);
- job `permissions: contents: read` (was `write`: the push, tag and GitHub release now go through the app token;
  checkout keeps `persist-credentials: false`);
- new step **directly before the PSR step, after the tests** (so the bypass-capable token doesn't exist while the
  test suite and its dependencies run, and none is minted when tests fail; the pinned PSR itself runs with it and is
  trusted with that access):
  `actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc # v3.4.0` with
  `client-id: ${{ vars.RELEASE_APP_CLIENT_ID }}` (environment variable), `private-key: ${{ secrets.RELEASE_APP_PRIVATE_KEY }}`,
  `permission-contents: write` (token limited to this repo, auto-revoked at job end);
- PSR step: `GH_TOKEN: ${{ steps.app-token.outputs.token }}` (PSR pushes with `GH_TOKEN` in the remote URL and creates
  the release with it; `[tool.semantic_release.remote] token = { env = "GH_TOKEN" }` stays as is).
- Effect: the release commit is pushed by an app, not `GITHUB_TOKEN`, so it **does trigger** `ci`, `security`,
  `scorecard`, CodeQL and `release` on `main`. The re-triggered `release` finds no new commits → no release, no loop.
  Header comment updated (why an app; why no release PR).

2.3 **New `.github/workflows/scorecard.yml`** (OpenSSF Scorecard): triggers `push` to `main`, weekly `schedule`,
`branch_protection_rule`, `workflow_dispatch`. Job guard `if: github.event.repository.default_branch == github.ref_name`
(the action refuses non-default branches). `runs-on: ubuntu-24.04` (x64: image `ghcr.io/ossf/scorecard-action:v2.6.0`
is amd64-only). Top-level `permissions: {}`; job: `contents: read`, `actions: read`, `security-events: write`,
`id-token: write` (`publish_results: true`, for the public score/badge). Steps, SHA-pinned:
`actions/checkout` (today's pin, `persist-credentials: false`),
`ossf/scorecard-action@23f22cd43608bae7a1f1fa2603d7314dee9538a5 # v2.6.0`,
`actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2`,
`github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5` (v4.39.6 is from 2026-12-09,
skipped under the two-week age rule). No top-level `env`/`defaults`, no `run` steps (publish restrictions). Not a
required check (doesn't run on PRs).

2.4 **New `.github/workflows/dependency-review.yml`**: `on: pull_request`; `permissions: contents: read`;
`runs-on: ubuntu-24.04-arm`; job `dependency-review`; checkout (pinned, `persist-credentials: false`) +
`actions/dependency-review-action@bbc44d14a204704ccc493733616cd1e93a0321ec # v5.0.1`, `fail-on-severity: moderate`,
no PR comment (would need `pull-requests: write`), no licence policy. The dependency graph reads `uv.lock` (SBOM: 53
packages) and workflow actions, so vulnerable deps/actions are caught before merge (pip-audit also re-audits the base
weekly).

2.5 **`CODE_OF_CONDUCT.md`**: Contributor Covenant 2.1, text fetched from the official repository, not retyped.
Enforcement contact (decision **D1**, maintainer): "open an issue asking the maintainer (@dedelmann) for a private
contact — don't put any details in the issue". No email published; no mention of *Report content* (disabled here).

2.6 **Docs**: README — OpenSSF Scorecard badge; "Project lifecycle" bullets updated (GitHub-hosted runners instead of
Blacksmith; allow-list incl. `ossf/scorecard-action`; release via app; PR + checks required on `main`).
CONTRIBUTING — dependency review among the PR checks; note that the required check names include the Python matrix
(`test (py3.12)` …), so changing the matrix means updating ruleset §5 first.

2.7 This plan is committed at `docs/plans/2026-12-public-repo-settings.md` (same convention as the existing plan).

Checks before pushing: `uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest -q`
(code unchanged; sanity) and `uvx zizmor==1.32.0 --offline .github/workflows`. Merge: squash, after all checks are green
and CodeRabbit's review is read (findings fixed or declined with a reason).

Rollback §2: a revert PR (after §5 it needs green checks like any PR; emergency path in §5).

## 3. Release GitHub App (D2)

3.1 **Maintainer, web UI** (exact steps handed over at execution time): org `edelmann-dev` → Settings → Developer
settings → GitHub Apps → New. Name e.g. `edelmann-dev-release` (globally unique); homepage = repo URL; webhook **off**;
repository permissions: **Contents: Read and write** only (Metadata read is implicit); installable only on this
account. Create → note the **Client ID** and **App ID** → generate a private key (`.pem` download) → Install → only
`proton-bridge-mcp`.

3.2 Executor reads the App ID / installation via `GET /orgs/edelmann-dev/installations` (confirms `repository_selection:
selected` and `contents: write` only).

3.3 Environment `release`: `PUT /repos/{r}/environments/release`
`{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}`, then
`POST /repos/{r}/environments/release/deployment-branch-policies` `{"name":"main","type":"branch"}`. Then
`gh secret set RELEASE_APP_PRIVATE_KEY --env release < <pem path>` (the key is never printed or read into the
conversation) and `gh variable set RELEASE_APP_CLIENT_ID --env release --body <client-id>`. The local `.pem` is kept
until the §4 probe is done (§4.4).

Rollback §3: delete environment `release`, uninstall/delete the app, revert §2.2.

## 4. Prove the app bypass before tightening `main` (local probe, then clean up)

Run from the executor's machine with a short-lived installation token, so no probe workflow is needed (v1's probe
workflow would have been refused for pushing a workflow file).

1. Create branches `ruleset-probe/bypass` and `ruleset-probe/control` from current `main` (`POST /git/refs`) — **before**
   the rulesets.
2. Create two temporary rulesets with **exactly the §5 rules** (`pull_request`, `required_status_checks`,
   `code_scanning`): `probe-bypass` on `refs/heads/ruleset-probe/bypass` with bypass actor
   `{actor_id: <App ID>, actor_type: "Integration", bypass_mode: "always"}`; `probe-control` on
   `refs/heads/ruleset-probe/control`, no bypass.
3. Mint an installation token locally (JWT signed with the `.pem` via `openssl`, then
   `POST /app/installations/{id}/access_tokens`; token never echoed). In a scratch clone: detach at `origin/main`, make an
   empty commit with `-c user.name=probe -c user.email=probe@users.noreply.github.com`, push it with the app token to
   both branches. Expect: **bypass accepted**; **control rejected** with `GH013` / "repository rule violations". Then
   Before revoking, `GET /installation/repositories` with the same token must list only `proton-bridge-mcp`. Then
   revoke the token (`DELETE /installation/token`).
4. Clean up regardless of outcome (tolerating steps that never ran): delete both temp rulesets, both probe branches and
   the scratch clone; the maintainer deletes the local `.pem` (it can be regenerated in the app settings).
5. Outcome: as expected → §5. Otherwise stop, leave `main` as today, report.

## 5. Tighten `main`

A **new, separate** ruleset; 28895672 (no deletion/force-push, **no bypass**) stays untouched, so the app can never
force-push or delete `main`.

`POST /repos/{r}/rulesets`:
- name `main: pull request and green checks`, target `branch`, enforcement `active`, include `~DEFAULT_BRANCH`.
- bypass_actors: `[{actor_id: <App ID>, actor_type: "Integration", bypass_mode: "always"}]`.
- rules:
  - `pull_request`: `required_approving_review_count: 0` (solo maintainer can't approve own PRs),
    `dismiss_stale_reviews_on_push: false`, `require_code_owner_review: false`, `require_last_push_approval: false`,
    `required_review_thread_resolution: false`, `allowed_merge_methods: ["squash"]`.
  - `required_status_checks`: `strict_required_status_checks_policy: false` (update-branch button instead of forced
    rebases), `do_not_enforce_on_create: false`, contexts pinned to `integration_id: 15368` (GitHub Actions; a commit
    status or another app can't satisfy them): `lint, format, typecheck`, `test (py3.12)`, `test (py3.13)`,
    `test (py3.14)`, `pip-audit`, `gitleaks`, `zizmor`, `dependency-review`.
  - `code_scanning`: `[{tool: "CodeQL", alerts_threshold: "errors", security_alerts_threshold: "high_or_higher"}]`.
    (CodeQL default setup already analyses release commits pushed to `main`, e.g. `5bd40e7`, so this won't stall.)

Effect, stated honestly: nothing reaches `main` without a PR with green CI and no new high CodeQL alerts — not the
admin, not `GITHUB_TOKEN`, not the org-wide `claude` / `coderabbitai` / `blacksmith-sh` apps by direct push. The only
bypass is the release app, whose key sits in an environment that only `main` workflows can use, and every workflow on
`main` came through a gated PR. **Residual risk:** with 0 required approvals, an app that holds `contents` +
`pull_requests: write` (e.g. a compromised `claude` or `coderabbitai`) could still open a PR and merge it once checks
pass, and `edelmann-dev-k3s-arc` (`administration: write`) could edit rulesets. Closing that needs the out-of-scope
step of restricting those installations to selected repos (§8).

Rollback: `DELETE /repos/{r}/rulesets/{new id}`. **Emergency** (e.g. a release fails with a rule violation): set the
ruleset to `enforcement: disabled`, re-run the release job, investigate, re-enable.

## 6. Order

1. §1 settings (1.5 and 1.6 before the PR so its CodeQL/Scorecard runs work).
2. §3.1 maintainer creates the app (blocking hand-off); §3.2–3.3 environment, secret, variable.
3. §4 probe (needs app + key; independent of the PR).
4. §2 PR: push, checks green, squash-merge. The merge's `release` run is the first real use of the app token (mints
   it, finds nothing to release).
5. §5 tighten `main` (after the merge: `dependency-review` exists as a check name).
6. §7 verification.

## 7. Verification

- Read back every §1 setting, the environment/secret/variable names,
  `GET /repos/{r}/environments/release/deployment-branch-policies` (only `main`), both old rulesets and the new one;
  compare with the backup and this plan.
- `GET /repos/{r}/rules/branches/main`: deletion, non_fast_forward, pull_request, required_status_checks,
  code_scanning.
- After the merge: `ci`, `security`, `scorecard`, CodeQL runs on `main` green on GitHub-hosted runners; `release` run:
  token minted, "no release". Scorecard job summary says results were **published** (`fail_on_publish_error` defaults
  to false, so a green job alone doesn't prove it) and the badge endpoint returns a score.
- Probe result recorded (§4). The first real `feat`/`fix` release is the end-to-end proof; failure → §5 emergency path.
  If the push succeeds but creating the GitHub release fails, a re-run does nothing (the tag exists): create it by hand
  with `gh release create vX.Y.Z --verify-tag --notes-from-tag` (failure mode exists today too).
- After §5, run `scorecard.yml` once via `workflow_dispatch` so the published score reflects the new ruleset
  (`branch_protection_rule` doesn't fire for rulesets).
- Expected, not failures: each release now re-runs `ci`/`security`/`scorecard`/CodeQL/`release` on the release commit,
  and a still-running run for the merge commit may show as *cancelled* (`cancel-in-progress`). `environment: release`
  adds a "Deployments" section to the repo page (can be hidden in the repo home-page settings).
- Community profile shows the Code of Conduct.
- Expected new code-scanning alerts from Scorecard (e.g. unpinned `uvx`/`curl` installs, Code-Review with 0 approvals,
  Fuzzing, CII badge): they don't gate merges (§5 gates on CodeQL only). Triage once after the first run: fix trivial
  ones in a follow-up, dismiss the rest with a reason ("solo maintainer", "won't fix").

## 8. Out of scope (UI-only, org-wide, or paid)

- Restricting the org-wide app installations (`claude`, `coderabbitai`, `blacksmith-sh`, `edelmann-dev-k3s-arc`, all
  "all repositories", write access) to selected repos — UI only, affects every repo. Recommended follow-up (§5
  residual risk).
- Org defaults for new repos (Dependabot alerts, push protection) and the org Actions policy (all actions, no SHA
  pinning) — affect every repo in the org.
- Enabling *Reported content* (UI only); GitHub Code Quality ($10/active committer/month, documented for Team/Enterprise
  only); Copilot code review; required signed commits (release commits are unsigned); CODEOWNERS; auto-merge (dropped:
  with 0 approvals any write-scoped app could queue merges).

## 9. Decisions

- **D1** Code of Conduct contact: issue asking for a private contact (maintainer, 2026-12-09).
- **D2** Release identity: dedicated org-owned GitHub App (maintainer, 2026-12-09).

## 10. Review of v1 (Neon = Gemini 4 Neon high, Fable = Claude Fable 5.2)

| Id | Sev | Finding | v2 |
|---|---|---|---|
| Fable S1 | blocker | GitHub Actions app can't be a ruleset bypass actor | Verified (422). Release via dedicated app (D2), §2.2/§3 |
| Fable S2, Neon S1 | blocker | Probe workflow would push a workflow file → refused regardless; missing git identity, `runs-on` | Probe is now local with the app token, detached `origin/main`, git identity, GH013 assertion (§4) |
| Fable S3, Neon S2 | should | "Effect" overstated: a 15368 bypass covers any workflow on any branch; org apps with `workflows: write`/`administration: write` | Bypass is now the app with a `main`-only environment; residual risk stated (§5), follow-up §8 |
| Fable S4 | should | Probe must use the exact §5 rules incl. `code_scanning`; create branches first | §4.1–4.2 |
| Neon S3 | should | *Report content* is disabled on this repo | Removed from the CoC contact (§2.5, D1) |
| Neon S4 | should | Scorecard needs default-branch guard; publish success not verified | Guard in §2.3; publish check in §7 |
| Neon S5 | should | §1.3 key name, §1.5 payload | Exact payloads in §1 |
| Fable S5 | nit | Auto-merge not needed; risky with 0 approvals | Dropped (§1.2, §8) |
| Fable S6 | nit | Immutable-releases rollback incomplete | Noted (§1.4) |
| Fable S7 | nit | Scorecard will open alerts | Triage line in §7 |
| Fable S8 | nit | Hard-coded matrix check names | CONTRIBUTING note (§2.6) |
| Fable S9 | nit | Rollback for §2; emergency path under §5 | Added |
| Neon S6 | nit | README "Project lifecycle" outdated after changes | §2.6 |

Round 2 (v2): Neon **APPROVE**, all S1–S6 resolved; Fable **APPROVE**, all S1–S9 resolved.

| Id | Sev | Finding | v3 |
|---|---|---|---|
| Neon N1 | should | §3.3 deletes the `.pem` before §4 needs it | Deletion moved to §4.4 |
| Neon N2 | nit | Secret/variable commands lacked names/scope | Exact commands, both on `release` (§3.3) |
| Neon N3, Fable F1 | nit | Token minted before tests | Token step directly before PSR (§2.2) |
| Neon N4 | nit | Installation's selected repos not verified | `GET /installation/repositories` in §4.3 |
| Neon N5 | nit | Scorecard score predates §5; branch policy not read back | §7 read-back + `workflow_dispatch` after §5 |
| Fable F2 | nit | Cancelled re-runs on release | Noted in §7 |
| Fable F3 | nit | Deployments section | Noted in §7 |
| Fable F4 | nit | Release creation failure after push | Manual `gh release create` noted in §7 |
