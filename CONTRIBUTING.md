# Contributing

Thanks for your interest. This is a small project with a strong focus on safety: an AI agent uses it to access a
real mailbox, so changes are reviewed with that in mind.

## Ground rules

- **Never put real mail, addresses, passwords, Bridge credentials or tokens** in issues, PRs, tests or logs. Use the
  fake Bridge in `tests/fakebridge.py` and made-up data.
- **Security problems go through private reporting**, not issues: see [SECURITY.md](SECURITY.md).
- **Keep the guarantees.** The server must never send mail, delete permanently, create/rename/delete folders or
  labels, or append messages. Write actions stay opt-in, narrow and reversible. A change that touches a guard
  (`packages/readonly/src/proton_bridge_mcp/guard.py`, `src/proton_bridge_mcp_triage/guard.py`) or the write tools needs tests that
  prove the invariants still hold.
- **Keep the read-only package read-only.** `packages/readonly/src/proton_bridge_mcp/` (the `proton-bridge-mcp-readonly` package) is the complete read-only server; everything
  that can write lives in `src/proton_bridge_mcp_triage/`, which builds on it. The read-only package must never import
  the triage package or send anything but read commands (`tests/test_structure.py` checks both).
- Discuss larger changes in an issue first.

## Development

```sh
uv sync
uv run pytest                     # unit + integration tests against an in-process fake Bridge
uv run ruff check . && uv run ruff format --check . && uv run mypy
```

Fuzzing (x86_64 Linux only, where Atheris has wheels). libFuzzer adds corpus entries to the directory it's given,
so fuzz a scratch copy of the seeds:

```sh
uv sync --group fuzz
cp -r fuzz/seeds/content /tmp/corpus && uv run python fuzz/fuzz_content.py -max_total_time=60 /tmp/corpus
uv run python fuzz/fuzz_guard.py -max_total_time=60
```

A crashing input becomes a regression test in `tests/`.

Live tests against a real Bridge are opt-in and only for maintainers' own test mailboxes (see the README).

## Pull requests

- Commit messages and PR titles follow [Conventional Commits](https://www.conventionalcommits.org/)
  (`feat:`, `fix:`, `docs:`, …); releases are generated from them.
- Keep PRs focused; include tests for behaviour changes; update the docs when behaviour changes.
- Workflows on PRs from forks run only after a maintainer approves them. PRs from forks never receive secrets.
- Every PR is checked by CI (lint, format, types, tests, dependency audit, dependency review, secret scan, workflow
  lint, CodeQL) and reviewed before merge. These checks are required on `main`. Their names include the Python test
  matrix (`test (py3.12)` …): when the matrix changes, update the `main` ruleset's required checks first, or PRs
  wait forever for a check that no longer runs.
- Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

By contributing you agree that your contributions are licensed under the [MIT License](LICENSE).
