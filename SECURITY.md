# Security policy

proton-bridge-mcp gives an AI agent access to a mailbox. Please report anything that could let mail be changed,
deleted, sent or leaked in ways the documentation says are impossible, or that weakens the credential, TLS or
untrusted-content handling.

## Reporting a vulnerability

Use GitHub's **private vulnerability reporting**: the repository's *Security* tab → *Report a vulnerability*, or
open a report directly at <https://github.com/edelmann-dev/proton-bridge-mcp/security/advisories/new>.
Please don't open a public issue for security problems.

Include what you did, what happened, and what you expected (proof-of-concept welcome). Never include real mail,
passwords, Bridge credentials or tokens; use made-up data.

This is a small, volunteer-maintained project: reports are handled on a best-effort basis, and you'll get an
acknowledgement as soon as possible. Fixes ship as a new release; the advisory is published once a fix is available.

## Supported versions

Only the latest release receives security fixes.

## Scope

In scope: this repository's code, packaging and release workflows, and its documentation where following it as
written leads to an insecure setup.

Out of scope: Proton Mail Bridge and Proton's services (report those to Proton); the MCP clients (Claude Code,
Claude Desktop, …); attacks that need local code execution as the user (or root) or already have the Bridge
password; and a model choosing to follow instructions inside untrusted email despite the server's markers (bypasses
of the markers or the sanitization themselves are in scope). See the
[security model](docs/security.md) for what this project does and doesn't protect against.
