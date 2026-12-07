# CHANGELOG

<!-- version list -->

## v0.4.0 (2026-12-07)

### Features

- Add limits for unattended use: readable folders, tools, labels, audit subjects
  ([#17](https://github.com/edelmann-dev/proton-bridge-mcp/pull/17),
  [`d54b7a2`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/d54b7a2a44a8060d8dad9870d0d455e824ed53d8))


## v0.3.0 (2026-12-07)

### Features

- Add Linux credential sources, managed mode, pinning from a file and headless setup
  ([#16](https://github.com/edelmann-dev/proton-bridge-mcp/pull/16),
  [`d105463`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/d105463c2be9bc17e7c66b47c3cd2f6281f6da1a))


## v0.2.0 (2026-12-07)

### Features

- Ship the read-only server as its own package, proton-bridge-mcp-readonly
  ([#15](https://github.com/edelmann-dev/proton-bridge-mcp/pull/15),
  [`c590896`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/c59089690dee9a72bb407eeb924e89fefc46101e))


## v0.1.3 (2026-12-07)

### Bug Fixes

- **guard**: Harden the allowlist and separate the read-only server from triage code
  ([#14](https://github.com/edelmann-dev/proton-bridge-mcp/pull/14),
  [`fd9debd`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/fd9debd71186a799bd26323997bcf409488d579d))

### Chores

- **deps**: Update uv-build requirement from <0.12.0,>=0.11.14 to >=0.13.10,<0.14.0
  ([#4](https://github.com/edelmann-dev/proton-bridge-mcp/pull/4),
  [`9dec010`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/9dec01027df932ae913b57fddbcb90ff38524f02))

### Documentation

- Add a triage workflow guide and a /mail-triage skill example
  ([#10](https://github.com/edelmann-dev/proton-bridge-mcp/pull/10),
  [`27ec62c`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/27ec62ce0c0512a8ac71ddfb610d2613c78817e4))

- Add the reviewed plan for the read-only build, Linux packages and headless servers
  ([#12](https://github.com/edelmann-dev/proton-bridge-mcp/pull/12),
  [`8079ce2`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/8079ce2b56e9afa2cf2c36330ecad23173ad23b2))

- Describe Claude Desktop behaviour before setup and after a mode change
  ([#8](https://github.com/edelmann-dev/proton-bridge-mcp/pull/8),
  [`9ccaaf9`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/9ccaaf9930c78f4217f23979999f3d6323905b7f))

- Prepare the repository for going public
  ([#11](https://github.com/edelmann-dev/proton-bridge-mcp/pull/11),
  [`cfb62a7`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/cfb62a7e05c2c5900ff3aae835618d725e9756b5))

- **security**: Add the threat model as docs/security.md and enforce an actions allow-list
  ([#13](https://github.com/edelmann-dev/proton-bridge-mcp/pull/13),
  [`cb81047`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/cb8104701bbf65ce7f2514cb32676c0160a6f9ae))

### Testing

- **live**: Wait for Bridge to update derived mailboxes
  ([#9](https://github.com/edelmann-dev/proton-bridge-mcp/pull/9),
  [`ce3ac42`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/ce3ac42b9ab841d36aa3dd3499dd748776734a17))


## v0.1.2 (2026-12-06)

### Bug Fixes

- Start the server before setup and explain how to set it up
  ([#7](https://github.com/edelmann-dev/proton-bridge-mcp/pull/7),
  [`7cca7a3`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/7cca7a3d8586ed6e6519fa87811488cdeae6b9ec))


## v0.1.1 (2026-12-06)

### Bug Fixes

- **formula**: Build from the tap's own clone of the private repo
  ([#6](https://github.com/edelmann-dev/proton-bridge-mcp/pull/6),
  [`814bcf4`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/814bcf4bd06a07a04e2b3ea7e64d4f7249cd32d7))


## v0.1.0 (2026-12-06)

- Initial Release
