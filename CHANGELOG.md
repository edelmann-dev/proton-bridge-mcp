# CHANGELOG

<!-- version list -->

## v1.0.3 (2026-12-22)

### Bug Fixes

- **content**: Keep senders, table amounts and HTML bodies readable
  ([#30](https://github.com/edelmann-dev/proton-bridge-mcp/pull/30),
  [`4b9d6cc`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/4b9d6cca7e80e40ee302fa0efdb9a0f0fc2c160c))


## v1.0.2 (2026-12-22)

### Bug Fixes

- **deps**: Bump the python-minor-patch group across 1 directory with 2 updates
  ([#27](https://github.com/edelmann-dev/proton-bridge-mcp/pull/27),
  [`b7efe77`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/b7efe77e717f755ffdc4f2762696de36828ff1ad))

### Chores

- **deps**: Update uv-build requirement from <0.14.0,>=0.13.13 to >=0.13.15,<0.14.0
  ([#28](https://github.com/edelmann-dev/proton-bridge-mcp/pull/28),
  [`419850d`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/419850dd56f29097736a864126e76cf52c1095e0))

### Continuous Integration

- **deps**: Bump github/codeql-action/upload-sarif from 4.39.5 to 4.39.7 in the actions group across
  1 directory ([#26](https://github.com/edelmann-dev/proton-bridge-mcp/pull/26),
  [`784ccdc`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/784ccdc8c84c5a4b9cda4b000d16546ef1d02f0c))

- **release**: Isolate the release token from tests and lock the release tool
  ([#29](https://github.com/edelmann-dev/proton-bridge-mcp/pull/29),
  [`8958333`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/89583335197b989b2c4c41a26ba30dd708e2f3b8))

### Documentation

- **readme**: Add the openssf best practices badge
  ([#25](https://github.com/edelmann-dev/proton-bridge-mcp/pull/25),
  [`ff7ee5b`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/ff7ee5bfa78b501c92a50617027f81e99468058f))


## v1.0.1 (2026-12-19)

### Bug Fixes

- **content**: Keep crafted multipart mail readable; add atheris fuzzing
  ([#24](https://github.com/edelmann-dev/proton-bridge-mcp/pull/24),
  [`80dc8c1`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/80dc8c1745def44174112f37f84ba9243b847b0a))


## v1.0.0 (2026-12-19)

### Chores

- **deps**: Update uv-build requirement from <0.14.0,>=0.13.10 to >=0.13.13,<0.14.0
  ([#22](https://github.com/edelmann-dev/proton-bridge-mcp/pull/22),
  [`fedec8e`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/fedec8eafd9c42f8509c2954b12e85fa30553c34))

### Continuous Integration

- Release via a github app, github-hosted runners, scorecard, dependency review
  ([#19](https://github.com/edelmann-dev/proton-bridge-mcp/pull/19),
  [`456b14c`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/456b14c857e41da3a962b23ba3c20cd5904da6be))

- **deps**: Bump astral-sh/setup-uv from 10.4.0 to 10.4.2 in the actions group across 1 directory
  ([#21](https://github.com/edelmann-dev/proton-bridge-mcp/pull/21),
  [`8774b31`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/8774b31c9ff4422b14c61a0a7f125527ebca8917))

- **security**: Upload json reports from the security scan
  ([#20](https://github.com/edelmann-dev/proton-bridge-mcp/pull/20),
  [`5113407`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/5113407f402cd2a046b6b56124d6c5cefaf5b51a))

### Documentation

- Add AGENTS.md and CLAUDE.md for coding agents
  ([#18](https://github.com/edelmann-dev/proton-bridge-mcp/pull/18),
  [`162f4df`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/162f4df4cbddcb59ea5cf143785eb44de26bb90d))

### Features

- **triage**: Show subject and sender in write approvals and verify them
  ([#23](https://github.com/edelmann-dev/proton-bridge-mcp/pull/23),
  [`ae48b25`](https://github.com/edelmann-dev/proton-bridge-mcp/commit/ae48b25451976d03cb70bcd2fc11c4843765756f))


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
