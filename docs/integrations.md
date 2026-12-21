# Ecosystem integrations

Where Trustabl Probe fits in the agent ecosystem, and where to find it listed.

Probe runs an agent tool in an isolated sandbox, observes the network destinations it actually reaches, and drafts a
least-privilege OpenShell `network_policies` allow list from that evidence. Static analysis also flags hardcoded
credentials, missing timeouts and other reliability issues. Static analysis covers Python, Go, JavaScript/TypeScript,
Ruby and Shell; sandbox execution works for any language.

---

## Where Probe is listed

The main directories and marketplaces. Skill directories, MCP indexers, package registries and curated lists are in
[`listings.md`](listings.md).

| Directory | Status |
|---|---|
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/partners/modelcontextprotocol-white.svg"><img src="assets/partners/modelcontextprotocol.svg" height="16" alt=""></picture> [MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=agent-network-access-probe) | **Listed** |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/partners/github-white.svg"><img src="assets/partners/github.svg" height="16" alt=""></picture> [GitHub MCP Registry](https://github.com/mcp/trustabl/agent-network-access-probe) | **Listed** |
| <img src="assets/partners/claude.svg" height="16" alt=""> [Claude Directory](https://claude.ai/customize/plugins/id/f1f499e1-166b-48ad-9eb0-693fb22ce042%40anthropic-plugin-directory) | **Listed** since 18 Dec 2026 |
| <img src="assets/partners/claude.svg" height="16" alt=""> [Claude Directory, code execution](https://claude.ai/customize/plugins/id/60173b4b-4dcd-47a6-9a9d-ad51918dea5a%40anthropic-plugin-directory) | **Listed** since 18 Dec 2026 |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/partners/cursor-white.svg"><img src="assets/partners/cursor.svg" height="16" alt=""></picture> [Cursor Directory](https://grok-build.directory/plugins/agent-network-access-probe) (now Grok Build Directory) | **Listed** |
| <img src="assets/partners/githubactions.svg" height="16" alt=""> [GitHub Marketplace](https://github.com/marketplace/actions/trustabl-probe-agent-tool-network-allow-list) | **Listed** |
| <img src="assets/partners/hol.png" height="16" alt=""> [HOL Registry](https://hol.org/registry/plugins/trustabl%2Fagent-network-access-probe) | **Listed** |
| <img src="assets/partners/npm.svg" height="16" alt=""> [npm](https://www.npmjs.com/package/@trustabl/agent-network-access-probe) | **Published** |
| <img src="assets/partners/pypi.svg" height="16" alt=""> [PyPI](https://pypi.org/project/pydantic-ai-agent-network-access-probe/) (Pydantic AI capability) | **Published** |
| <img src="assets/partners/nvidia.svg" height="16" alt=""> [NVIDIA NemoClaw partner recipes](https://github.com/NVIDIA/nemoclaw-community/issues/196) | Submitted 5 Oct 2026 |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/partners/owasp-white.svg"><img src="assets/partners/owasp.svg" height="16" alt=""></picture> OWASP GenAI Security Solutions Landscape | Submitted 1 Dec 2026 |

---

## Sandboxes, policy and signing

| Ecosystem | How Probe uses it |
|---|---|
| <img src="assets/partners/nvidia.svg" height="16" alt=""> **NVIDIA OpenShell** | Default sandbox runner, and the format of the allow list Probe drafts (`network_policies`) |
| <img src="assets/partners/docker.svg" height="16" alt=""> **Docker** | Alternative runner (`--runner docker`), no OpenShell install needed |
| **Sigstore** | Optional keyless signing of the session attestation; `autofix verify` checks it ([`ci-gate.md`](ci-gate.md)) |

---

## Coding agents

| Surface | How |
|---|---|
| <img src="assets/partners/claude.svg" height="16" alt=""> **Claude Code** | Plugin from the Claude Directory, or the MCP server |
| <img src="assets/partners/claude.svg" height="16" alt=""> **Claude Desktop** | One-click `.mcpb` bundle from the [latest release](https://github.com/trustabl/agent-network-access-probe/releases/latest) |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/partners/cursor-white.svg"><img src="assets/partners/cursor.svg" height="16" alt=""></picture> **Cursor** | Plugin from the Cursor Directory, or the MCP server |
| <img src="assets/partners/pydantic.svg" height="16" alt=""> **Pydantic AI** | A capability your agent calls, from [PyPI](https://pypi.org/project/pydantic-ai-agent-network-access-probe/) |
| <img src="assets/partners/npm.svg" height="16" alt=""> **Code execution** | [npm package](https://www.npmjs.com/package/@trustabl/code-execution-agent-network-access-probe) your agent's code calls |
| **Codex and other skill readers** | The Probe skill, via the [skills CLI](https://skills.sh/trustabl/agent-network-access-probe) |

---

## CI

| Surface | How |
|---|---|
| <img src="assets/partners/githubactions.svg" height="16" alt=""> **GitHub Actions** | [Marketplace action](https://github.com/marketplace/actions/trustabl-probe-agent-tool-network-allow-list): draft the allow list and gate the build |
| **Any other CI** | Run `autofix` in a shell step; gate on the attestation with `autofix verify` ([`ci-gate.md`](ci-gate.md)) |

Analyzer and Forge have their own pages:
[Analyzer](https://github.com/trustabl/agent-reliability-analyzer/blob/main/docs/integrations.md) ·
[Forge](https://github.com/trustabl/agent-reliability-skills/blob/main/docs/integrations.md).
