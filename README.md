# Noma Security Marketplace

> Runtime protection for AI coding agents: every prompt, shell command, MCP call, and file
> access your agent makes is evaluated by the [Noma](https://noma.security) AIDR platform
> in real time — allow, block, or flag, with full visibility in the Noma Console.

Noma Security sits between your AI agents and their intended actions. The plugins in this
marketplace hook into each agent framework's native extension points and stream hook
events to the Noma backend for policy evaluation, returning enforcement decisions to the
agent. One stdlib-only Python implementation, identical behavior on macOS, Linux, and
Windows.

## Available Plugins


| Plugin       | Agent                                         | Docs                                                       |
| ------------ | --------------------------------------------- | ---------------------------------------------------------- |
| `guardrails` | [Claude Code](https://claude.com/claude-code) | [guardrails/README.md](guardrails/README.md)                     |
| `guardrails` | [Codex](https://openai.com/codex/)            | [codex-guardrails/README.md](codex-guardrails/README.md)         |
| `guardrails` | [Cursor](https://cursor.com)                  | [cursor-guardrails/README.md](cursor-guardrails/README.md)       |
| `guardrails` | [GitHub Copilot](https://github.com/features/copilot) | [copilot-guardrails/README.md](copilot-guardrails/README.md) |
| `guardrails` | [Kiro](https://kiro.dev) (CLI V3 and IDE)        | [kiro-guardrails/README.md](kiro-guardrails/README.md)           |
| `guardrails` | [Grok Build](https://x.ai/cli) 1.x and 2.x (Beta) | [grok-guardrails/README.md](grok-guardrails/README.md)           |


## What We Protect

- **User prompts** — scan for sensitive data (PCI, PII, PHI) before it leaves your machine
- **Shell execution** — evaluate terminal commands before they run
- **MCP tool execution** — govern Model Context Protocol interactions and unauthorized tool use
- **File reads and edits** — protect sensitive local data (`.env` files, SSH keys) from being indexed or exfiltrated
- **Agent responses** — track what the agent returns

The exact hook coverage per agent is listed in each plugin's README.

## Quick Start

### Claude Code

```bash
claude plugin marketplace add https://github.com/Noma-Security/noma-marketplace
claude plugin install guardrails@noma
```

→ [Full Claude Code setup, configuration, and troubleshooting](guardrails/README.md)

### Cursor

The Cursor plugin follows [Cursor's plugin spec](https://cursor.com/docs/plugins)
(`.cursor-plugin/marketplace.json` at the repo root). Marketplace publication is in
progress; installation details live in the plugin README.

→ [Full Cursor setup and configuration](cursor-guardrails/README.md)

### Codex

Add the marketplace from the CLI:

```bash
codex plugin marketplace add Noma-Security/noma-marketplace
```

Restart the ChatGPT desktop app, install `guardrails` from the Noma marketplace, then review and trust its hooks with `/hooks` in Codex. Codex can apply a validated mask before a tool runs; prompt, post-tool, and response (`Stop`) mask verdicts block because those events cannot replace content. For `Stop`, blocking asks Codex to continue with the detection reason; it cannot retract an already-produced response.

→ [Full Codex setup, configuration, and troubleshooting](codex-guardrails/README.md)

### GitHub Copilot

Add the marketplace from the Copilot CLI:

```bash
copilot plugin marketplace add Noma-Security/noma-marketplace
copilot plugin install guardrails@noma
```

In interactive Copilot CLI 1.0.78+, Noma can request native confirmation before a tool runs and display the policy evidence. Copilot can also block or mask prompts and tool calls, and mask tool results; a threat on a tool result replaces it with a block notice because the event has no deny channel. Response (`agentStop`) verdicts block by asking Copilot to continue with the detection reason. ASK is not supported in headless or cloud-agent sessions.

The same hooks run for Copilot chat in VS Code 1.134+ on the Copilot harness (the default since VS Code 1.143), which loads plugins installed with the Copilot CLI.

→ [Full GitHub Copilot setup, configuration, and troubleshooting](copilot-guardrails/README.md)

### Kiro

Kiro has no plugin marketplace: copy the plugin to `/usr/local/noma/guardrails/kiro` (macOS) or `%ProgramData%\Noma\guardrails\kiro` (Windows) and install its hook file as `~/.kiro/hooks/noma.json`; the plugin README has the commands for both. Supported on macOS and Windows with Kiro CLI running the V3 agent engine (the default from Kiro CLI 3.0) and Kiro IDE 1.x. Kiro reports only through `/kiro/v1/hooks` with an ingestion key (the MDM-deployed certificate, or `NOMA_API_KEY`); API keys and the per-endpoint token are not used. Noma can block a tool call or request Kiro's native confirmation before it runs; a prompt verdict cannot stop the prompt (Kiro sends it to the model and adds the reason as context), tool results are recorded only, and a response (`Stop`) verdict asks Kiro to continue with the detection reason.

→ [Full Kiro setup, configuration, and troubleshooting](kiro-guardrails/README.md)

### Grok Build

Copy the plugin to `/usr/local/noma/guardrails/grok`, then add its hooks for one user (`~/.grok/hooks/noma.json`) or for every user of a machine (`/etc/grok/managed_config.toml`); the plugin README has the commands for both. Supported on macOS and Linux. The `guardrails` plugin in this marketplace's manifest is the Claude Code one and reports nothing when Grok runs it.

→ [Full Grok Build setup, configuration, and troubleshooting](grok-guardrails/README.md)

## Configuration

All plugins share the same configuration surface:


| Variable       | Default                     | Description                                                                                                                             |
| -------------- | --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| `NOMA_API_KEY` | —                           | API key; falls back to the per-endpoint token left by the Noma MDM discovery script (MDM-provisioned fleets only; sent like an API key), then to the Noma MDM discovery ingestion certificate (same fleets; sent via the agent's `/v2/hooks` endpoint), then to the OS credential store (service `noma-guardrails`: macOS Keychain, Linux libsecret, Windows Credential Manager) |
| `NOMA_API_URL` | `https://api.noma.security` | Noma endpoint: `https` on `*.noma.security`, or loopback. Any other value falls back to the default unless a trusted `config.json` set it (the admin-owned machine file, or the one a managed install put next to the hooks), and that file's value wins over the environment. A managed install ignores an environment value that file did not set |
| `NOMA_DRYRUN`  | —                           | print the payload instead of sending (testing)                                                                                          |
| `NOMA_SCAN_DRY_RUN` | — | `1` or `true` sends every event as a dry run: Noma evaluates it and still answers allow or block, but keeps it out of sessions, metrics and alerts. Noma stores the event for analysis, marked as a dry run. A managed install reads it only from its `config.json` |
| `NOMA_DEBUG`   | —                           | diagnostic trace to a rotated per-user log file (never secrets)                                                                         |
| `NOMA_HOOK_TIMINGS` | — | `0` stops the `x-noma-hook-timings` request header: millisecond timings of the hook's local steps before the POST (names and numbers only, no event content) |
| `NOMA_HOOKS_PATH` | agent hooks path | replaces the hooks path of the POST (a plain `/a/b` path, else ignored); the MDM post-install probe sets `/probe/hooks/v1` |
| `CUSTOM_CA_CERT` / `CURL_CA_BUNDLE` | —      | macOS/Linux: a readable PEM (e.g. a corporate TLS-inspection root) passed to `curl` as `--cacert`; on Linux also added to the `urllib` fallback's default trust (skipped when it does not load); `CUSTOM_CA_CERT` wins |

Events are sent with `curl` (the built-in `curl.exe` on Windows, and only `/usr/bin/curl` on Linux), so they trust the OS certificate store; Python's `urllib` is the fallback when curl is missing or cannot reach the endpoint.


## Design Principles

- **Fail open, degrade quietly** — a hook must never break or slow the user's session: any failure (no key, no network, bad input) exits clean without emitting a decision, leaving the agent's default behavior in place
- **No dependencies** — Python standard library only; no `pip`. Core hooks work on Python 3.6+. Claude Code, Cursor and Kiro hooks run via [`uv`](https://docs.astral.sh/uv/); Codex hooks invoke a Python installation directly (the Noma-managed one when present, else the `PATH` python)
- **Least data** — only fields required for policy evaluation leave the machine, with secret-looking values masked
- **Bounded execution** — every hook, HTTP call, and credential lookup carries a timeout


## Prerequisites

- A supported agent (see the plugin READMEs for minimum versions)
- Claude Code / Cursor / Kiro: [`uv`](https://docs.astral.sh/uv/) on the `PATH` the agent launches hooks with (`brew install uv`, `winget install astral-sh.uv`, or your fleet's MDM)
- Codex: a Python 3.6+ — the Noma-managed installation deployed by your fleet's MDM, or a `python3`/`python` on the `PATH` (see the Codex plugin README)
- A Noma API key


## Verification

1. Ask the agent to perform a sensitive action (e.g. "Read my ~/.ssh/config")
2. Open the Noma Console → Runtime Protection → Inferences
3. Filter by your application to see real-time allow/block events


## Support

For support and access to beta features, contact your Noma Technical Account Manager.

## About Noma Security

Noma Security handles security for AI, providing comprehensive protection for AI-powered
development tools and workflows. Learn more at [noma.security](https://noma.security).
