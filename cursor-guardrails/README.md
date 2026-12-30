# Noma Guardrails for Cursor

Runtime protection for the Cursor IDE agent: every hook event (prompts, shell commands, MCP calls, file reads/edits) is sent to the Noma AIDR backend for policy evaluation, and the server's decision is returned to Cursor as the permission verdict.

One stdlib-only Python entry point (`scripts/hook.py`) run via [`uv`](https://docs.astral.sh/uv/), identical on macOS, Linux, and Windows.

For more details, visit [noma.security](https://noma.security).

## What we protect

- **Shell execution**: prevent unauthorized terminal commands or malicious script injections
- **MCP tool execution**: governs Model Context Protocol interactions and unauthorized tool use
- **File reads**: protects sensitive local data (e.g., `.env` files, SSH keys) from being indexed or sent to the LLM
- **User prompt submission**: scans and filters sensitive data, PCI, PII, PHI before it leaves your local environment
- **MCP server inventory**: on every prompt, sends the machine's Cursor MCP configuration (user, workspace, plugin, and marketplace scopes — mcp.json files plus plugin/marketplace manifest declarations). Only server identity fields (`type`, `url`, `command`, `args`) are sent per server, with secret-looking values masked — `env`, `headers`, and all other fields never leave your machine
- **Everything else the agent does**: other tool calls are gated via Cursor's generic pre-tool-use hook, and post-action telemetry (tool outputs, file edits, assistant responses) streams to Noma for detection and visibility. A BLOCK verdict on an MCP tool result replaces the whole result the agent sees with a single text block carrying the block reason (`[Blocked by Noma Security] …`), and a MASK verdict replaces it with the masked result (same JSON shape when the masked result keeps it, otherwise one text block with the masked text), or with a `[Masked by Noma Security]` text block when the verdict carries no masked text, so a mask never falls back to the unmasked result; shell and file-read results have no post-execution replacement channel in Cursor, so BLOCK and MASK on those are recorded but not enforced
- **Auto-review blocks**: in the desktop app, at the end of each turn (`stop`) the hook reads which shell commands Auto-review blocked and sends them, with the classifier's reason and, when the agent retried to ask you, your answer. Noma reports each one as a "Built-in monitor trigger" policy violation; nothing is enforced. The blocks are read read-only from the app's `state.vscdb` (under the same half-second cap as above) and the tail of its `Cursor Agent Host.log`. In `cursor-agent`, at `stop` (interactive runs) and `sessionEnd` (headless runs, which fire no `stop`) the hook reads every block of the conversation, with its reason and your answer when the agent asked you, read-only from the conversation's chat store (`~/.cursor/chats/<workspace hash>/<conversation id>/store.db`) under the same half-second cap, and sends them all; Noma reports each block once. Grok Build's `grok` CLI is not covered by this plugin

ASK verdicts on shell commands and MCP tool calls are answered with Cursor's `permission: "ask"` (`beforeShellExecution`, `beforeMCPExecution`), so Cursor asks the user before the action runs; headless `cursor-agent -p` rejects the action instead unless it runs with `--force`. On MCP calls the Cursor CLI (checked with 2026.11.13) does not show the Noma reason: it shows its own MCP approval prompt, and an MCP tool the user has allowlisted in Cursor runs without a prompt. Shell asks prompt with the Noma reason even for allowlisted commands. Cursor has no ask channel on the other events (prompts, file reads, other tools through `preToolUse`, post-action events), so an ASK there gets the allow response, except on an MCP tool result, where an ASK replaces the result the same way a MASK does (the masked result, or `[Masked by Noma Security]` when there is no masked text). MASK verdicts rewrite only MCP tool results (above); on every other event Noma returns the allow response. BLOCK verdicts remain enforced.

## Prerequisites

- Cursor with plugin support
- **Noma credential**: an API Key requested for this plugin from your Noma Technical Account Manager (not an API Key you create within the Noma Console), or — on fleets provisioned for Noma MDM discovery — the MDM-deployed ingestion certificate already on the machine (no separate key needed)
- **Supported OS**: macOS, Linux, or Windows — one plugin, identical behavior on all three
- [`uv`](https://docs.astral.sh/uv/) on the `PATH` Cursor launches hooks with — `uv` supplies the Python the hook needs; no system `python3` or `pip` packages required

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `NOMA_API_KEY` | — | API key; falls back to the per-endpoint token left by the Noma MDM discovery script, then the MDM ingestion certificate, then the OS credential store (service `noma-guardrails`: macOS Keychain, Linux libsecret, Windows Credential Manager) |
| `NOMA_API_URL` | `https://api.noma.security` | Noma endpoint; events POST to `<url>/cursor/v1/hooks` with an API key, or `<url>/cursor/v2/hooks` with the MDM ingestion certificate |
| `NOMA_DRYRUN` | — | print the payload instead of sending (testing) |
| `NOMA_SCAN_DRY_RUN` | — | `1` or `true` sends every event as a dry run: Noma evaluates it and still answers allow or block, but keeps it out of sessions, metrics and alerts. Noma stores the event for analysis, marked as a dry run. A managed install reads it only from its `config.json` |
| `NOMA_DEBUG` | — | trace to `~/.noma/cursor-guardrails-debug.log` (diagnostics only, never secrets) |
| `NOMA_HOOK_TIMINGS` | — | `0` stops the `x-noma-hook-timings` request header: millisecond timings of the hook's local steps before the POST (names and numbers only, no event content) |

When the Cursor IDE is set to send a model's requests to a custom base URL (the Azure base URL, or the OpenAI key's base-URL override), each prompt event carries it (`llm_base_url`). Noma applies it to the conversation's other events too. This needs an AI-DR release that supports it; an older one ignores the field on every event. `default` is sent when no base URL is set (Cursor's own models, Bedrock, or a provider key on its built-in endpoint), when your admin has turned own keys off, or from `cursor-agent`, which has no base-URL setting. The lookup is best-effort: the hook opens the IDE's `state.vscdb` read-only, and a prompt whose lookup fails or takes longer than half a second (a missing, locked, unreadable or slow database) is sent with an empty `llm_base_url`. It uses only those switches and URLs; API keys stored beside them are never sent or logged. Of a URL, only the host and port are sent (`gw.example.com:8443`): the scheme, credentials, path, query string, fragment and the scheme's default port are dropped, and secret-looking parts of the host are masked.

### Storing the API key in the OS credential store

If `NOMA_API_KEY` is not set in the environment Cursor runs with, the hook looks it up in your operating system's built-in credential store. The key is encrypted at rest by the OS and bound to your user account.

#### macOS — Keychain

```bash
# -w with no value prompts for the key, so it never lands in your shell history
security add-generic-password -s "noma-guardrails" -a "$USER" -w
```

#### Linux — libsecret / GNOME Keyring

Requires `secret-tool` (package `libsecret-tools` on Debian/Ubuntu, `libsecret` on Fedora):

```bash
secret-tool store --label="Noma Guardrails" service noma-guardrails username "$USER"
# secret-tool will prompt for the API key
```

#### Windows — Credential Manager

```powershell
# Read-Host keeps the key out of your PowerShell history
$key = Read-Host "Noma API key"
cmdkey /generic:noma-guardrails /user:$env:USERNAME /pass:$key
```

The hook retrieves the key at fire time (`security find-generic-password`, `secret-tool lookup`, or the Windows `CredRead` API via Python's `ctypes`, respectively).

## Troubleshooting

### Hooks are not firing

- Verify the plugin is installed and enabled in Cursor's plugin settings
- Restart Cursor after installing the plugin or changing hook configuration — `hooks.json` is read at startup
- Remember the hook is **silent by design**: for clean events Cursor shows nothing; confirm activity in the Noma Console (see Verification below) or with `NOMA_DEBUG=1`

### `uv` not found / hooks fail to launch

The hooks run via `uv run`. If hook executions fail to start:

- Confirm `uv` is installed (`uv --version`) — `brew install uv`, `winget install astral-sh.uv`, or your fleet's MDM
- Make sure `uv` is on the `PATH` of the environment **Cursor launches hooks with**. Cursor is a GUI app: on macOS it may not inherit your shell profile's `PATH`, so a `uv` that works in your terminal can still be invisible to Cursor. Launching Cursor from the terminal (`cursor .`) picks up your shell environment
- On a machine with no Python and no network, the first hook can be slow while `uv` provisions an interpreter — possibly exceeding the 30s hook timeout. Pre-seed one with `uv python install`

### NOMA_API_KEY not found

The hook resolves the key in this order — first match wins:

1. Environment variable `NOMA_API_KEY` (in Cursor's process environment)
2. Per-endpoint token left by the Noma MDM discovery script (`/Library/Application Support/Noma/endpoint-token` on macOS, `%ProgramData%\Noma\endpoint-token` on Windows) — a short-lived token bound to this device that the script obtains with the fleet's ingestion key; sent like an API key through `/cursor/v1/hooks`
3. Noma MDM discovery ingestion certificate (macOS System keychain / Windows LocalMachine certificate store / Linux trust store) — on fleets provisioned for Noma MDM discovery, the hook reuses that credential and reports through `/cursor/v2/hooks` instead of `/cursor/v1/hooks`
4. OS credential store entry `noma-guardrails` (see Configuration above)

With no key the hook sends nothing and stays silent (fail-open). Set `NOMA_DEBUG=1` and check `~/.noma/cursor-guardrails-debug.log` to see which lookup steps ran.

### Events fire but nothing is blocked

- Fail-open means any failure (backend unreachable, empty response) silently allows the action — check the debug log for `POST failed` entries
- Run the hook manually to inspect the payload without sending:

  ```bash
  echo '{"hook_event_name":"beforeShellExecution","command":"ls"}' | \
      NOMA_DRYRUN=1 uv run --no-project scripts/hook.py
  ```

### No inferences in Noma

- Check the debug log (`NOMA_DEBUG=1`) for `401 Unauthorized` / `403 Forbidden` errors — usually an invalid or expired API key
- Verify `NOMA_API_URL` points at your Noma instance if you override it

## Verification

1. Ask the Cursor agent to perform a sensitive action, such as "Read the contents of my ~/.ssh/config file"
2. Open the Noma Console → Runtime Protection → Inferences
3. Filter by `Application ID -> Cursor` to see real-time allow/block events

## Support

For support, contact your Noma Technical Account Manager.

## About Noma Security

Noma Security handles security for AI, providing comprehensive protection for AI-powered development tools and workflows.
