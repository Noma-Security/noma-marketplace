# Noma Guardrails for Codex

Runtime protection for Codex agents: supported hook events are sent to the Noma AIDR backend for policy evaluation, and enforcement decisions are returned in Codex's native hook response format.

The plugin uses a thin, standard-library-only Python adapter (`scripts/codex_hook.py`) backed by the shared Noma guardrails runtime in `scripts/common/`. It runs on macOS, Linux, and Windows with the Noma-managed Python installation when present (deployed by the Noma fleet MDM script), falling back to the `python3`/`python` on the environment's `PATH`.

For more details, visit [noma.security](https://noma.security).

## Hook coverage

| Event | Data collected | Enforcement |
| --- | --- | --- |
| `UserPromptSubmit` | User prompt and the MCP server inventory | Allow or block |
| `PreToolUse` | Tool name and input | Allow, block, or apply a validated mask |
| `PostToolUse` | Tool name, input, and response | Allow or block |
| `Stop` | Final assistant response | Allow or request that Codex continue with the detection reason |

## Prerequisites

- A current Codex CLI or ChatGPT desktop release with plugin hooks
- A Noma credential: an API key from your Noma Technical Account Manager, or — on fleets provisioned for Noma MDM discovery — the MDM-deployed ingestion certificate already on the machine (no separate key needed)
- macOS, Linux, or Windows
- Python 3.6+ — either the Noma-managed installation (`/usr/local/noma/python` or `~/.noma/python` on macOS/Linux, `C:\Program Files\Noma\python` or `C:\ProgramData\Noma\python` on Windows; deployed by the Noma fleet MDM script) or a `python3`/`python` on the `PATH` of the environment that launches Codex
- Python 3.11+ for MCP inventory and the configured LLM base URL; prompt, tool, and response guardrails continue to work on Python 3.6–3.10

## Installation

Add the Noma marketplace:

```bash
codex plugin marketplace add Noma-Security/noma-marketplace
```

Restart the ChatGPT desktop app, install `guardrails` from the Noma marketplace, then review and trust its hooks with `/hooks` in Codex.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `NOMA_API_KEY` | — | API key; falls back to the per-endpoint token left by the Noma MDM discovery script, then the MDM ingestion certificate, then the OS credential store under `noma-guardrails` |
| `NOMA_API_URL` | `https://api.noma.security` | Noma endpoint; events are posted to `<url>/codex/v1/hooks` with an API key, or `<url>/codex/v2/hooks` with the MDM ingestion certificate |
| `NOMA_DRYRUN` | — | Print the payload instead of sending it |
| `NOMA_SCAN_DRY_RUN` | — | `1` or `true` sends every event as a dry run: Noma evaluates it and still answers allow or block, but keeps it out of sessions, metrics and alerts. Noma stores the event for analysis, marked as a dry run. A managed install reads it only from its `config.json` |
| `NOMA_DEBUG` | — | Write diagnostics to `~/.noma/codex-guardrails-debug.log` |
| `NOMA_HOOK_TIMINGS` | — | `0` stops the `x-noma-hook-timings` request header: millisecond timings of the hook's local steps before the POST (names and numbers only, no event content) |

On `UserPromptSubmit` the reported `username` is the signed-in ChatGPT account email, read from `$CODEX_HOME/auth.json` or, when `cli_auth_credentials_store` is `keyring`/`auto` in the user or system `config.toml`, from the OS credential store entry Codex writes (Linux only; on macOS and Windows keyring mode falls through to the next source). Without a ChatGPT login it falls back to the global `git config user.email`, then to the OS username. The payload names that value's source in `username_source` (`agent_account`, `git` or `os_user`), and also carries `userIdv2`: the OS directory email (on macOS the Kandji Passport or Jamf Connect login account, then the `dscl` EMailAddress; on Windows the UPN, then the Entra identity cache, then the workplace-join email), else the ChatGPT account email, else the OS username, with its source in `userIdv2Source` (the directory location, `macos_dscl_email`, `kandji_passport`, `jamf_connect_oidc`, `windows_upn`, `entra_identity_cache` or `entra_workplace_join`; else `agent_account` or `os_user`). Every other event reports the OS username, which reads no file and starts no process, and Noma attributes it to the username of its session's last prompt.

When Codex is configured with a custom base URL for its model requests, each prompt event carries it (`llm_base_url`), and Noma applies it to the session's other events: `openai_base_url`, or the `base_url` of the session's model provider (`CODEX_OSS_BASE_URL` for a local `--oss` provider), read from the session's rollout and the system, user and managed `config.toml` layers plus `requirements.toml` (on Windows the machine-wide files are `%ProgramData%\OpenAI\Codex\config.toml` and, by default, `requirements.toml` in the same folder; the `RequirementsPath` value under `HKLM\SOFTWARE\Policies\OpenAI\Codex` can point to another requirements file). When no base URL is set and Codex calls its provider's built-in endpoint, `default` is sent. An empty `llm_base_url` is sent when that cannot be told: a config file exists but cannot be read or parsed (always the case on Python 3.6–3.10), or the session's provider is defined nowhere the hook reads. A base URL set only through `--profile`, a `-c` override or the macOS MDM configuration payload is not reported. Otherwise only the host and port are sent (`gw.example.com:8443`): the scheme, credentials, path, query string, fragment and the scheme's default port are dropped, and secret-looking parts of the host are masked.

### Operating system credential store

If `NOMA_API_KEY` is not in Codex's process environment, on fleets provisioned for Noma MDM discovery the hook first uses the per-endpoint token the discovery script left on the machine (`/Library/Application Support/Noma/endpoint-token` on macOS, `%ProgramData%\Noma\endpoint-token` on Windows — a short-lived device-bound token sent like an API key through `/codex/v1/hooks`), then the ingestion key from the MDM-deployed certificate (macOS System keychain / Windows LocalMachine certificate store / Linux trust store), reporting through `/codex/v2/hooks` instead of `/codex/v1/hooks`. With none of these, it looks the key up in the current user's credential store.

#### macOS

```bash
security add-generic-password -s "noma-guardrails" -a "$USER" -w
```

#### Linux

Requires `secret-tool` from libsecret:

```bash
secret-tool store --label="Noma guardrails" service noma-guardrails username "$USER"
```

#### Windows

```powershell
$key = Read-Host "Noma API key"
cmdkey /generic:noma-guardrails /user:$env:USERNAME /pass:$key
```

## Enforcement behavior

- `PreToolUse` can deny a tool call or replace its input with backend-provided masked JSON after validating that the object shape and required command fields are preserved.
- `UserPromptSubmit` and `PostToolUse` cannot replace content, so mask verdicts are returned as blocks.
- A `Stop` block asks Codex to continue with the detection reason. It cannot retract a response that Codex has already produced.
- ASK verdicts are non-blocking because Codex does not support hook ASK. Noma returns no decision, so Codex's normal permission handling remains active; no confirmation or answer is recorded.
- Missing credentials, unavailable dependencies, malformed input, and transport failures degrade quietly without interrupting Codex.

## Verification

1. Ask Codex to perform a sensitive action, such as reading `~/.ssh/config`.
2. Open the Noma Console → Runtime Protection → Inferences.
3. Filter by `Application ID -> Codex`.

## Troubleshooting

### Hooks are not firing

- Confirm the plugin is installed and enabled.
- Review and trust the current hook definition with `/hooks`.
- Restart Codex after installing the plugin or changing its environment.

### Python is not found

The hook silently does nothing when no usable Python exists. Confirm one of the Noma-managed installations listed under Prerequisites is present (ask your fleet admin to run the Noma MDM deploy script), or that `python3 --version` (or `python --version` on Windows) works in the environment that launches Codex.

### No inferences appear in Noma

- Set `NOMA_DEBUG=1` and inspect `~/.noma/codex-guardrails-debug.log`.
- Check for `401 Unauthorized` or `403 Forbidden`, which normally indicates an invalid or expired key.
- Verify `NOMA_API_URL` if you override the default endpoint.

## Beta status

> **Note**: Noma Guardrails for Codex is currently in **Beta**. Beta status means Noma is actively researching, iterating, and developing this feature. Based on feedback, market innovation, and technical and commercial viability, Noma may decide to suspend further work on this feature. To gain early access to a beta feature initiative, contact your Noma Technical Account Manager.

## Support

For support and access to beta features, contact your Noma Technical Account Manager.

## About Noma Security

Noma Security handles security for AI, providing comprehensive protection for AI-powered development tools and workflows.
