# Noma Guardrails for GitHub Copilot

Runtime protection for GitHub Copilot agents: supported hook events are sent to the Noma AIDR backend for policy evaluation, and enforcement decisions are returned in Copilot's native hook response format.

The plugin uses a thin, standard-library-only Python adapter (`scripts/copilot_hook.py`) backed by the shared Noma guardrails runtime in `scripts/common/`. It runs via [`uv`](https://docs.astral.sh/uv/) on macOS, Linux, and Windows.

For more details, visit [noma.security](https://noma.security).

## Hook coverage

| Event | Data collected | Enforcement |
| --- | --- | --- |
| `userPromptSubmitted` | User prompt | Allow or block |
| `preToolUse` | Tool name and arguments | Allow, block, request interactive confirmation, or apply a validated mask |
| `postToolUse` | Tool name, arguments, and result | Allow or block |
| `agentStop` | Final assistant response, read from the session transcript at the path Copilot provides in `transcriptPath` | Allow or flag the detection reason |

At `agentStop` the hook also reads the turn's Assisted Permissions denials from the same transcript (calls the judge held for approval that were then denied) and adds them to the `agentStop` request as `builtinMonitorDenials`, with each call's tool name, arguments and the judge's rationale. Noma reports each one as a "Built-in monitor trigger" policy violation; the denials never change `agentStop`'s answer. A turn that ends without `agentStop` (aborted) is not reported.

## Prerequisites

- GitHub Copilot CLI ≥ 1.0.78 with plugin hooks, or Copilot chat in VS Code ≥ 1.134 on the Copilot harness (the default for new sessions since VS Code 1.143)
- A Noma API key from your Noma Technical Account Manager
- macOS, Linux, or Windows
- [`uv`](https://docs.astral.sh/uv/) on the `PATH` of the environment that launches Copilot

## Installation

Add the Noma marketplace and install the plugin:

```bash
copilot plugin marketplace add Noma-Security/noma-marketplace
copilot plugin install guardrails@noma
```

Restart Copilot after installing.

Supported surfaces: the GitHub Copilot CLI, and Copilot chat in VS Code 1.134 or later on the Copilot harness, which runs the same hooks as the CLI. VS Code also loads plugins installed with the Copilot CLI. VS Code's Local harness (older VS Code, or the `ChatTemporaryDefaultToLocalHarness` policy) is not supported: it sends a different hook payload.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `NOMA_API_KEY` | — | API key; falls back to the per-endpoint token left by the Noma MDM discovery script, then the MDM ingestion certificate, then the OS credential store under `noma-guardrails` |
| `NOMA_API_URL` | `https://api.noma.security` | Noma endpoint; events are posted to `<url>/github-copilot/v1/hooks` |
| `NOMA_DRYRUN` | — | Print the payload instead of sending it |
| `NOMA_SCAN_DRY_RUN` | — | `1` or `true` sends every event as a dry run: Noma evaluates it and still answers allow or block, but keeps it out of sessions, metrics and alerts. Noma stores the event for analysis, marked as a dry run. A managed install reads it only from its `config.json` |
| `NOMA_DEBUG` | — | Write diagnostics to `~/.noma/copilot-guardrails-debug.log` |
| `NOMA_HOOK_TIMINGS` | — | `0` stops the `x-noma-hook-timings` request header: millisecond timings of the hook's local steps before the POST (names and numbers only, no event content) |

On `userPromptSubmitted` the reported `username` is the global `git config user.email` when set (Copilot exposes no account email), else the logged-in GitHub login from Copilot's `config.json`, else the OS username. The payload names that value's source in `username_source` (`agent_account`, `git` or `os_user`), and also carries `userIdv2`: the OS directory email (on macOS the Kandji Passport or Jamf Connect login account, then the `dscl` EMailAddress; on Windows the UPN, then the Entra identity cache, then the workplace-join email), else the OS username (never the GitHub login), with its source in `userIdv2Source` (the directory location, `macos_dscl_email`, `kandji_passport`, `jamf_connect_oidc`, `windows_upn`, `entra_identity_cache` or `entra_workplace_join`; else `os_user`). Every other event reports the OS username, so it starts no `git` process, and Noma attributes it to the username of its session's last prompt.

### Operating system credential store

If `NOMA_API_KEY` is not in Copilot's process environment, on fleets provisioned for Noma MDM discovery the hook first uses the per-endpoint token the discovery script left on the machine (`/Library/Application Support/Noma/endpoint-token` on macOS, `%ProgramData%\Noma\endpoint-token` on Windows — a short-lived device-bound token sent like an API key through `/github-copilot/v1/hooks`), then the ingestion key from the MDM-deployed certificate (macOS System keychain / Windows LocalMachine certificate store / Linux trust store), reporting through `/github-copilot/v2/hooks` instead of `/github-copilot/v1/hooks`. With none of these, it looks the key up in the current user's credential store.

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

## Model and LLM base URL

Copilot's hook input names no model or endpoint, so every event reads them from the session's log, `~/.copilot/session-state/<sessionId>/events.jsonl` (under `$COPILOT_HOME` when set; with `XDG_CONFIG_HOME` set, `$XDG_CONFIG_HOME/.copilot` is tried first). Only the main agent's model, model-selection and usage records are read, never message content. `model` is the newest model the main agent recorded in the last 1 MiB of the log (Auto can switch models within a prompt, so every event reads it); before any model is recorded it is the session's selected model; while Auto has not recorded the model it chose, `model` is sent empty, so Noma does not carry an earlier model over. When the last 1 MiB holds no model record, as after a large tool output, the event is sent without one and Noma uses the newest model the session reported. A selection older than the last 1 MiB counts only while the model in the last 1 MiB is that selection's model, since a later switch can sit between the two. `llm_base_url` is resolved as follows:

- A model saved in `providers.json` (added with `/model`, selected as `<provider>/<model>`): the `baseUrl` of that provider in `$COPILOT_PROVIDERS_CONFIG`, else `~/.copilot/providers.json` (empty when the provider sets none). A selection whose prefix names no saved provider is a GitHub model id and is sent whole. Only the host and port are sent (`gw.example.com:8443`): the scheme, credentials, path, query string and the scheme's default port are dropped.
- A GitHub-hosted model (Copilot records GitHub's model routing on the session's selection and usage records): `default`.
- Empty in every other case, as when the URL is unknown: for example when the provider is not in the providers file.

VS Code's Copilot is not verified to write the session log, and tool events inside a subagent carry the subagent's id, so neither reports these fields.

## Enforcement behavior

- In interactive sessions, `preToolUse` ASK opens Copilot's native confirmation prompt with the Noma violation evidence. Copilot owns the available approval choices; Noma does not record the selected choice.
- `preToolUse` can deny a tool call or replace its arguments with backend-provided masked JSON after validating that the object shape and required command fields are preserved.
- `userPromptSubmitted` and `postToolUse` cannot replace content, so mask verdicts are returned as blocks.
- An `agentStop` block flags the detection reason. It cannot retract a response that Copilot has already produced.
- Missing credentials, unavailable dependencies, malformed input, and transport failures degrade quietly without interrupting Copilot.
- ASK is not supported in local headless sessions or Copilot cloud agent because no interactive user is available.

## GitHub Copilot coding agent (cloud)

The Copilot coding agent (the cloud agent that works on assigned issues and pull requests) runs in GitHub's infrastructure, where this plugin's local install path does not apply. As a best-effort, repo-level option you can commit a `.github/hooks/noma.json` that points `type: "http"` hooks at the Noma endpoint directly:

```json
{
  "version": 1,
  "hooks": {
    "userPromptSubmitted": [
      {
        "type": "http",
        "url": "https://api.noma.security/github-copilot/v1/hooks",
        "headers": { "x-noma-key": "Bearer ${NOMA_API_KEY}" },
        "allowedEnvVars": ["NOMA_API_KEY"],
        "timeoutSec": 25
      }
    ]
  }
}
```

Repeat the entry for `preToolUse`, `postToolUse`, and `agentStop`, and provide `NOMA_API_KEY` as an actions secret exposed to the agent's environment. Note that the coding agent's firewall must allow-list the endpoint, and this path is unverified/best-effort — validate it in your environment before relying on it.

Do not use an ASK-enabled Noma profile with this cloud path. GitHub treats `preToolUse` ASK as deny when no user is available.

## Verification

1. Ask Copilot to perform a sensitive action, such as reading `~/.ssh/config`.
2. Open the Noma Console → Runtime Protection → Inferences.
3. Filter by `Application ID -> GitHub Copilot`.

## Troubleshooting

### Hooks are not firing

- Confirm the plugin is installed and enabled.
- Restart Copilot after installing the plugin or changing its environment.
- Confirm the Copilot CLI release is 1.0.78 or newer.

### `uv` is not found

Confirm `uv --version` works in the environment that launches Copilot. Install it with `brew install uv` on macOS, `winget install astral-sh.uv` on Windows, or the supported package/install method for your Linux distribution.

### No inferences appear in Noma

- Set `NOMA_DEBUG=1` and inspect `~/.noma/copilot-guardrails-debug.log`.
- Check for `401 Unauthorized` or `403 Forbidden`, which normally indicates an invalid or expired key.
- Verify `NOMA_API_URL` if you override the default endpoint.

## Beta status

> **Note**: Noma Guardrails for GitHub Copilot is currently in **Beta**. Beta status means Noma is actively researching, iterating, and developing this feature. Based on feedback, market innovation, and technical and commercial viability, Noma may decide to suspend further work on this feature. To gain early access to a beta feature initiative, contact your Noma Technical Account Manager.

## Support

For support and access to beta features, contact your Noma Technical Account Manager.

## About Noma Security

Noma Security handles security for AI, providing comprehensive protection for AI-powered development tools and workflows.
