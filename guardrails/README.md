# Noma Security - Claude Code Hooks Plugin

**Runtime Protection for Claude Code Agents**

Noma Security provides active runtime protection for Claude Code by sitting between your AI agents and their intended actions. This plugin enables you to evaluate, mask, or block high-risk activities in real-time.

For more details, visit [noma.security](https://noma.security).

## What We Protect

With coding-agent hooks enabled, Noma acts as a security gatekeeper for the following high-risk agent actions:

- **Shell execution**: Prevent unauthorized terminal commands or malicious script injections
- **MCP tool execution**: Governs Model Context Protocol interactions and unauthorized tool use
- **Claude Code MCP server inventory** (all platforms): On every prompt, sends the MCP server configuration files. Only server identity fields (`type`, `url`, `command`, `args`) are sent per server, with secret-looking values masked — `env`, `headers`, and all other fields never leave your machine. The hook is built with dependency-free Python (standard library only) and runs via `uv`, so it behaves identically on macOS, Linux, and Windows
- **Claude desktop app connectors** (macOS): In a Code-tab session of the Claude desktop app, also sends the name and URL (without its query string or credentials) of each claude.ai connector attached to the session, read from the app's session file. Nothing else from that file leaves your machine.
- **File reads**: Protects sensitive local data (e.g., `.env` files, SSH keys) from being indexed or sent to the LLM
- **User prompt submission**: Scans and filters sensitive data, PCI, PII, PHI before it leaves your local environment
- **Files mentioned in a prompt**: when a prompt attaches text files with `@path` (also `@"path with spaces"` and `@path#L10-20`), `UserPromptSubmit` sends their text (`mentioned_files`), because Claude Code gives it to the model without a file-read event. The hook reads the same files Claude Code attaches: up to 256 KiB each, only the named lines of a line range, only the first 2,000 lines of a text above about 100,000 characters (none when those lines are above it too), at most 20 files and 1 MiB per prompt, from its first 500 mentions. What Claude Code leaves out the model reads with `Read` calls, which are scanned as file reads. Images, PDFs and binary files are not sent, and neither is a file under a `Read` deny rule of Claude Code's settings files, which Claude Code does not attach either (when a user or managed settings file cannot be read, no mentioned file is sent)
- **Images attached to a prompt**: when a prompt carries pasted or dropped images, `UserPromptSubmit` sends their bytes (`attachments[].data`, base64), because Claude Code gives the images to the model and reports only their file names. Every image is sent (PNG, JPEG, GIF, WebP); Noma reads them only where image scanning is enabled for the tenant
- **Slash commands and instruction files**: Records each typed slash command as it expands, and the contents of every instruction file Claude Code loads into context (`CLAUDE.md`, `.claude/rules/*.md`, and files they `@`-import), sending the file content to Noma (when Claude Code does not include the content, the hook reads the first 256 KiB of the file itself). These are recorded for analysis only: they are not scanned, never blocked, and do not appear on the session page
- **Agent model**: `SessionStart` sends the session's model and `PostModelSwitch` the new one (`to_model`); Noma tags the session's other events with it. Every subagent event carries the subagent's own model, read from Claude Code's `subagents/agent-<id>.meta.json` (v2.1.330+), else from the end of its transcript (only the `model` key); nothing is stored on the machine. `SessionStart` and `PostModelSwitch` run in the background, so a slow Noma never holds up a session start or a model switch
- **Model base URL**: When Claude Code is configured with a custom base URL, every event carries it (`llm_base_url`): the `ANTHROPIC_*_BASE_URL` environment variable of the provider the `CLAUDE_CODE_USE_*` flags select. When no base URL is set, or it is Anthropic's own host (`api.anthropic.com`), `default` is sent; when one is set but cannot be read safely, an empty `llm_base_url`. Otherwise only the host and port are sent (`gw.example.com:8443`): the scheme, credentials, path, query string, fragment and the scheme's default port are dropped, and secret-looking parts of the host are masked
- **Git remote**: every `UserPromptSubmit` and `CwdChanged` (the new directory) send the URL of the repository's `origin` remote, else its first remote (`git_remote_url`), read from the repository's `.git/config` without running git; a linked worktree reads its main checkout's. The hook removes any credentials, query and fragment before sending; Noma stores the URL on the session and on the session's events from then on.

### ASK Confirmation

In interactive Claude Code sessions, an ASK policy on `PreToolUse` displays Noma's violation evidence in Claude Code's native confirmation prompt. The plugin does not provide a confirmation UI for plain non-interactive `claude -p` sessions. Claude Code owns the exact approve/reject UI; Noma does not record the selected response. ASK on other hook events remains observational because those events cannot pause a tool before execution.

### Masking

A MASK policy on `PreToolUse` replaces the tool input with Noma's anonymized version and auto-approves the call, so the tool runs with the sensitive values redacted. On `PostToolUse` it replaces the tool result Claude sees; the tool has already run, so only the model context is redacted. Masking is fail-open: a rewrite that cannot be applied safely (structure or type changes, an emptied shell command, or an unsupported Claude Code version) leaves the original content untouched while the detection is still recorded. MASK on `UserPromptSubmit` and `Stop` is observational because those events cannot replace content.

A BLOCK policy on `PostToolUse` also replaces the string values of the tool result Claude sees with `[Blocked by Noma Security]` (preserving the result structure and the schema literals Claude Code validates) alongside the block reason, since the tool has already run; a result with nothing to replace gets the bare block. Like masking, the rewrite requires Claude Code v2.1.121+; older versions still receive the block reason but keep the original result.

## Prerequisites

- **Claude Code v2.1.251+**: the hooks register `PostModelSwitch`, added in v2.1.251, and use the exec-form `args` field added in v2.1.139. ASK is best-effort before v2.1.211; reliable ASK prompting in auto mode requires v2.1.211+. `PostToolUse` masking and block result replacement require v2.1.121+ (`updatedToolOutput`); older versions ignore the rewrite
- **Noma API Key**: Request an API Key for this plugin from your Noma Technical Account manager (Note: This is not an API Key that you create within the Noma Console)
- **Supported OS**: macOS, Linux, or Windows — one plugin, identical behavior on all three
- **[`uv`](https://docs.astral.sh/uv/)**: the hooks run via `uv` (Astral's Python runner), which supplies the Python the hook needs — no system `python3` or `pip` packages required. `uv` must be on the `PATH` of the environment that launches the hooks

## Installation

### Step 1: Add the Noma Marketplace

Add the Noma marketplace to your Claude Code instance:

```bash
claude plugin marketplace add https://github.com/Noma-Security/noma-marketplace
```

### Step 2: Install the Guardrails Plugin

One cross-platform plugin covers macOS, Linux, and Windows:

```bash
claude plugin install guardrails@noma
```

The hooks run a single Python entry point (`scripts/hook.py`) via `uv`, so the runtime and credential handling are identical on every OS.

## Configuration

To connect the plugin to your Noma instance, configure `NOMA_API_KEY`. Claude Code reads it from its settings-based environment injection or the OS credential-store entry described below.

### Option A: Managed Settings (Recommended for Teams)

If your organization manages Claude Code usage via a centralized `settings.json`, your administrator can push these configurations directly:

1. Navigate to your organization's Claude management console
2. In the Managed settings section, update the `settings.json` to include the Noma environment variables **and the settings required for the plugin installation** — the Noma marketplace and the enabled plugin — so the plugin is installed and enabled for every user automatically:

```json
{
  "env": {
    "NOMA_API_KEY": "your-secret-api-key"
  },
  "extraKnownMarketplaces": {
    "noma": {
      "source": {
        "source": "github",
        "repo": "Noma-Security/noma-marketplace"
      }
    }
  },
  "enabledPlugins": {
    "guardrails@noma": true
  }
}
```

With these settings pushed, users skip the manual `claude plugin marketplace add` / `claude plugin install` steps above.

On macOS and Linux, the `env` block is optional: if the API key is provisioned in the OS credential store instead (see Option C — e.g. seeded by your MDM at deploy time), the managed settings only need `extraKnownMarketplaces` and `enabledPlugins`. On Windows the credential store is not supported at the moment, so the key must be delivered via the `env` block.

### Option B: Local Environment

For individual setups, instead of exporting variables in your shell profile, Claude Code reads configurations from a local JSON file. This mirrors the structure used in the Managed Settings method.

To configure your local environment, add your Noma credentials to the following path: ~/.claude/settings.json
Claude Code injects everything under the `env` key into the hook's environment. Example settings.json structure:

```json
{
  "env": {
    "NOMA_API_KEY": "your-secret-api-key"
  }
}
```

### Option C: Operating System Credential Store (macOS & Linux, Most Secure Local)

If `NOMA_API_KEY` is not set via env var or `settings.json`, the hook scripts will look it up from the OS credential store: the Keychain on macOS, or libsecret / GNOME Keyring (`secret-tool`) on Linux. The key is encrypted at rest by the OS and bound to your user account. This option is not supported on Windows — use Option A or B there.

Store the key once:

```bash
# macOS — -w with no value prompts for the key, so it never lands in your shell history
security add-generic-password -s "noma-guardrails" -a "$USER" -w

# Linux — secret-tool prompts for the key (requires libsecret / GNOME Keyring)
secret-tool store --label="Noma guardrails" service noma-guardrails username "$USER"
```

The `guardrails` plugin retrieves it via `security find-generic-password` (macOS) or `secret-tool lookup` (Linux) at hook fire time.

## Activation

### Initialize and Approve Hooks

Once the plugin and settings are in place, authorize the managed settings within Claude Code:

1. **Launch Claude Code**: Start a new session
2. **Approve Managed Settings**: You'll see a prompt regarding "Managed settings require approval." This is a security feature to ensure you trust the configured API endpoints
3. **Select 1.** Yes, I trust these settings to proceed

If you installed the plugin during an active session, refresh the state:

```bash
/reload-plugins
```

## Verification

To confirm that Noma is actively protecting your session:

1. **Test an action**: Ask Claude Code to perform a sensitive task, such as "Read the contents of my ~/.ssh/config file"
2. **Check Noma Console**: Navigate to Runtime Protection → Sessions in the Noma Console
3. Filter by `Application ID -> Claude-Code` to see real-time allow/block events

Look for Debug mode indicators and status bar labels to confirm protection is active.

## Troubleshooting

### Hooks are not firing

- **Check Plugin Status**: Run `claude plugin list` to ensure `guardrails@noma` is listed and active
- **Restart or Reload**: Always run `/reload-plugins` after making changes to your plugin configuration. Restart Claude after every environment variable change
- **Note**: Changes in the team panel may take a few minutes to be applied

### `uv` not found / hooks fail to launch

The hooks run via `uv run`. If hook events error with something like `uv: command not found`:

- Confirm `uv` is installed and on the `PATH` of the environment Claude Code launches hooks in (`uv --version`). Install it with `brew install uv` (macOS), `winget install astral-sh.uv` (Windows), `curl -LsSf https://astral.sh/uv/install.sh | sh` (Linux), or your MDM
- On a machine with no Python and no network, the first hook can be slow while `uv` provisions a Python — possibly exceeding the hook timeout. Pre-seed one with `uv python install` (your fleet's MDM can do this at deploy time)

### NOMA_API_KEY not found

The hook scripts look up the key in this order — first match wins:

1. Environment variable `NOMA_API_KEY`
2. `~/.claude/settings.json` (`env.NOMA_API_KEY`)
3. Per-endpoint token left by the Noma MDM discovery script (`/Library/Application Support/Noma/endpoint-token` on macOS, `%ProgramData%\Noma\endpoint-token` on Windows) — a short-lived token bound to this device that the script obtains with the fleet's ingestion key; sent like an API key through `/claude/v1/hooks`
4. Noma MDM discovery ingestion certificate (macOS System keychain / Windows LocalMachine certificate store / Linux trust store) — on fleets provisioned for Noma MDM discovery, the hook reuses that credential and reports through `/claude/v2/hooks` instead of `/claude/v1/hooks`
5. OS credential store (macOS Keychain / Linux libsecret): entry with service `noma-guardrails`

If none are configured, the hook silently sends nothing — by design it never interrupts your Claude Code session. Configure a key using one of the methods in the [Configuration](#configuration) section above. To confirm key resolution, set `NOMA_DEBUG=1` and check `~/.noma/claude-code-guardrails-debug.log`.

### Managed settings are not appearing

- **Verify JSON Schema**: Ensure your `settings.json` follows the correct Claude Code schema. Invalid syntax will cause the CLI to ignore managed settings
- **Auth Check**: Ensure you are logged into the correct Claude organization using `claude auth status`

### No inferences in Noma

- **API Key Validation**: Check the Claude Code debug logs (found at the path shown during startup) for any `401 Unauthorized` or `403 Forbidden` errors related to Noma

### Grok Build sessions are missing

Grok Build runs Claude Code plugins' hooks, but this plugin sends nothing when Grok runs it, so a Grok session is
never reported as Claude Code. Grok Build sessions are reported by the Grok Build hooks (`grok-guardrails`).

## Beta Status

> **Note**: Claude Code Hooks is currently in **Beta** status. Beta status means Noma is actively researching, iterating, and developing this feature. Based on feedback, market innovation, and technical and commercial viability, Noma may decide to suspend further work on this feature. To gain early access to a beta feature initiative, contact your Noma Technical Account Manager.

## Support

For support and access to beta features, contact your Noma Technical Account Manager.

## About Noma Security

Noma Security handles security for AI, providing comprehensive protection for AI-powered development tools and workflows.
