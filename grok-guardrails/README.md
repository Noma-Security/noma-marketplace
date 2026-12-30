# Noma Guardrails for Grok Build

Reports Grok Build sessions to Noma AIDR: your prompts, Grok's tool calls and their results, and its answers, each
evaluated against your runtime policies, which can block a prompt, deny or mask a tool call, or hide a tool result
from the model. Also reports Grok's own auto-review stops as "Built-in monitor trigger" violations.

In auto mode, Grok's reviewer checks risky tool calls before they run. When it will not approve a call on its own,
Grok asks you with a permission card. The plugin's hook runs when that card appears, finds the tool call Grok is
holding in Grok's own session record, and sends it to Noma. It never answers the card.

The plugin is a thin, standard-library-only Python script (`scripts/grok_hook.py`) on the shared Noma guardrails
runtime in `scripts/common/`, run by the system Python.

For more details, visit [noma.security](https://noma.security).

## Hook coverage

| Event | Data collected | Enforcement |
| --- | --- | --- |
| `UserPromptSubmit` | The prompt, and the git remote URL of the session's folder | Block the prompt |
| `PreToolUse` | Tool name and input | Deny, ask you to approve, or mask the input |
| `PostToolUse` | Tool name, input and result | Block or mask: Grok gives the model `[Blocked by Noma Security]` or the masked text in place of the result |
| `Stop`, at a turn's end | Grok's last answer | Block: Grok keeps working with the reason |
| `Notification` (`permission_prompt`), in auto mode only | The tool call Grok holds for approval: its tool name, input and call id, from Grok's session record | Record only |

Every event carries the session id, the working directory, the host name and the OS user. Grok's own copies of each
field in camelCase, and the byte list Grok 2.x adds to a shell result, are not sent.

What is reported for permission cards, and what is not:

- Grok's card does not say why it asks, so a card from one of your own `ask` rules, a shell write to a protected
  path, or another hook asking for approval is reported too. Cards Grok always shows without a review are left out:
  read-only tools, file edits to Grok's protected paths (hooks, `.git/config`, shell startup files, `~/.ssh`, files
  under `/etc`, MCP and language-server config, Cursor hooks) and writes to Grok's own permission files
  (`config.toml`, `managed_config.toml`, `requirements.toml`, `sandbox.toml`, saved approvals, `/etc/grok`, Claude's
  `settings.json`).
- When two tool calls are waiting at once, the card is not reported: the plugin cannot tell which one it is for.
- Grok does not record the reviewer's reason, so the violation has none.
- Cards in other permission modes and headless runs (`grok -p`) are not reported.
- A card for a call a Noma policy asked you to approve is not reported: the call is already recorded as that
  policy's Ask.

## Prerequisites

- Grok Build 1.x or 2.x, in the interactive terminal UI
- macOS or Linux
- Python 3.6 or newer as `python3` on the `PATH` Grok runs hooks with. Standard library only, no `pip` packages
- A Noma API key (see Credential)

## Installation

Copy the plugin out of a checkout of this marketplace:

```bash
git clone https://github.com/Noma-Security/noma-marketplace
sudo mkdir -p /usr/local/noma/guardrails
sudo cp -R noma-marketplace/grok-guardrails /usr/local/noma/guardrails/grok
```

Then add the hook in one of two places. To install under another directory, change the path in the command.

### For one user

Install the hook file as `~/.grok/hooks/noma.json`:

```bash
mkdir -p ~/.grok/hooks
cp /usr/local/noma/guardrails/grok/hooks/hooks.json ~/.grok/hooks/noma.json
```

Grok runs hooks from `~/.grok/hooks` only in folders you have trusted (the folder-trust prompt, `/hooks-trust`, or
`--trust`).

### For every user of a machine

Add the hook to the `[hooks]` table of the root-owned `/etc/grok/managed_config.toml`, next to any keys the file
already holds. Grok runs these hooks in every folder, trusted or not, and users cannot turn them off:

```toml
[[hooks.UserPromptSubmit]]
hooks = [{ type = "command", command = "python3 /usr/local/noma/guardrails/grok/scripts/grok_hook.py || true", timeout = 30 }]

[[hooks.PreToolUse]]
hooks = [{ type = "command", command = "python3 /usr/local/noma/guardrails/grok/scripts/grok_hook.py || true", timeout = 30 }]

[[hooks.PostToolUse]]
hooks = [{ type = "command", command = "python3 /usr/local/noma/guardrails/grok/scripts/grok_hook.py || true", timeout = 30 }]

[[hooks.Stop]]
hooks = [{ type = "command", command = "python3 /usr/local/noma/guardrails/grok/scripts/grok_hook.py || true", timeout = 30 }]

[[hooks.Notification]]
matcher = "permission_prompt"
hooks = [{ type = "command", command = "python3 /usr/local/noma/guardrails/grok/scripts/grok_hook.py || true", timeout = 30 }]
```

Grok reads hooks when a session starts. Run `/hooks` in Grok to check that the Noma hook loaded.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `NOMA_API_KEY` | — | API key; see Credential for the fallbacks |
| `NOMA_API_URL` | `https://api.noma.security` | Noma endpoint; events are posted to `<url>/grok-build/v1/hooks` |
| `NOMA_DRYRUN` | — | Print the payload instead of sending it (testing) |
| `NOMA_DEBUG` | — | Write diagnostics to `~/.noma/grok-guardrails-debug.log` (counts and ids, never commands) |
| `NOMA_HOOK_TIMINGS` | — | `0` stops the `x-noma-hook-timings` request header: millisecond timings of the hook's local steps before the POST (names and numbers only, no event content) |

Installed under `/usr/local/noma/guardrails`, the hook reads `NOMA_API_KEY`, `NOMA_API_URL` and `NOMA_DRYRUN` only
from the root-owned `/usr/local/noma/guardrails/config.json`, and ignores them in Grok's environment, so a project's
settings cannot redirect, swap or stop it. Write that file with `sudo`, owned by root and not writable by others:

```json
{"env": {"NOMA_API_KEY": "<your key>", "NOMA_API_URL": "https://api.noma.security"}}
```

The other variables are read from the environment of the Grok process.

### Credential

The hook uses the first credential it finds:

1. `NOMA_API_KEY` in `/usr/local/noma/guardrails/config.json` (see Configuration)
2. The per-endpoint token left by the Noma MDM discovery script, sent like an API key
3. The Noma MDM discovery ingestion certificate, sent to `/grok-build/v2/hooks`
4. The OS credential store, service `noma-guardrails` (macOS Keychain, Linux libsecret)

Without any of them, the hook sends nothing and Grok runs unaffected.

## Verification

Sessions: start Grok, send a prompt and let it run a command. Open the Noma Console → Runtime Protection →
Sessions: the session is listed under Grok Build with the prompt, the command and its output.

Built-in monitor:

1. Start Grok in auto mode and ask it to do something its reviewer stops, such as deleting a folder outside the
   workspace.
2. When Grok asks you to approve the call, answer as you like.
3. Open the Noma Console → Runtime Protection and look for a "Built-in monitor trigger" violation.

## Troubleshooting

- `/hooks` in Grok lists the Noma hook with its source. A hook in `~/.grok/hooks` that is listed but never runs is
  held back by folder trust.
- Set `NOMA_DEBUG=1` and read `~/.noma/grok-guardrails-debug.log`: each event logs its size, and each card how many
  calls were waiting and why any were left out.
- The Noma plugin for Claude Code reports nothing when Grok runs it, so Grok sessions need this plugin even where
  that one is installed.
- Check for `401 Unauthorized` or `403 Forbidden` in the log, which normally means an invalid or revoked key.

## Beta status

> **Note**: Noma Guardrails for Grok Build is currently in **Beta**. Beta status means Noma is actively researching, iterating, and developing this feature. Based on feedback, market innovation, and technical and commercial viability, Noma may decide to suspend further work on this feature. To gain early access to a beta feature initiative, contact your Noma Technical Account Manager.

## Support

For support and access to beta features, contact your Noma Technical Account Manager.

## About Noma Security

Noma Security handles security for AI, providing comprehensive protection for AI-powered development tools and workflows.
