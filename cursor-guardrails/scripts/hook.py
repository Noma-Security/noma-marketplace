#!/usr/bin/env python3
"""Noma guardrails - unified cross-OS Cursor hook.

One entry point for every Cursor hook event, invoked via uv so a single Python
implementation replaces the old per-OS sh and PowerShell hooks:

    uv run --no-project hook.py        # reads the hook event JSON on stdin

Cursor hooks gate synchronously: Cursor holds the pending action until the hook
exits, and a JSON decision on stdout controls it. The Noma server's response
body IS that decision, so it is forwarded verbatim. On any failure (no key,
empty stdin, network down) the hook prints nothing and exits 0 - emitting no
decision leaves Cursor's own default behavior in place, whereas emitting
"allow" would widen consent (e.g. skip approvals Cursor itself would ask for).

Stdlib only, no f-strings/annotations - runs on any python3 (the vendored
common package carries the same constraint; see common/).
"""

import json
import os
import re
import sys
import time

# Before the common import, so its cost counts as startup.
STARTED = time.monotonic()

try:
    from common import installed_config, engine, credentials, directory, transport, debug, timing
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from common import installed_config, engine, credentials, directory, transport, debug, timing

import cursor_app_state
from cursor_mcp_discovery import discover_cursor

NoLlmBaseUrl = engine.NoLlmBaseUrl
timing.start(STARTED)

# Noma-specific config, passed into the generic common/ package so it stays
# agent-agnostic. Same credential-store service as the Claude Code plugin, so
# one stored key serves both.
KEYCHAIN_SERVICE = "noma-guardrails"
# equals .version in .cursor-plugin/plugin.json; CI enforces it
HOOK_VERSION = "1.9.0"
timing.mark("hook_version", HOOK_VERSION)
HOOKS_PATH = "/cursor/v1/hooks"
HOOKS_PATH_V2 = "/cursor/v2/hooks"
DEBUG_LOG_FILENAME = "cursor-guardrails-debug.log"
# Branded before the import-time config load so its debug lines land in this hook's log.
debug.set_log_filename(DEBUG_LOG_FILENAME)
installed_config.apply_installed_env()
NOMA_API_URL = transport.api_url()
# cursor-agent versions are dates (2026.11.22); the IDE's are semver.
CURSOR_CLI_VERSION = re.compile(r"^\d{4}\.\d{1,2}\.\d{1,2}")
# ItemTable rows of the IDE's state.vscdb: the user's own-key settings, and the admin settings the IDE caches.
IDE_STATE_KEY = ("src.vs.platform.reactivestorage.browser.reactiveStorageServiceImpl"
                 ".persistentStorage.applicationUser")
IDE_ADMIN_KEY = "adminSettings.cached"
# Wall-clock cap on finding and hashing the skill folders of one event; later folders go unsent.
SKILL_FINGERPRINT_BUDGET_SECONDS = 0.2
SKILL_EVENTS = ("preToolUse", "beforeReadFile", "beforeShellExecution", "beforeMCPExecution", "beforeSubmitPrompt")
# Noma scans these tools on beforeReadFile and beforeShellExecution, and drops their preToolUse copy.
TOOLS_WITH_OWN_EVENT = ("Read", "Shell")
# Noma scans an MCP call on beforeMCPExecution, and drops its "MCP:<tool>" preToolUse copy.
MCP_TOOL_PREFIX = "MCP:"


def _ide_items(path, keys):
    return cursor_app_state.capped(lambda: _read_ide_items(path, keys))


def _read_ide_items(path, keys):
    """{key: parsed JSON object} for ItemTable rows, opened read-only. None on any
    failure, a missing database included: the IDE sent the event, so its state exists somewhere."""
    items = {}
    try:
        import pathlib
        import sqlite3
        if not os.path.isfile(path):
            return None
        con = sqlite3.connect(pathlib.Path(os.path.abspath(path)).as_uri() + "?mode=ro", uri=True, timeout=0.5)
        try:
            for key in keys:
                row = con.execute("SELECT value FROM ItemTable WHERE key = ?", (key,)).fetchone()
                if row is not None:
                    value = row[0]
                    if isinstance(value, bytes):
                        value = value.decode("utf-8", "replace")
                    value = json.loads(value)
                    if engine.is_object(value):
                        items[key] = value
        finally:
            con.close()
    except Exception as e:
        debug.exc("cursor state read", e)
        return None
    return items


def is_cursor_cli(event):
    version = event.get("cursor_version")
    return bool(os.environ.get("CURSOR_INVOKED_AS")) or (isinstance(version, str) and bool(CURSOR_CLI_VERSION.match(version)))


def _remaining(total_seconds):
    return total_seconds - (time.monotonic() - STARTED)


def send_auto_review_blocks(body, api_key, key_scope, on_sent=None):
    """POST the blocks as one nomaBuiltinMonitorDenials event; the response is never printed, so
    stop stays unanswered. on_sent runs only when Noma answered."""
    denials = body["denials"]
    body = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
    debug.log("sending " + str(len(denials)) + " auto-review block(s)")
    discard = lambda response: on_sent() if on_sent else None  # noqa: E731
    budget = _remaining(transport.BUDGET_SECONDS)
    if key_scope == credentials.KeyScope.DATA_COLLECTOR_KEY:
        return transport.post(body, api_key, NOMA_API_URL, HOOKS_PATH_V2, scheme="", on_response=discard,
                              budget_seconds=budget)
    return transport.post(body, api_key, NOMA_API_URL, HOOKS_PATH, on_response=discard, budget_seconds=budget)


def handle_stop(event, api_key, key_scope):
    """The backend has no use for stop or sessionEnd themselves, only for the Auto-review blocks they close: the
    desktop app's turn at stop, cursor-agent's current turn at both unless its stop already sent it. The desktop's
    sessionEnd sends nothing."""
    cli = is_cursor_cli(event)
    if not cli and event.get("hook_event_name") != "stop":
        return 0
    # Imported here so every other event skips its load time.
    import cursor_builtin_monitor
    home = os.environ.get("HOME") or os.path.expanduser("~")
    on_sent = None
    if cli:
        import cursor_cli_builtin_monitor
        denials = cursor_cli_builtin_monitor.auto_review_blocks(event, home)
        on_sent = cursor_cli_builtin_monitor.mark_stop_reported
    else:
        denials = cursor_builtin_monitor.auto_review_blocks(event, home)
    if not denials:
        return 0
    return send_auto_review_blocks(cursor_builtin_monitor.denials_request(enrich(event), denials), api_key, key_scope,
                                   on_sent=on_sent)


def llm_base_url(event):
    """Base URL the Cursor IDE is configured to use for this prompt's model, NoLlmBaseUrl.DEFAULT
    when none is set and Cursor uses its own or a provider's built-in endpoint, or
    NoLlmBaseUrl.NOT_RESOLVED when the IDE's settings could not be read in time.

    Two own-key routes carry a URL: Azure, and the OpenAI key's base-URL override. The IDE
    picks the route in this order: Azure, Bedrock, then the model's own key (Claude and
    Gemini models never use the OpenAI key), and an admin can turn own keys off. Requests
    go to Cursor's backend first and Cursor's servers call the URL, so it is the configured
    route, not proof of the call. cursor-agent has no base-URL setting and reports none.
    ponytail: resolved for the prompt's model; the backend applies it to the whole
    conversation, so a subagent on another model inherits it."""
    if is_cursor_cli(event):
        return NoLlmBaseUrl.DEFAULT
    home = os.environ.get("HOME") or os.path.expanduser("~")
    with timing.span("ide_state"):
        items = _ide_items(cursor_app_state.ide_state_db(home), (IDE_STATE_KEY, IDE_ADMIN_KEY))
    if items is None:
        return NoLlmBaseUrl.NOT_RESOLVED
    state = items.get(IDE_STATE_KEY) or {}
    if (items.get(IDE_ADMIN_KEY) or {}).get("byokDisabled") is True:
        return NoLlmBaseUrl.DEFAULT
    azure, bedrock = state.get("azureState"), state.get("bedrockState")
    if engine.is_object(azure) and azure.get("useAzure") is True:
        return azure.get("baseUrl") or NoLlmBaseUrl.DEFAULT
    if engine.is_object(bedrock) and bedrock.get("useBedrock") is True:
        return NoLlmBaseUrl.DEFAULT
    model = event.get("model")
    if isinstance(model, str) and model.startswith(("claude-", "gemini-")):
        return NoLlmBaseUrl.DEFAULT
    if state.get("useOpenAIKey") is not True:
        return NoLlmBaseUrl.DEFAULT
    return state.get("openAIBaseUrl") or NoLlmBaseUrl.DEFAULT


@timing.span("identity")
def enrich(payload, prompt=False):
    """Add the hostname, and userIdv2: on a prompt the OS directory email, else
    Cursor's own user_email, else the OS user; on other events the OS user, so they
    start no directory process (best-effort, never raises)."""
    os_user = (engine.USERNAME_SOURCE_OS_USER, credentials.current_user)
    if prompt:
        user_email = payload.get("user_email")
        sources = ((directory.LOOKUP, directory.directory_identity),
                   (engine.USERNAME_SOURCE_AGENT_ACCOUNT, lambda: user_email if isinstance(user_email, str) else ""),
                   os_user)
    else:
        sources = (os_user,)
    engine.add_user_id_v2(payload, *engine.resolve_identity(sources, "userIdv2"))
    return engine.enrich_identity(payload, None)


def reports_skills(event):
    """A tool call Noma scans, or a prompt that can invoke a skill: it types a "/name" or attaches a file."""
    hook_event_name = event.get("hook_event_name")
    if hook_event_name == "preToolUse":
        tool_name = event.get("tool_name")
        return tool_name not in TOOLS_WITH_OWN_EVENT and not str(tool_name).startswith(MCP_TOOL_PREFIX)
    if hook_event_name == "beforeSubmitPrompt":
        prompt = event.get("prompt")
        return bool(event.get("attachments")) or (isinstance(prompt, str) and "/" in prompt)
    return hook_event_name in SKILL_EVENTS


@timing.span("skill_fingerprints")
def add_skill_fingerprints(event):
    """Fingerprints of the skill folders the event's tool call touches or its prompt invokes."""
    try:
        # Imported here so every other event skips its load time.
        import cursor_skills
        home = os.environ.get("HOME") or os.path.expanduser("~")
        deadline = time.monotonic() + SKILL_FINGERPRINT_BUDGET_SECONDS
        if event.get("hook_event_name") == "beforeSubmitPrompt":
            field, value = "invoked_skills", cursor_skills.prompt_skills(event, home, deadline)
        else:
            field, value = "skill_content_fingerprints", cursor_skills.tool_call_fingerprints(event, home, deadline)
    except Exception as e:
        debug.exc("skill fingerprints", e)
        return
    debug.log("skill fingerprints: " + str(len(value)) + " " + field)
    if value:
        event[field] = value


def attach_mcp_inventory(event, home):
    """Attach the Cursor MCP inventory to a prompt event's payload.

    Pure (no env/stdin) so it is directly unit-testable.
    """
    def _discoverer(discover_home, _cwd):
        return discover_cursor(discover_home, event.get("workspace_roots"))

    return engine.build_payload(event, _discoverer, home, "")


def main():
    api_key, key_scope = credentials.resolve_api_key(KEYCHAIN_SERVICE, NOMA_API_URL)
    if not api_key:
        # Degrade quietly: with no key there's nothing to send, and a hook must
        # never surface an error in the user's session. Do nothing, exit clean.
        debug.log("no API key resolved (env/credential store); nothing to send")
        return 0

    raw = engine.read_stdin()
    if not raw:
        debug.log("empty hook input payload from stdin; nothing to send")
        return 0

    event = None
    try:
        with timing.span("stdin"):
            parsed = json.loads(raw)
        if isinstance(parsed, dict):
            event = parsed
            event["hook_version"] = HOOK_VERSION
    except Exception as e:
        debug.exc("stdin JSON parse", e)
        event = None

    # Never forwarded: the broker accepts neither event.
    if event is not None and event.get("hook_event_name") in ("stop", "sessionEnd"):
        return handle_stop(event, api_key, key_scope)

    if event is not None and reports_skills(event):
        add_skill_fingerprints(event)

    if event is not None and event.get("hook_event_name") == "beforeSubmitPrompt":
        # Augment the prompt event with the Cursor MCP inventory. The engine
        # degrades to the event alone if discovery turns up nothing.
        # Prompt only: resolving it reads the IDE's state database, and the backend keeps it
        # for the conversation's other events.
        engine.add_llm_base_url(event, lambda: llm_base_url(event))
        debug.log("event beforeSubmitPrompt; building MCP inventory")
        home = os.environ.get("HOME") or os.path.expanduser("~")
        payload = enrich(attach_mcp_inventory(event, home), prompt=True)
        debug.log("MCP inventory: " + str(len(payload.get("mcp_artifacts") or [])) + " artifact(s)")
        with timing.span("serialize"):
            payload_str = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    elif event is not None:
        debug.log("event " + str(event.get("hook_event_name")) + "; no inventory")
        payload = enrich(event)
        with timing.span("serialize"):
            payload_str = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    else:
        # stdin was not valid JSON - forward it verbatim, unenriched.
        debug.log("stdin not valid JSON; forwarding verbatim (" + str(len(raw)) + " bytes)")
        payload_str = raw

    # The response body is Cursor's decision for this event; transport prints
    # it verbatim, or nothing when the POST fails (Cursor's defaults apply).
    if key_scope == credentials.KeyScope.DATA_COLLECTOR_KEY:
        return transport.post(payload_str, api_key, NOMA_API_URL, HOOKS_PATH_V2, scheme="")
    return transport.post(payload_str, api_key, NOMA_API_URL, HOOKS_PATH)


if __name__ == "__main__":
    sys.exit(main())
