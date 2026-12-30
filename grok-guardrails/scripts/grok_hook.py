#!/usr/bin/env python3
"""Noma guardrails hook for Grok Build (1.x and 2.x).

Session events (UserPromptSubmit, PreToolUse, PostToolUse and a turn's Stop) are posted to Noma and the reply, in
the format Grok reads, is printed for Grok to apply.

On Notification with the permission_prompt matcher: in auto mode, Grok's own reviewer stops a risky call by asking
the user, and the Notification it raises names no call. The hook reads the one call waiting in Grok's session
record and posts it as a nomaBuiltinMonitorDenials event; Notification is observe-only, so that path never prints.
Every failure is silent (debug log only). Stdlib only, no f-strings/annotations - runs on any python3.
"""

import json
import os
import sys
import time

# Before the common import, so its cost counts as startup.
STARTED = time.monotonic()

try:
    from common import installed_config, credentials, debug, engine, timing, transport
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from common import installed_config, credentials, debug, engine, timing, transport

timing.start(STARTED)

KEYCHAIN_SERVICE = "noma-guardrails"
# equals .version in .plugin/plugin.json; CI enforces it
HOOK_VERSION = "1.1.0"
timing.mark("hook_version", HOOK_VERSION)
HOOKS_PATH = "/grok-build/v1/hooks"
HOOKS_PATH_V2 = "/grok-build/v2/hooks"
DEBUG_LOG_FILENAME = "grok-guardrails-debug.log"
# Branded before the import-time config load so its debug lines land in this hook's log.
debug.set_log_filename(DEBUG_LOG_FILENAME)
installed_config.apply_installed_env()
NOMA_API_URL = transport.api_url()

NOTIFICATION_EVENT = "Notification"
CARD_NOTIFICATION = "permission_prompt"
AUTO_MODE = "auto"
BUILTIN_MONITOR_DENIALS_EVENT = "nomaBuiltinMonitorDenials"

SESSION_EVENTS = ("UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop")
TURN_END = "end_turn"
# Grok kills a hook at the 30 s timeout hooks.json sets; the rest covers interpreter startup and exit.
HOOK_BUDGET_SECONDS = 27
# Grok sends every key in camelCase too; these copies of a snake_case key would only double the payload.
CAMEL_CASE_COPIES = {"sessionId": "session_id", "transcriptPath": "transcript_path",
                     "permissionMode": "permission_mode", "toolName": "tool_name", "toolInput": "tool_input",
                     "toolUseId": "tool_use_id", "toolResult": "tool_response",
                     "lastAssistantMessage": "last_assistant_message", "stopHookActive": "stop_hook_active",
                     "subagentId": "agent_id", "subagentType": "agent_type"}
SHELL_RESULT_TYPE = "Bash"


def _field(event, *keys):
    """The first string value among keys: Grok sends most fields both snake_case and camelCase."""
    for key in keys:
        if isinstance(event.get(key), str):
            return event[key]
    return ""


def is_auto_mode_card(event):
    return (event.get("hook_event_name") == NOTIFICATION_EVENT
            and _field(event, "notification_type", "notificationType") == CARD_NOTIFICATION
            and _field(event, "permission_mode", "permissionMode") == AUTO_MODE)


@timing.span("identity")
def enrich(payload):
    """The hostname and the OS user: no directory lookup, which would start processes and write its cache."""
    return engine.enrich_identity(payload, *engine.resolve_identity(
        ((engine.USERNAME_SOURCE_OS_USER, credentials.current_user),)))


def denial(call, cwd):
    tool_input = call.get("input")
    entry = {"tool_name": call["name"], "tool_input": tool_input if engine.is_object(tool_input) else {},
             "tool_use_id": call["id"]}
    if cwd:
        entry["cwd"] = cwd
    return entry


def denials_request(event, cwd, harness, denials):
    payload = {"session_id": _field(event, "session_id", "sessionId") or os.environ.get("GROK_SESSION_ID", ""),
               "cwd": cwd, "transcript_path": _field(event, "transcript_path", "transcriptPath"),
               "permission_mode": _field(event, "permission_mode", "permissionMode")}
    payload = dict((key, value) for key, value in payload.items() if value)
    payload["hook_version"] = HOOK_VERSION
    enrich(payload)
    payload.update(hook_event_name=BUILTIN_MONITOR_DENIALS_EVENT, source_hook_event_name=NOTIFICATION_EVENT,
                   harness=harness, denials=denials)
    return payload


def _remaining(total_seconds):
    return total_seconds - (time.monotonic() - STARTED)


def send(payload, api_key, key_scope):
    """POST the denial; the response is never printed, as Notification reads nothing back."""
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    discard = lambda response: None  # noqa: E731
    budget = _remaining(transport.BUDGET_SECONDS)
    if key_scope == credentials.KeyScope.DATA_COLLECTOR_KEY:
        return transport.post(body, api_key, NOMA_API_URL, HOOKS_PATH_V2, scheme="", on_response=discard,
                              budget_seconds=budget)
    return transport.post(body, api_key, NOMA_API_URL, HOOKS_PATH, on_response=discard, budget_seconds=budget)


def _delay_ms(calls):
    started = [call["started_ms"] for call in calls if isinstance(call.get("started_ms"), int)]
    return int(time.time() * 1000) - max(started) if started else None


def report_card(event):
    # Imported here so the gates above skip its load time.
    import grok_builtin_monitor
    home = os.environ.get("HOME") or os.path.expanduser("~")
    transcript_path = _field(event, "transcript_path", "transcriptPath")
    with timing.span("builtin_monitor"):
        harness, calls = grok_builtin_monitor.waiting_calls(event, transcript_path, home)
    if calls is None:
        return 0
    cwd = _field(event, "cwd") or os.environ.get("GROK_WORKSPACE_ROOT", "")
    kept, skipped = grok_builtin_monitor.reportable_calls(
        calls, cwd, home, grok_builtin_monitor.grok_home(transcript_path, home))
    timing.mark("builtin_monitor_denials", len(kept))
    debug.log("grok card: harness=" + str(harness) + " waiting=" + str(len(calls)) + " reportable=" + str(len(kept))
              + " skipped=" + json.dumps(skipped, sort_keys=True) + " delay_ms=" + str(_delay_ms(calls)))
    if len(kept) != 1:
        return 0
    call = kept[0]
    if not isinstance(call.get("id"), str) or not call["id"] or not isinstance(call.get("name"), str) \
            or not call["name"]:
        debug.log("grok card: the waiting call has no id or tool name; nothing sent")
        return 0
    api_key, key_scope = credentials.resolve_api_key(KEYCHAIN_SERVICE, NOMA_API_URL)
    if not api_key:
        debug.log("no API key resolved; nothing to send")
        return 0
    debug.log("sending the card's call " + call["id"])
    return send(denials_request(event, cwd, harness, [denial(call, cwd)]), api_key, key_scope)


def is_session_report(event):
    """A session event, except the Stop Grok also fires at session end, which closes no turn and has no message."""
    name = event.get("hook_event_name")
    if name not in SESSION_EVENTS:
        return False
    reason = event.get("reason")
    return name != "Stop" or not isinstance(reason, str) or reason == TURN_END


def _without_shell_bytes(tool_response):
    """Grok 2.x sends a shell result's output twice: as text in output_for_prompt, and as a list of byte values."""
    if (engine.is_object(tool_response) and tool_response.get("type") == SHELL_RESULT_TYPE
            and isinstance(tool_response.get("output"), list) and isinstance(tool_response.get("output_for_prompt"), str)):
        return dict((key, value) for key, value in tool_response.items() if key != "output")
    return tool_response


def _git_remote_url(cwd):
    try:
        # Imported here so every other event skips its load time.
        from common import git_remote
        return git_remote.remote_url(cwd)
    except Exception as e:
        debug.exc("git remote url", e)
        return None


def session_payload(event):
    payload = dict((key, value) for key, value in event.items()
                   if not (key in CAMEL_CASE_COPIES and CAMEL_CASE_COPIES[key] in event))
    if "tool_response" in payload:
        payload["tool_response"] = _without_shell_bytes(payload["tool_response"])
    if isinstance(event.get("promptId"), str) and event["promptId"]:
        payload["prompt_id"] = event["promptId"]
    payload["hook_version"] = HOOK_VERSION
    if event.get("hook_event_name") == "UserPromptSubmit":
        with timing.span("git_remote"):
            url = _git_remote_url(_field(event, "cwd") or os.environ.get("GROK_WORKSPACE_ROOT", ""))
        if url is not None:
            payload["git_remote_url"] = url
    return enrich(payload)


def report_session_event(event):
    """POST the event and print Noma's reply, which Grok reads as this hook's decision."""
    api_key, key_scope = credentials.resolve_api_key(KEYCHAIN_SERVICE, NOMA_API_URL)
    if not api_key:
        debug.log("no API key resolved; nothing to send")
        return 0
    with timing.span("serialize"):
        body = json.dumps(session_payload(event), ensure_ascii=False, separators=(",", ":"))
    debug.log("event " + str(event.get("hook_event_name")) + "; " + str(len(body)) + " bytes")
    budget = _remaining(HOOK_BUDGET_SECONDS)
    if key_scope == credentials.KeyScope.DATA_COLLECTOR_KEY:
        return transport.post(body, api_key, NOMA_API_URL, HOOKS_PATH_V2, scheme="", budget_seconds=budget)
    return transport.post(body, api_key, NOMA_API_URL, HOOKS_PATH, budget_seconds=budget)


def main():
    if not os.environ.get("GROK_SESSION_ID"):
        debug.log("GROK_SESSION_ID unset: not a Grok hook run; nothing to send")
        return 0
    raw = engine.read_stdin()
    try:
        with timing.span("stdin"):
            event = json.loads(raw)
    except Exception as e:
        debug.exc("stdin JSON parse", e)
        return 0
    if isinstance(event, dict) and is_session_report(event):
        return report_session_event(event)
    if not isinstance(event, dict) or not is_auto_mode_card(event):
        debug.log("neither a session event nor a permission card in auto mode; nothing to send")
        return 0
    return report_card(event)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        debug.exc("grok hook", e)
        sys.exit(0)
