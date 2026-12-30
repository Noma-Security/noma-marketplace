"""Cursor's Auto-review blocks, which no hook reports: the classifier's verdict is only in the desktop
app's own records. Read at stop from the app's state database and agent host log."""

import glob
import json
import os
import re

from common import debug, engine, timing

import cursor_app_state

BUILTIN_MONITOR_DENIALS_EVENT = "nomaBuiltinMonitorDenials"
# The desktop app's Auto-review logs its blocks only to the agent host log, one folder per app launch.
AGENT_HOST_LOG = os.path.join("exthost", "anysphere.cursor-agent-host", "Cursor Agent Host.log")
AGENT_HOST_LOG_LAUNCHES = 2
AGENT_HOST_LOG_TAIL_BYTES = 4 * 1024 * 1024
AGENT_HOST_LOG_LINE = re.compile(r"^\S+ \S+ \[(\w+)\] (.*?) (\{.*\})\s*$")
CLASSIFIER_BLOCKED = re.compile(r"Smart Mode \w+ classifier blocked$")
CLASSIFIER_REJECTION = "Rejected: "
SHELL_TOOL = "run_terminal_command_v2"
USER_MESSAGE_MARKERS = ('"type":1,', '"type":1}', '"type": 1,', '"type": 1}')
MAX_DENIALS = 50
DENIAL_CONTEXT_FIELDS = ("conversation_id", "generation_id", "session_id", "model", "cursor_version",
                         "workspace_roots", "user_email", "userIdv2", "userIdv2Source", "hostname", "hook_version",
                         "transcript_path")


def _read_conversation(path, conversation_id):
    """The conversation's messages (bubbleId rows of cursorDiskKV) oldest first, opened read-only; None on failure."""
    try:
        import pathlib
        import sqlite3
        if not os.path.isfile(path):
            return None
        con = sqlite3.connect(pathlib.Path(os.path.abspath(path)).as_uri() + "?mode=ro", uri=True, timeout=0.5)
        try:
            # A key range uses the table's unique index; only the user messages that start turns and the
            # shell calls are fetched and parsed, so a long conversation's other messages cost no time.
            markers = USER_MESSAGE_MARKERS + (SHELL_TOOL,)
            rows = con.execute("SELECT value FROM cursorDiskKV WHERE key >= ? AND key < ? AND ("
                               + " OR ".join(["instr(value, ?) > 0"] * len(markers)) + ")",
                               ("bubbleId:" + conversation_id + ":", "bubbleId:" + conversation_id + ";") + markers).fetchall()
        finally:
            con.close()
    except Exception as e:
        debug.exc("cursor conversation read", e)
        return None
    messages = []
    for (value,) in rows:
        try:
            message = json.loads(value.decode("utf-8", "replace") if isinstance(value, bytes) else value)
        except Exception:
            continue
        if engine.is_object(message):
            messages.append(message)
    return sorted(messages, key=lambda message: str(message.get("createdAt") or ""))


def turn_messages(messages, generation_id):
    """The agent's messages after the user message whose requestId is the hook's generation_id."""
    starts = [i for i, message in enumerate(messages)
              if message.get("type") == 1 and message.get("requestId") == generation_id]
    if not starts:
        return []
    turn = []
    for message in messages[starts[-1] + 1:]:
        if message.get("type") == 1:
            break
        turn.append(message)
    return turn


def _log_tail_lines(path):
    with open(path, "rb") as f:
        f.seek(max(f.seek(0, os.SEEK_END) - AGENT_HOST_LOG_TAIL_BYTES, 0))
        return f.read().decode("utf-8", "replace").splitlines()


def logged_classifier_blocks(home, conversation_id):
    """{toolCallId: reason} for the conversation's calls the agent host log records as blocked by
    Auto-review, or None when no log could be read. The reason is the "Rejected: ..." text of the
    tool-call failure logged for the same toolCallId, or, from a failure line without one, the failure
    logged right after the block ("" when there is none)."""
    launches = sorted(glob.glob(os.path.join(cursor_app_state.ide_app_root(home), "logs", "*")), reverse=True)[:AGENT_HOST_LOG_LAUNCHES]
    paths = [path for launch in launches for path in glob.glob(os.path.join(launch, "window*", AGENT_HOST_LOG))]
    blocks, rejections, read = {}, {}, False
    for path in paths:
        try:
            lines = _log_tail_lines(path)
        except Exception as e:
            debug.exc("agent host log read", e)
            continue
        read = True
        previous_block = None
        for line in lines:
            match = AGENT_HOST_LOG_LINE.match(line)
            if not match:
                continue
            level, message, raw = match.groups()
            blocked = CLASSIFIER_BLOCKED.search(message)
            if not blocked and not (level == "warning" and message.endswith("tool_call.failure")):
                continue
            try:
                data = json.loads(raw)
            except Exception:
                continue
            if not engine.is_object(data):
                continue
            call_id = data.get("toolCallId") if isinstance(data.get("toolCallId"), str) else ""
            if blocked:
                previous_block = call_id if call_id and data.get("conversationId") == conversation_id else None
                if previous_block:
                    blocks[call_id] = ""
                continue
            error = data.get("errorMessage")
            if isinstance(error, str) and error.startswith(CLASSIFIER_REJECTION):
                reason = error[len(CLASSIFIER_REJECTION):].split("\n", 1)[0].strip()
                if call_id:
                    rejections[call_id] = reason
                elif previous_block:
                    rejections.setdefault(previous_block, reason)
            previous_block = None
    if not read:
        return None
    return {call_id: rejections.get(call_id, "") for call_id in blocks}


def _shell_call(message):
    """(toolCallId, command, cwd, additionalData) of a shell call message, or None."""
    tool = message.get("toolFormerData")
    if not engine.is_object(tool) or tool.get("name") != SHELL_TOOL:
        return None
    params = tool.get("params")
    if isinstance(params, str):
        try:
            params = json.loads(params)
        except Exception:
            params = None
    command = params.get("command") if engine.is_object(params) else None
    if not isinstance(command, str) or command == "":
        return None
    extra = tool.get("additionalData")
    return tool.get("toolCallId"), command, params.get("cwd"), (extra if engine.is_object(extra) else {})


def with_user_choice(reason, choice):
    return (reason + " " if reason else "") + "(the user then chose: " + choice + ")"


def classifier_blocks(turn, logged):
    """The turn's shell calls Auto-review blocked, as {tool_name, tool_input, reason, cwd}.

    A block is stored like a call the user stops, so it counts only when the log names it (logged).
    The agent may retry the same command to ask the user: that row stores the reason and the user's
    answer, which is added to the block's reason; it is not a second block. Without the log, the
    retry row alone still yields the block."""
    blocks, by_command = [], {}
    for message in turn:
        call = _shell_call(message)
        if call is None:
            continue
        call_id, command, cwd, extra = call
        stored = extra.get("smartModeApprovalReason") or extra.get("blockReason")
        if logged and call_id in logged:
            block = {"tool_name": "Shell", "tool_input": {"command": command}, "reason": logged[call_id]}
        elif isinstance(stored, str) and stored.strip():
            block = by_command.get(command)
            if block is None:
                block = {"tool_name": "Shell", "tool_input": {"command": command}, "reason": stored.strip()}
            elif not block["reason"]:
                block["reason"] = stored.strip()
            review = extra.get("reviewData")
            choice = review.get("selectedOption") if engine.is_object(review) else None
            if isinstance(choice, str) and choice:
                block["choice"] = choice
        else:
            continue
        if isinstance(cwd, str) and cwd:
            block["cwd"] = cwd
        if command not in by_command:
            by_command[command] = block
            blocks.append(block)
    denials = []
    for block in blocks[:MAX_DENIALS]:
        choice = block.pop("choice", None)
        if choice:
            block["reason"] = with_user_choice(block["reason"], choice)
        if not block["reason"]:
            del block["reason"]
        denials.append(block)
    return denials


@timing.span("builtin_monitor")
def auto_review_blocks(event, home):
    """Auto-review blocks of the turn this desktop-app stop closes, from the app's database and log."""
    conversation_id, generation_id = event.get("conversation_id"), event.get("generation_id")
    if not isinstance(conversation_id, str) or not conversation_id or not isinstance(generation_id, str) \
            or not generation_id:
        return []
    with timing.span("conversation_db"):
        messages = cursor_app_state.capped(lambda: _read_conversation(cursor_app_state.ide_state_db(home), conversation_id))
    if not messages:
        return []
    turn = turn_messages(messages, generation_id)
    if not turn:
        return []
    with timing.span("agent_host_log"):
        logged = logged_classifier_blocks(home, conversation_id)
    if logged is None:
        debug.log("agent host log unreadable; using the turn's retry rows only")
    denials = classifier_blocks(turn, logged)
    timing.mark("builtin_monitor_denials", len(denials))
    return denials


def denials_request(event, denials):
    """The nomaBuiltinMonitorDenials request for the blocks a stop or sessionEnd read."""
    payload = {key: event[key] for key in DENIAL_CONTEXT_FIELDS if key in event}
    payload.update(hook_event_name=BUILTIN_MONITOR_DENIALS_EVENT, source_hook_event_name=event.get("hook_event_name"),
                   denials=denials)
    return payload
