"""cursor-agent's Auto-review blocks, which no hook reports: they are only in the conversation's chat store. Read at
stop, which only interactive runs fire, and at sessionEnd, which ends headless runs; each sends only the turn it closes."""

import glob
import hashlib
import json
import os
import re

from common import debug, engine, timing

import cursor_app_state
import cursor_builtin_monitor

AUTO_REVIEW_MARKER = "Auto-review blocked this autonomous tool call"
APPROVAL_REQUEST = "request_smart_mode_approval"
REASON_END = "<system_reminder>"
USER_QUERY = "<user_query>"
CONVERSATION_ID = re.compile(r"^[0-9A-Za-z-]{1,64}$")
TOOL_OUTPUT = ("providerOptions", "cursor", "highLevelToolCallResult", "output")


# The turn a stop read, kept until its blocks are sent (one hook run handles one event).
_stop_turn = {}

def _path(value, keys):
    for key in keys:
        if not engine.is_object(value):
            return None
        value = value.get(key)
    return value


def _text(value):
    return isinstance(value, str) and value != ""


def chat_store(home, event):
    """The conversation's store.db, under the md5 of one of its workspace roots, else under any folder; None if none."""
    conversation_id = event.get("conversation_id")
    if not _text(conversation_id):
        return None
    chats = os.path.join(home, ".cursor", "chats")
    roots = event.get("workspace_roots")
    for root in roots if isinstance(roots, list) else []:
        if not _text(root):
            continue
        try:
            folder = hashlib.md5(root.encode("utf-8")).hexdigest()
        except ValueError:  # FIPS builds refuse md5; the glob below still finds the store
            break
        path = os.path.join(chats, folder, conversation_id, "store.db")
        if os.path.isfile(path):
            return path
    found = glob.glob(os.path.join(glob.escape(chats), "*", glob.escape(conversation_id), "store.db"))
    return found[0] if found else None


def _message(data):
    try:
        message = json.loads(data.decode("utf-8", "replace") if isinstance(data, bytes) else data)
    except Exception:
        return None
    return message if engine.is_object(message) else None


def _messages(con, needles, after=0):
    """The JSON messages of the blobs after rowid after holding any of needles, oldest first; the other blobs are never
    parsed."""
    rows = con.execute("SELECT data FROM blobs WHERE rowid > ? AND ("
                       + " OR ".join(["instr(data, ?) > 0"] * len(needles)) + ") ORDER BY rowid",
                       [after] + [needle.encode("utf-8") for needle in needles]).fetchall()
    return [message for message in (_message(data) for (data,) in rows) if message is not None]


def _turn_start(con):
    """The rowid of the newest user query, where the turn a stop or sessionEnd closes starts; 0 when there is none.
    Each user query is its own blob, since it carries its request id."""
    for rowid, data in con.execute("SELECT rowid, data FROM blobs WHERE instr(data, ?) > 0 ORDER BY rowid DESC",
                                   [USER_QUERY.encode("utf-8")]):
        if (_message(data) or {}).get("role") == "user":
            return rowid
    return 0


def _tool_results(message):
    """(toolCallId, result text) of a tool message's results."""
    content = message.get("content") if message.get("role") == "tool" else None
    if not isinstance(content, list):
        return []
    return [(part.get("toolCallId"), part.get("result")) for part in content
            if engine.is_object(part) and part.get("type") == "tool-result"]


def _block(message):
    """The denial of a tool result Auto-review blocked, or None."""
    rejected = _path(message, TOOL_OUTPUT + ("rejected",))
    if not _text(_path(rejected, ("command",))) or not _text(rejected.get("reason")):
        return None
    for call_id, text in _tool_results(message):
        call_id = call_id.split("\n", 1)[0] if isinstance(call_id, str) else ""
        if call_id and isinstance(text, str) and AUTO_REVIEW_MARKER in text:
            denial = {"tool_name": "Shell", "tool_input": {"command": rejected["command"]},
                      "reason": rejected["reason"].split(REASON_END, 1)[0].strip()}
            if _text(rejected.get("workingDirectory")):
                denial["cwd"] = rejected["workingDirectory"]
            denial["tool_call_id"] = call_id
            return denial
    return None


def _approval_requests(message):
    """(toolCallId, command) of an assistant message's retries that ask the user to approve a blocked command."""
    content = message.get("content") if message.get("role") == "assistant" else None
    requests = []
    for part in content if isinstance(content, list) else []:
        args = part.get("args") if engine.is_object(part) and part.get("type") == "tool-call" else None
        if engine.is_object(args) and args.get(APPROVAL_REQUEST) is True and _text(args.get("command")) \
                and _text(part.get("toolCallId")) and part["toolCallId"].split("\n", 1)[0]:
            requests.append((part["toolCallId"], args["command"]))
    return requests


def _answer(output):
    """The user's answer an approval request's result records: a rejection without a reason, or a run; else None."""
    rejected = _path(output, ("rejected",))
    if engine.is_object(rejected):
        return None if _text(rejected.get("reason")) else "skip"
    if engine.is_object(_path(output, ("success",))) or engine.is_object(_path(output, ("failure",))):
        return "run"
    return None


def _read_blocks(path):
    """(turn start, the current turn's newest blocks), each block with the user's answer when the agent retried to ask
    for one.

    A retry answers the newest block of its command written before it. Its result is found by its toolCallId,
    since a result can be written before the message that made the call."""
    import pathlib
    import sqlite3
    con = sqlite3.connect(pathlib.Path(os.path.abspath(path)).as_uri() + "?mode=ro", uri=True, timeout=0.5)
    try:
        blocks, seen, newest, requests = [], set(), {}, []
        turn = _turn_start(con)
        for message in _messages(con, (AUTO_REVIEW_MARKER, APPROVAL_REQUEST), turn):
            block = _block(message)
            if block is not None and block["tool_call_id"] not in seen:
                seen.add(block["tool_call_id"])
                blocks.append(block)
                newest[block["tool_input"]["command"]] = block
            requests += [(call_id, command, newest.get(command)) for call_id, command in _approval_requests(message)]
        blocks = blocks[-cursor_builtin_monitor.MAX_DENIALS:]
        requests = [(call_id, block or newest.get(command)) for call_id, command, block in requests]
        requests = [(call_id, block) for call_id, block in requests if any(block is b for b in blocks)]
        answers = {}
        if requests:
            for message in _messages(con, sorted(set(call_id.split("\n", 1)[0] for call_id, _ in requests)), turn):
                answer = _answer(_path(message, TOOL_OUTPUT))
                for call_id, _ in _tool_results(message):
                    if answer and isinstance(call_id, str):
                        answers[call_id] = answer
    finally:
        con.close()
    debug.log("cursor chat store: " + str(len(blocks)) + " block(s), " + str(len(requests)) + " approval request(s)")
    choices = dict((block["tool_call_id"], answers[call_id]) for call_id, block in requests if call_id in answers)
    for block in blocks:
        if block["tool_call_id"] in choices:
            block["reason"] = cursor_builtin_monitor.with_user_choice(block["reason"], choices[block["tool_call_id"]])
        if not block["reason"]:
            del block["reason"]
    return turn, blocks


def _reported_marker(home, event):
    """Where a stop records the turn it reported, so the sessionEnd that ends an interactive run skips that turn."""
    conversation_id = event.get("conversation_id")
    if not _text(conversation_id) or not CONVERSATION_ID.match(conversation_id):
        return None
    return os.path.join(home, ".noma", "cursor-cli", conversation_id)


def _reported_at_stop(marker, turn):
    """True when a stop reported this same turn; the marker goes either way."""
    try:
        with open(marker) as f:
            reported = f.read().strip()
        os.remove(marker)
        return reported == str(turn)
    except (IOError, OSError):
        return False


def mark_stop_reported():
    """Called once the stop's blocks reached Noma, so a failed send or an abandoned read leaves sessionEnd to send them."""
    marker, turn = _stop_turn.get("marker"), _stop_turn.get("turn")
    if marker is None:
        return
    try:
        if not os.path.isdir(os.path.dirname(marker)):
            os.makedirs(os.path.dirname(marker))
        with open(marker, "w") as f:
            f.write(str(turn))
    except (IOError, OSError) as e:
        debug.exc("cursor cli stop marker", e)


def _conversation_blocks(home, event):
    """The blocks of the turn the event closes, or None when its store is missing or cannot be read."""
    try:
        path = chat_store(home, event)
        if path is None:
            debug.log("no cursor chat store for the conversation")
            return None
        turn, blocks = _read_blocks(path)
    except Exception as e:
        debug.exc("cursor chat store read", e)
        return None
    marker = _reported_marker(home, event)
    if event.get("hook_event_name") == "stop":
        _stop_turn.update(marker=marker, turn=turn)
        return blocks
    if marker is not None and _reported_at_stop(marker, turn):
        debug.log("cursor chat store: the turn was reported at its stop")
        return []
    return blocks


@timing.span("builtin_monitor")
def auto_review_blocks(event, home):
    """The Auto-review blocks of the turn a cursor-agent stop or sessionEnd closes, so no block is sent again on a later
    turn or day; the broker keys each by its tool_call_id."""
    _stop_turn.clear()
    with timing.span("chat_store"):
        denials = cursor_app_state.capped(lambda: _conversation_blocks(home, event))
    if denials is None:
        return []
    timing.mark("builtin_monitor_denials", len(denials))
    return denials
