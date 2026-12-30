"""The call behind a Grok Build permission card in auto mode. Grok's Notification names no tool, so the calls
waiting at that moment are read from Grok's own session record: 1.x ("legacy") appends ACP updates to
updates.jsonl; 2.x ("unified") keeps the step in flight inline in the latest root blob of session.sqlite."""

import json
import os
import posixpath
import re
import threading
import time

from common import debug, engine

HARNESS_LEGACY = "legacy"
HARNESS_UNIFIED = "unified"
UPDATES_FILENAME = "updates.jsonl"
UPDATES_TAIL_BYTES = 4 * 1024 * 1024
STORE_FILENAME = "session.sqlite"
READ_CAP_SECONDS = 0.5
POLL_SECONDS = 0.05
TERMINAL_STATUSES = ("completed", "failed")
USER_MESSAGE = b'"user_message_chunk"'
MANIFEST_KEY = "agentHost:sessionManifest"
BLOB_KEY_PREFIX = "agentKv:blob:"
ROOT_BLOB_ID = re.compile(r"^[0-9a-f]{64}$")
SESSION_ID = re.compile(r"^[A-Za-z0-9-]{1,128}$")
ASSISTANT_MESSAGE = b'{"role":"assistant"'
SQLITE_HEADER_BYTES = 100
SQLITE_WAL_MODE = 2

# 2.x stores the Cursor engine's tool names; its hooks report the calls under Grok's own names, inputs unchanged.
UNIFIED_HOOK_TOOL_NAMES = {"Shell": "run_terminal_command", "Read": "read_file", "Grep": "grep", "Glob": "list_dir",
                           "StrReplace": "search_replace", "EditNotebook": "search_replace", "Write": "write"}
READ_ONLY_TOOLS = ("read_file", "list_dir", "grep", "web_search", "todo_write", "get_command_or_subagent_output",
                   "kill_command_or_subagent", "WebSearch", "TodoWrite", "Await", "AwaitShell")
SHELL_TOOLS = ("run_terminal_command",)
FILE_EDIT_TOOLS = ("write", "search_replace", "hashline_edit", "Delete")
FILE_EDIT_KINDS = ("edit", "delete", "move")
PATH_INPUT_KEYS = ("file_path", "path", "target_file", "target_notebook", "notebook_path")

SHELL_STARTUP_FILES = (".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".zshrc", ".zshenv",
                       ".zprofile", ".zlogin", ".zlogout")
GROK_POLICY_FILES = ("config.toml", "managed_config.toml", "requirements.toml", "sandbox.toml")
CLAUDE_SETTINGS_FILES = ("settings.json", "settings.local.json")
MCP_CONFIG_FILES = ((".cursor", "mcp.json"), (".grok", "mcp.json"), (".grok", "lsp.json"))
SYSTEM_PREFIXES = ("/etc/", "/private/etc/")
GROK_SYSTEM_DIRS = ("/etc/grok", "/private/etc/grok")
CLAUDE_MANAGED_DIRS = ("/Library/Application Support/ClaudeCode", "/etc/claude-code", "/private/etc/claude-code")
SHELL_WORD = r"""(?:"[^"]*"|'[^']*'|[^\s;&|<>()"']+)+"""
REDIRECT_TARGET = re.compile(r"(?:^|[\s;&|(])(?:\d+|&)?>>?\|?[ \t]*(" + SHELL_WORD + ")")
COMMAND_PREFIX = r"(?:(?:if|then|elif|else|while|until|do|time|sudo(?:[ \t]+-\S+)*|[{!])[ \t]+)*"
TEE_ARGUMENTS = re.compile(r"(?:^|[;&|(\n])[ \t]*" + COMMAND_PREFIX + r"tee((?:[ \t]+" + SHELL_WORD + ")+)")
# Text the shell never runs: an escaped character, a quoted string (to the end when unclosed) and a comment.
SHELL_INERT = re.compile(r"""\\.|'[^']*(?:'|\Z)|"(?:\\.|[^"\\])*(?:"|\\?\Z)|(?:^|(?<=[\s;&|()]))#[^\n]*""", re.S)
SHELL_SEPARATOR = re.compile(r"[\s<>|;&()]")
HEREDOC = re.compile(r"(?<!<)<<(?!<)")
QUOTED = re.compile(r"""^(?:"([^"]*)"|'([^']*)')$""")


def harness(transcript_path):
    """legacy for a 1.x updates.jsonl, unified for a 2.x agent transcript, else None."""
    if not isinstance(transcript_path, str) or not transcript_path:
        return None
    parts = _parts(transcript_path)
    if parts[-1] == UPDATES_FILENAME and "sessions" in parts:
        return HARNESS_LEGACY
    if "agent-host" in parts and "agent-transcripts" in parts:
        return HARNESS_UNIFIED
    return None


def grok_home(transcript_path, home):
    """$GROK_HOME as the transcript path places it, else the environment's, else ~/.grok."""
    parts = _parts(transcript_path) if isinstance(transcript_path, str) else []
    for marker, below in (("agent-host", "projects"), ("sessions", None)):
        for index in range(len(parts) - 1, 0, -1):
            if parts[index] == marker and (below is None or parts[index + 1:index + 2] == [below]):
                return os.path.normpath(os.sep.join(parts[:index]) or os.sep)
    return os.environ.get("GROK_HOME") or os.path.join(home, ".grok")


def waiting_calls(event, transcript_path, home):
    """(harness, the calls Grok has started and not finished), read under READ_CAP_SECONDS; (harness, None) when
    the record could not be read. A record that shows no call yet is read again until the cap: 2.x writes the
    step in flight a few hundred milliseconds after the card in some runs."""
    kind = harness(transcript_path)
    session_id = event.get("session_id") or event.get("sessionId")
    deadline = time.monotonic() + READ_CAP_SECONDS
    if kind == HARNESS_LEGACY:
        reader = lambda: _poll(lambda: _legacy_calls(transcript_path, session_id), deadline)  # noqa: E731
    elif kind == HARNESS_UNIFIED and isinstance(session_id, str) and SESSION_ID.match(session_id):
        store = os.path.join(grok_home(transcript_path, home), "agent-host", "sessions", session_id, STORE_FILENAME)
        reader = lambda: _poll(lambda: _unified_calls(store), deadline)  # noqa: E731
    else:
        debug.log("grok card: no session record for this transcript path")
        return kind, None
    return kind, _capped(reader, deadline)


def _poll(read_once, deadline):
    while True:
        calls = read_once()
        if calls is None or calls or time.monotonic() + POLL_SECONDS >= deadline:
            return calls
        time.sleep(POLL_SECONDS)


def _capped(read, deadline):
    result = []

    def run():
        try:
            result.append(read())
        except Exception as e:
            debug.exc("grok session record read", e)

    worker = threading.Thread(target=run)
    worker.daemon = True
    worker.start()
    worker.join(max(deadline - time.monotonic(), 0))
    if worker.is_alive():
        debug.log("grok session record read: gave up after " + str(READ_CAP_SECONDS) + "s")
        return None
    return result[0] if result else None


def _updates_tail(path):
    """Whole lines from the last UPDATES_TAIL_BYTES of updates.jsonl; the byte before the window tells a line
    boundary from a cut line."""
    with open(path, "rb") as f:
        start = max(f.seek(0, os.SEEK_END) - UPDATES_TAIL_BYTES - 1, 0)
        f.seek(start)
        raw = f.read(UPDATES_TAIL_BYTES + 1)
    if start > 0:
        raw = raw[1:] if raw[:1] == b"\n" else raw.split(b"\n", 1)[-1]
    return raw


def _legacy_calls(path, session_id):
    if not os.path.isfile(path):
        debug.log("grok card: updates.jsonl missing")
        return None
    try:
        raw = _updates_tail(path)
    except Exception as e:
        debug.exc("updates.jsonl read", e)
        return None
    return legacy_waiting_calls(raw, session_id)


def legacy_waiting_calls(raw, session_id=None):
    """The current turn's tool_call updates with no completed or failed tool_call_update after them, oldest first. A
    call an earlier turn left unfinished (the user stopped it) would otherwise hide every later card."""
    calls, finished = {}, set()
    for line in raw.split(b"\n"):
        if b'"tool_call' not in line and USER_MESSAGE not in line:
            continue
        try:
            entry = json.loads(line.decode("utf-8", "replace"))
        except Exception:
            continue
        params = entry.get("params") if engine.is_object(entry) else None
        update = params.get("update") if engine.is_object(params) else None
        if not engine.is_object(update):
            continue
        if session_id and params.get("sessionId") not in (None, session_id):
            continue
        if update.get("sessionUpdate") == "user_message_chunk":
            calls, finished = {}, set()
            continue
        if not isinstance(update.get("toolCallId"), str):
            continue
        call_id = update["toolCallId"]
        if update.get("sessionUpdate") == "tool_call":
            meta = update.get("_meta") if engine.is_object(update.get("_meta")) else {}
            tool = meta.get("x.ai/tool") if engine.is_object(meta.get("x.ai/tool")) else {}
            name = tool.get("name") if isinstance(tool.get("name"), str) else update.get("title")
            started = entry.get("timestamp_us")
            calls[call_id] = {"id": call_id, "name": name, "input": update.get("rawInput"),
                              "kind": tool.get("kind"), "read_only": tool.get("read_only"),
                              "started_ms": started // 1000 if isinstance(started, int) else None}
        elif update.get("sessionUpdate") == "tool_call_update" and update.get("status") in TERMINAL_STATUSES:
            finished.add(call_id)
    return [call for call_id, call in calls.items() if call_id not in finished]


def _store_uri(path):
    """The read-only URI that creates no file: a WAL database whose -wal or -shm is gone has no writer, and a plain
    read-only open would leave both behind."""
    import pathlib
    uri = pathlib.Path(os.path.abspath(path)).as_uri() + "?mode=ro"
    with open(path, "rb") as f:
        header = f.read(SQLITE_HEADER_BYTES)
    if len(header) == SQLITE_HEADER_BYTES and header[18] == SQLITE_WAL_MODE \
            and not (os.path.exists(path + "-wal") and os.path.exists(path + "-shm")):
        uri += "&immutable=1"
    return uri


def _unified_calls(path):
    import sqlite3
    if not os.path.isfile(path):
        debug.log("grok card: session.sqlite missing")
        return None
    try:
        con = sqlite3.connect(_store_uri(path), uri=True, timeout=READ_CAP_SECONDS)
        try:
            row = con.execute("SELECT value FROM ItemTable WHERE key = ?", (MANIFEST_KEY,)).fetchone()
            manifest = json.loads(_text(row[0])) if row else None
            root_id = manifest.get("latestRootBlobIdHex") if engine.is_object(manifest) else None
            if not isinstance(root_id, str) or not ROOT_BLOB_ID.match(root_id):
                return []
            row = con.execute("SELECT value FROM cursorDiskKV WHERE key = ?", (BLOB_KEY_PREFIX + root_id,)).fetchone()
        finally:
            con.close()
    except Exception as e:
        debug.exc("session.sqlite read", e)
        return None
    return unified_waiting_calls(row[0]) if row and row[0] else []


def unified_waiting_calls(root):
    """The tool calls of the assistant message the root blob holds inline while its step runs: the ones named in
    providerOptions.cursor.pendingToolExecutionContracts. A finished step's root holds no such message."""
    root = root if isinstance(root, bytes) else _text(root).encode("utf-8")
    decoder = json.JSONDecoder()
    calls = []
    start = root.find(ASSISTANT_MESSAGE)
    while start >= 0:
        try:
            message, _ = decoder.raw_decode(root[start:].decode("utf-8", "replace"))
        except Exception:
            message = None
        cursor = ((message.get("providerOptions") or {}).get("cursor") if engine.is_object(message) else None) or {}
        pending = cursor.get("pendingToolExecutionContracts") if engine.is_object(cursor) else None
        if engine.is_object(pending) and isinstance(message.get("content"), list):
            started = cursor.get("pendingToolCallStartedAtMs")
            for part in message["content"]:
                if not engine.is_object(part) or part.get("type") != "tool-call":
                    continue
                call_id = part.get("toolCallId")
                if isinstance(call_id, str) and call_id in pending:
                    name = UNIFIED_HOOK_TOOL_NAMES.get(part.get("toolName"), part.get("toolName"))
                    calls.append({"id": call_id, "name": name, "input": part.get("args"), "kind": None, "read_only": None,
                                  "started_ms": started if isinstance(started, int) else None})
        start = root.find(ASSISTANT_MESSAGE, start + 1)
    return calls


def _text(value):
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def _parts(path):
    return path.replace("\\", "/").split("/")


def reportable_calls(calls, cwd, home, grok_home_dir):
    """The waiting calls that may be Auto-review's, and {skip reason: count} for the rest (design A2): read-only
    tools, file edits to Grok's protected paths, and writes to Grok's own permission files always ask, unreviewed."""
    kept, skipped = [], {}
    for call in calls:
        reason = _certain_non_review(call, cwd, home, grok_home_dir)
        if reason:
            skipped[reason] = skipped.get(reason, 0) + 1
        else:
            kept.append(call)
    return kept, skipped


def _certain_non_review(call, cwd, home, grok_home_dir):
    name, tool_input = call.get("name"), call.get("input")
    if call.get("read_only") is True or name in READ_ONLY_TOOLS:
        return "read_only"
    tool_input = tool_input if engine.is_object(tool_input) else {}
    if name in FILE_EDIT_TOOLS or call.get("kind") in FILE_EDIT_KINDS:
        paths = [_absolute(tool_input.get(key), cwd, home) for key in PATH_INPUT_KEYS]
        paths = [path for path in paths if path]
        if any(_is_permission_file(path, home, grok_home_dir) for path in paths):
            return "permission_file"
        if any(_is_protected_path(path, home) for path in paths):
            return "protected_path"
    elif name in SHELL_TOOLS and isinstance(tool_input.get("command"), str):
        targets = [_absolute(target, cwd, home) for target in shell_write_targets(tool_input["command"])]
        if any(target and _is_permission_file(target, home, grok_home_dir) for target in targets):
            return "permission_file"
    return None


def _blanked(inert):
    """The same number of characters, none of which ends a word or starts a redirect; a line continuation is a space."""
    text = inert.group()
    if text[0] == "\\":
        return "  " if text == "\\\n" else "\\\0"
    return SHELL_SEPARATOR.sub("\0", text)


def shell_write_targets(command):
    """The files a shell command redirects output to or hands to tee, as written (quotes removed). Nothing in quotes,
    comments or after a heredoc starts counts, so a call that only mentions a write is still reported."""
    code = SHELL_INERT.sub(_blanked, command)
    heredoc = HEREDOC.search(code)
    if heredoc and "\n" in code[heredoc.end():]:
        code = code[:code.index("\n", heredoc.end())]
    targets = [match.span(1) for match in REDIRECT_TARGET.finditer(code)]
    for match in TEE_ARGUMENTS.finditer(code):
        words = re.compile(SHELL_WORD).finditer(code, *match.span(1))
        targets.extend(word.span() for word in words if not word.group().startswith("-"))
    return [_unquoted(command[start:end]) for start, end in targets]


def _unquoted(word):
    match = QUOTED.match(word)
    return (match.group(1) if match.group(1) is not None else match.group(2)) if match else word


def _absolute(path, cwd, home):
    if not isinstance(path, str) or not path:
        return None
    for variable in ("${HOME}", "$HOME"):
        if path.startswith(variable):
            path = home + path[len(variable):]
    if path == "~" or path.startswith(("~/", "~\\")):
        path = home + path[1:]
    if not (posixpath.isabs(path) or os.path.isabs(path)):
        if not isinstance(cwd, str) or not cwd:
            return None
        path = posixpath.join(cwd, path)
    return posixpath.normpath(path)


def _under(path, folder):
    path, folder = engine.canonical_path(path), engine.canonical_path(folder)
    return path == folder or path.startswith(folder.rstrip(os.sep) + os.sep)


def _is_permission_file(path, home, grok_home_dir):
    parts = _parts(path)
    name, parent = parts[-1], (parts[-2] if len(parts) > 1 else "")
    if name in GROK_POLICY_FILES and (parent == ".grok" or _same(posixpath.dirname(path), grok_home_dir)):
        return True
    sessions = posixpath.join(grok_home_dir, "sessions")
    if name.startswith("permission") and name.endswith(".toml") and _under(path, sessions):
        return True
    if name in CLAUDE_SETTINGS_FILES and parent == ".claude":
        return True
    return any(_under(path, folder) for folder in GROK_SYSTEM_DIRS + CLAUDE_MANAGED_DIRS)


def _is_protected_path(path, home):
    parts = _parts(path)
    pairs = list(zip(parts, parts[1:]))
    if parts[-2:] == [".git", "config"] or (".git", "hooks") in pairs[:-1] or (".grok", "hooks") in pairs[:-1]:
        return True
    if parts[-2:] in ([".cursor", "hooks.json"], [".grok", "hooks-paths"]) or (".cursor", "hooks") in pairs[:-1]:
        return True
    if parts[-1] == ".mcp.json" or tuple(parts[-2:]) in MCP_CONFIG_FILES:
        return True
    if _under(path, posixpath.join(home, ".ssh")) or any(_same(path, posixpath.join(home, name))
                                                       for name in SHELL_STARTUP_FILES + (".claude.json",)):
        return True
    return path.replace("\\", "/").startswith(SYSTEM_PREFIXES)


def _same(left, right):
    return engine.canonical_path(left) == engine.canonical_path(right)
