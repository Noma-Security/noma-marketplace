#!/usr/bin/env python3
"""Noma guardrails hook adapter for Codex.

Reads a Codex hook event from stdin, enriches it with endpoint identity, builds
the MCP-server inventory on UserPromptSubmit, and forwards it to Noma. The
backend returns the Codex-native hook response, which is written unchanged by
the shared transport. Stdlib only; Python 3.6+.
"""

import base64
import functools
import hashlib
import json
import os
import re
import sys
import time

# Before the common import, so its cost counts as startup.
STARTED = time.monotonic()

try:
    import tomllib
except ImportError:  # Python < 3.11: the top-level line scan below is the fallback
    tomllib = None

try:
    from common import installed_config, credentials, directory, debug, engine, timing, transport
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from common import installed_config, credentials, directory, debug, engine, timing, transport

from codex_mcp_discovery import (
    CODEX_CONFIG_FILENAME, _codex_home, _read_doc, _system_config_path, collect_codex_artifacts,
)

NoLlmBaseUrl = engine.NoLlmBaseUrl
timing.start(STARTED)

KEYCHAIN_SERVICE = "noma-guardrails"
# equals .version in .codex-plugin/plugin.json; CI enforces it
HOOK_VERSION = "2.9.0"
timing.mark("hook_version", HOOK_VERSION)
HOOKS_PATH = "/codex/v1/hooks"
HOOKS_PATH_V2 = "/codex/v2/hooks"
DEBUG_LOG_FILENAME = "codex-guardrails-debug.log"
# Wall-clock cap on finding and hashing the skill folders of one event; later folders go unsent.
SKILL_FINGERPRINT_BUDGET_SECONDS = 0.2
# An MCP call's arguments are not read for skill paths, so the hook skips the work.
MCP_TOOL_PREFIX = "mcp__"
# Branded before the import-time config load so its debug lines land in this hook's log.
debug.set_log_filename(DEBUG_LOG_FILENAME)
installed_config.apply_installed_env()
NOMA_API_URL = transport.api_url()
AUTH_FILENAME = "auth.json"
AUTH_MAX_BYTES = 64 * 1024
CONFIG_MAX_BYTES = 256 * 1024
# cli_auth_credentials_store is a top-level key; a line scan avoids needing tomllib (3.11+).
CREDENTIALS_STORE_RE = re.compile(r'^\s*cli_auth_credentials_store\s*=\s*["\']([^"\']*)["\']')
TOML_TABLE_HEADER_RE = re.compile(r'^\s*\[')
KEYRING_STORES = ("keyring", "auto")
# macOS is excluded: Codex's keychain item is ACL-bound to the codex binary, so a
# `security -w` read from the hook can raise an authorization dialog on every event.
# Windows is excluded: the keyring crate refuses blobs over 2560 bytes and Codex adds
# no chunking, so a ChatGPT token document never lands in the Credential Manager.
KEYRING_PLATFORMS = ("linux",)
# How Codex (codex-rs/login/src/auth/storage.rs) keys its keyring entry: service
# KEYRING_SERVICE, account "cli|" + sha256(canonical CODEX_HOME)[:16].
KEYRING_SERVICE = "Codex Auth"
CODEX_KEYRING_ACCOUNT_PREFIX = "cli|"

OPENAI_PROVIDER = "openai"
OSS_PROVIDERS = ("ollama", "lmstudio")
SESSION_META_MAX_BYTES = 1024 * 1024

# Codex reports auto-review (guardian) denials only as the denied call's tool output in the
# session transcript (codex-rs/prompts/src/guardian_instructions.rs, render_guardian_rejection).
AUTO_REVIEW_DENIALS_EVENT = "NomaAutoReviewDenials"
TRANSCRIPT_ONLY_EVENTS = ("SubagentStop", "Interrupt")
REVIEWER_DENIAL_PREFIX = "This action was rejected due to unacceptable risk."
REVIEWER_NETWORK_DENIAL = "automatic approval review denied the action"
REASON_LABEL = "Reason: "
AUTO_REVIEWERS = ("auto_review", "guardian_subagent")
TRANSCRIPT_WINDOW_BYTES = 4 * 1024 * 1024
MAX_DENIALS = 50
# Codex caps Interrupt hooks at 3 s; this still leaves each transport attempt MIN_ATTEMPT_SECONDS after startup.
INTERRUPT_BUDGET_SECONDS = 2.7
TURN_START_EVENTS = ("task_started", "turn_started")
TURN_END_EVENTS = ("task_complete", "turn_complete", "turn_aborted")
CALL_ITEMS = ("function_call", "custom_tool_call")
OUTPUT_ITEMS = ("function_call_output", "custom_tool_call_output")
TRANSCRIPT_LINE_HINTS = (b"turn_context", b"_started", b"_complete", b"turn_aborted", b"function_call", b"tool_call")
MCP_PREFIX = "mcp__"
# Code mode (every current model's tool_mode) runs tools from a JavaScript `exec` call. The nested call
# ids PreToolUse reports never reach the transcript, so a code-mode denial anchors on the `exec` call.
CODE_MODE_TOOL = "exec"
CODE_MODE_SCRIPT_ERROR = "Script error:"
CODE_MODE_SCRIPT_FAILED = "Script failed"
CODE_MODE_REJECTION_RE = re.compile(
    r'Rejected\(\\*"(This action was rejected due to unacceptable risk\.|' + REVIEWER_NETWORK_DENIAL + ")")
CODE_MODE_REASON_RE = re.compile(r'(?:\\+n|\n)Reason: (.*?)(?:\\+n|\n|\\*"\)|$)', re.S)
CODE_MODE_FAILED_TOOL_RE = re.compile(r"([A-Za-z_][\w.]*) failed:")
CODE_MODE_EXEC_CMD_RE = re.compile(r'exec_command\(\s*\{\s*cmd\s*:\s*("(?:[^"\\]|\\.)*")(?=\s*[,}])')
CODE_MODE_EXEC_CALL_RE = re.compile(r"\bexec_command\s*\(")
CODE_MODE_HOOK_NAMES = {"exec_command": "Bash", "apply_patch": "apply_patch"}
DENIAL_CONTEXT_FIELDS = ("session_id", "turn_id", "cwd", "model", "permission_mode", "transcript_path",
                         "agent_id", "agent_type", "username", "username_source", "userIdv2", "userIdv2Source",
                         "hostname", "hook_version", "llm_base_url")

def _jwt_claims(token):
    """Unverified payload of a JWT, or None. Verification is not needed: the
    token was issued to this user and is read for the email claim only."""
    try:
        segment = token.split(".")[1]
        padded = segment + "=" * (-len(segment) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except Exception as e:
        debug.exc("id_token decode", e)
        return None
    return claims if isinstance(claims, dict) else None


def _keyring_account(codex_home):
    digest = hashlib.sha256(os.path.realpath(codex_home).encode("utf-8")).hexdigest()
    return CODEX_KEYRING_ACCOUNT_PREFIX + digest[:16]


def _keyring_auth(codex_home):
    """auth.json content from the OS credential store, or None."""
    raw = credentials.read_store_entry(KEYRING_SERVICE, _keyring_account(codex_home))
    if not raw:
        return None
    try:
        doc = json.loads(raw)
    except Exception as e:
        debug.exc("keyring auth parse", e)
        return None
    if not isinstance(doc, dict):
        return None
    debug.log("codex auth read from OS credential store")
    return doc


def _email_from_auth(doc):
    tokens = doc.get("tokens") if isinstance(doc, dict) else None
    id_token = tokens.get("id_token") if isinstance(tokens, dict) else None
    claims = _jwt_claims(id_token) if isinstance(id_token, str) else None
    email = claims.get("email") if claims else None
    return email if isinstance(email, str) else ""


def _scan_credentials_store(text):
    """Top-level cli_auth_credentials_store from TOML text without a parser, or
    None. Strings (basic with backslash escapes, literal, and both multiline
    forms), comments and array nesting are tracked so their contents are never
    read as a table header or as the key."""
    quote = None
    depth = 0
    for line in text.splitlines():
        if quote is None and depth == 0:
            if TOML_TABLE_HEADER_RE.match(line):
                return None  # top-level keys end at the first [table]
            match = CREDENTIALS_STORE_RE.match(line)
            if match:
                return match.group(1)
        i = 0
        while i < len(line):
            char = line[i]
            if quote:
                if char == "\\" and quote[0] == '"':
                    i += 1  # escaped character never closes the string
                elif line.startswith(quote, i):
                    i += len(quote) - 1
                    quote = None
            elif line.startswith('"""', i) or line.startswith("'''", i):
                quote = line[i:i + 3]
                i += 2
            elif char in ("'", '"'):
                quote = char
            elif char == "#":
                break
            elif char == "[":
                depth += 1
            elif char == "]":
                depth = max(depth - 1, 0)
            i += 1
        if quote in ("'", '"'):
            quote = None  # single-line strings cannot continue past the line
    return None


def _read_credentials_store(path):
    """cli_auth_credentials_store from one config.toml, or None when the file is
    missing, unreadable or does not set it. tomllib when available, else a scan."""
    try:
        with open(path, "rb") as f:
            raw = f.read(CONFIG_MAX_BYTES)
    except Exception as e:
        debug.exc("config.toml read " + str(path), e)
        return None
    text = raw.decode("utf-8", "replace")
    if tomllib is not None:
        try:
            value = tomllib.loads(text).get("cli_auth_credentials_store")
            return value if isinstance(value, str) and value != "" else None
        except Exception as e:
            debug.exc("config.toml parse " + str(path), e)
    return _scan_credentials_store(text)


def _credentials_store(codex_home):
    """Effective cli_auth_credentials_store: the user config wins over the system
    layer (/etc/codex/config.toml); "file" is Codex's default when neither sets it.
    Project configs cannot set credential settings, so they are not read."""
    paths = [os.path.join(codex_home, CODEX_CONFIG_FILENAME), _system_config_path()]
    for path in paths:
        if path and os.path.exists(path):
            value = _read_credentials_store(path)
            if value is not None:
                return value
    return "file"


def account_email():
    """The logged-in ChatGPT account's email, or "".

    Codex hook events carry no user identity, so the id_token email claim is
    the closest stable one. Read from $CODEX_HOME/auth.json; the OS credential
    store is consulted only on KEYRING_PLATFORMS and only when Codex is
    configured to use it, so file-mode machines never touch the keychain. Only
    the email claim is used - the document holds live tokens.
    """
    home = os.environ.get("HOME") or os.path.expanduser("~")
    codex_home = _codex_home(home)
    email = _email_from_auth(engine.read_json(os.path.join(codex_home, AUTH_FILENAME), AUTH_MAX_BYTES))
    if not email and sys.platform in KEYRING_PLATFORMS and _credentials_store(codex_home) in KEYRING_STORES:
        email = _email_from_auth(_keyring_auth(codex_home))
    return email


def _session_provider(transcript_path):
    """The provider id Codex resolved for this session, from session_meta (the rollout's
    first line), or "". It already reflects requirements, CLI flags and profiles."""
    if not isinstance(transcript_path, str) or transcript_path == "":
        return ""
    try:
        with open(transcript_path, "rb") as f:
            line = f.readline(SESSION_META_MAX_BYTES)
        provider = json.loads(line.decode("utf-8", "replace"))["payload"]["model_provider"]
    except Exception as e:
        debug.exc("session_meta read", e)
        return ""
    return provider if isinstance(provider, str) else ""


def _machine_config_paths():
    """(system config, managed config, requirements) paths of Codex's machine-wide config.

    MCP discovery's system path is unset on Windows, where Codex reads %ProgramData%\\OpenAI\\Codex,
    has no managed_config.toml, and lets a policy registry value relocate requirements.toml."""
    system_config = _system_config_path()
    if system_config:
        system_dir = os.path.dirname(system_config)
        return (system_config, os.path.join(system_dir, "managed_config.toml"),
                os.path.join(system_dir, "requirements.toml"))
    system_dir = os.path.join(os.environ.get("ProgramData") or r"C:\ProgramData", "OpenAI", "Codex")
    requirements = os.path.join(system_dir, "requirements.toml")
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\OpenAI\Codex", 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            relocated = winreg.QueryValueEx(key, "RequirementsPath")[0]
        if isinstance(relocated, str) and relocated:
            requirements = relocated
    except Exception:
        pass  # not Windows, or the value is not set
    return os.path.join(system_dir, CODEX_CONFIG_FILENAME), "", requirements


def llm_base_url(event):
    """Base URL configured for this Codex session, NoLlmBaseUrl.DEFAULT when none is set and
    Codex calls its provider's built-in endpoint, or NoLlmBaseUrl.NOT_RESOLVED when that cannot
    be told: a config file is there but could not be read or parsed, or the session's provider
    is defined nowhere this hook reads.

    Codex ignores the OPENAI_BASE_URL environment variable; the provider comes from its
    config layers and the URL from that provider's definition. Later layers win:
    system config, user config, managed config; requirements.toml pins over all of them
    (_machine_config_paths has the Windows locations).
    A project's .codex/config.toml is not read: Codex ignores these keys there (openai/codex#20098).
    The files are parsed with tomllib, so on Python < 3.11 any existing config file gives NOT_RESOLVED.
    ponytail: --profile files, -c overrides and the macOS MDM config payload are not read;
    session_meta still names the provider they select."""
    home = os.environ.get("HOME") or os.path.expanduser("~")
    codex_home = _codex_home(home)
    system_config, managed_config, requirements_path = _machine_config_paths()
    docs = [_read_doc(path) for path in (
        system_config, os.path.join(codex_home, CODEX_CONFIG_FILENAME), managed_config, requirements_path)]
    if not all(ok for _, ok in docs):
        return NoLlmBaseUrl.NOT_RESOLVED
    layers = [doc or {} for doc, _ in docs]
    requirements = layers.pop()
    config, providers = {}, {}
    for layer in layers:
        if engine.is_object(layer.get("model_providers")):
            for name, definition in layer["model_providers"].items():
                # Codex merges a provider's table across layers; requirements replace it.
                if engine.is_object(definition) and engine.is_object(providers.get(name)):
                    definition = dict(providers[name], **definition)
                providers[name] = definition
        config.update(layer)
    if engine.is_object(requirements.get("model_providers")):
        providers.update(requirements["model_providers"])

    provider = _session_provider(event.get("transcript_path"))
    for candidate in (requirements.get("model_provider"), config.get("model_provider"), OPENAI_PROVIDER):
        if not provider and isinstance(candidate, str):
            provider = candidate
    if provider == OPENAI_PROVIDER:
        return config.get("openai_base_url") or NoLlmBaseUrl.DEFAULT
    if provider in OSS_PROVIDERS:
        # Built in: Codex ignores a config entry with this id and takes the URL from the env.
        return os.environ.get("CODEX_OSS_BASE_URL") or NoLlmBaseUrl.DEFAULT
    definition = providers.get(provider)
    if not engine.is_object(definition):
        return NoLlmBaseUrl.NOT_RESOLVED
    return definition.get("base_url") or NoLlmBaseUrl.DEFAULT


def _event_cwd(event):
    cwd = event.get("cwd")
    if not isinstance(cwd, str) or cwd == "":
        cwd = os.getcwd()
    return cwd


@timing.span("identity")
def enrich(event):
    """On UserPromptSubmit, username is the ChatGPT account email when logged in,
    else the global git user.email, else the OS username; userIdv2 is
    the OS directory email, else the account email, else the OS username. Every other event
    carries the OS username, which reads no file and starts no process: Noma
    attributes it to the username of its session's prompt."""
    os_user = (engine.USERNAME_SOURCE_OS_USER, functools.lru_cache(maxsize=None)(credentials.current_user))
    if event.get("hook_event_name") == "UserPromptSubmit":
        account = (engine.USERNAME_SOURCE_AGENT_ACCOUNT, functools.lru_cache(maxsize=None)(account_email))
        sources = (account, (engine.USERNAME_SOURCE_GIT, credentials.git_email), os_user)
        identity_sources = ((directory.LOOKUP, directory.directory_identity), account, os_user)
    else:
        sources = identity_sources = (os_user,)
    engine.add_user_id_v2(event, *engine.resolve_identity(identity_sources, "userIdv2"))
    return engine.enrich_identity(event, *engine.resolve_identity(sources))


@timing.span("inventory")
def add_mcp_artifacts(event):
    """Attach a complete MCP inventory; omission preserves the cached inventory."""
    cwd = _event_cwd(event)
    home = os.environ.get("HOME") or os.path.expanduser("~")
    artifacts, complete = collect_codex_artifacts(home, cwd)
    timing.mark("inventory_artifacts", len(artifacts))
    if complete:
        event["mcp_artifacts"] = artifacts
    else:
        event.pop("mcp_artifacts", None)
    return event


def reports_skills(event):
    """A tool call that can touch a skill's files, or a prompt that can mention a skill as "$name"."""
    hook_event_name = event.get("hook_event_name")
    if hook_event_name == "PreToolUse":
        return not str(event.get("tool_name")).startswith(MCP_TOOL_PREFIX)
    prompt = event.get("prompt")
    return hook_event_name == "UserPromptSubmit" and isinstance(prompt, str) and "$" in prompt


@timing.span("skill_fingerprints")
def add_skill_fingerprints(event):
    """Fingerprints of the skill folders the event's tool call touches or its prompt mentions."""
    try:
        # Imported here so every other event skips its load time.
        import codex_skills
        home = os.environ.get("HOME") or os.path.expanduser("~")
        deadline = time.monotonic() + SKILL_FINGERPRINT_BUDGET_SECONDS
        if event.get("hook_event_name") == "UserPromptSubmit":
            field, value = "invoked_skills", codex_skills.prompt_skills(event, home, _codex_home(home), deadline)
        else:
            field = "skill_content_fingerprints"
            value = codex_skills.tool_call_fingerprints(event, home, _codex_home(home), deadline)
    except Exception as e:
        debug.exc("skill fingerprints", e)
        return
    debug.log("skill fingerprints: " + str(len(value)) + " " + field)
    if value:
        event[field] = value


def _transcript_window(path):
    """Whole JSONL lines from the end of the transcript, at most TRANSCRIPT_WINDOW_BYTES.
    One byte before the window is read to tell a line boundary from a cut line."""
    with open(path, "rb") as f:
        start = max(f.seek(0, os.SEEK_END) - TRANSCRIPT_WINDOW_BYTES - 1, 0)
        f.seek(start)
        raw = f.read()
    if start > 0:
        raw = raw[1:] if raw[:1] == b"\n" else raw.split(b"\n", 1)[-1]
    return raw


def _turn_marker(kind, payload):
    """(starts the turn, turn id) for a turn boundary line, else None."""
    if kind == "turn_context":
        return False, payload.get("turn_id")
    if kind == "event_msg" and payload.get("type") in TURN_START_EVENTS:
        return True, payload.get("turn_id")
    if kind == "event_msg" and payload.get("type") in TURN_END_EVENTS:
        return False, payload.get("turn_id")
    return None


def turn_records(raw, turn_id):
    """The (type, payload) transcript records of one turn, oldest first, and whether its start was
    in the window. Reads backwards and stops at the turn's start or at another turn's marker."""
    records = []
    for line in reversed(raw.split(b"\n")):
        if not any(hint in line for hint in TRANSCRIPT_LINE_HINTS):
            continue
        try:
            entry = json.loads(line.decode("utf-8", "replace"))
        except Exception:
            continue
        payload = entry.get("payload") if engine.is_object(entry) else None
        if not engine.is_object(payload):
            continue
        kind = entry.get("type")
        marker = _turn_marker(kind, payload)
        if marker and isinstance(marker[1], str) and marker[1] and marker[1] != turn_id:
            return records[::-1], False
        records.append((kind, payload))
        if marker and marker[0] and marker[1] == turn_id:
            return records[::-1], True
    return records[::-1], False


def _output_text(output):
    if isinstance(output, str):
        return output
    if isinstance(output, list):
        return "".join(item.get("text", "") for item in output
                       if engine.is_object(item) and isinstance(item.get("text"), str))
    return ""


def denial_reason(output):
    """The reviewer's rationale when the tool output is an auto-review denial ("" when it gave
    none), else None. Only the start of the whole output counts, so printed text never matches."""
    text = _output_text(output)
    if text.startswith(REVIEWER_DENIAL_PREFIX):
        rest = text[len(REVIEWER_DENIAL_PREFIX):].lstrip("\n")
        return rest[len(REASON_LABEL):].split("\n", 1)[0].strip() if rest.startswith(REASON_LABEL) else ""
    if text.strip() == REVIEWER_NETWORK_DENIAL:
        return ""
    return None


def _code_mode_error(output):
    """Codex's own error for a failed script, never text the script printed before it."""
    if isinstance(output, list):
        texts = [item.get("text") for item in output if engine.is_object(item) and isinstance(item.get("text"), str)]
        if len(texts) >= 2 and texts[0].startswith(CODE_MODE_SCRIPT_FAILED) and texts[-1].startswith(CODE_MODE_SCRIPT_ERROR):
            return texts[-1]
        return None
    if isinstance(output, str) and output.startswith(CODE_MODE_SCRIPT_FAILED):
        start = output.rfind(CODE_MODE_SCRIPT_ERROR)
        return output[start:] if start >= 0 else None
    return None


def code_mode_denial(output):
    """(nested tool, rationale) when a code-mode script failed on an auto-review denial, else None.
    Code mode records only the outer `exec` call; a nested call's rejection is Debug-escaped inside
    the script error, e.g. `exec_command failed: ... Rejected(\\"This action ...\\\\nReason: ...`."""
    error = _code_mode_error(output)
    if error is None:
        return None
    rejection = CODE_MODE_REJECTION_RE.search(error)
    if rejection is None:
        return None
    tool = CODE_MODE_FAILED_TOOL_RE.search(error, 0, rejection.start())
    if rejection.group(1) == REVIEWER_NETWORK_DENIAL:
        return (tool.group(1) if tool else ""), ""
    reason = CODE_MODE_REASON_RE.match(error, rejection.end())
    rationale = re.sub(r'\\+(["\\])', r"\1", reason.group(1)).strip() if reason else ""
    return (tool.group(1) if tool else ""), rationale


def code_mode_hook_tool(nested, call):
    """(tool_name, tool_input) for a nested call of a code-mode script, shaped like its PreToolUse
    where the script source allows; otherwise the script itself is the input."""
    script = call.get("input") if isinstance(call.get("input"), str) else ""
    if nested == "exec_command":
        # The error does not name the failed call, so a command is named only when every call runs the same one.
        commands = set()
        for literal in CODE_MODE_EXEC_CMD_RE.findall(script):
            try:
                command = json.loads(literal)
            except Exception:
                command = None
            commands.add(command if isinstance(command, str) else None)
        if len(commands) == 1 and None not in commands and \
                len(CODE_MODE_EXEC_CALL_RE.findall(script)) == len(CODE_MODE_EXEC_CMD_RE.findall(script)):
            return "Bash", {"command": commands.pop()}
        return "Bash", script
    return CODE_MODE_HOOK_NAMES.get(nested, nested or CODE_MODE_TOOL), script


def _json_or_raw(raw):
    if not isinstance(raw, str) or raw.strip() == "":
        return {}
    try:
        return json.loads(raw)
    except Exception:
        return raw


def hook_tool(call):
    """(tool_name, tool_input) as Codex shapes them for PreToolUse (codex-rs/core/src/tools/handlers)."""
    name = call.get("name") if isinstance(call.get("name"), str) else ""
    if call.get("type") == "custom_tool_call":
        raw = call.get("input") if isinstance(call.get("input"), str) else ""
        return name, ({"command": raw} if name == "apply_patch" else raw)
    args = _json_or_raw(call.get("arguments"))
    if name == "exec_command" and engine.is_object(args) and isinstance(args.get("cmd"), str):
        return "Bash", {"command": args["cmd"]}
    namespace = call.get("namespace")
    if isinstance(namespace, str) and namespace:
        name = namespace.rstrip("_") + "__" + name.lstrip("_")
        return (name if name.startswith(MCP_PREFIX) else MCP_PREFIX + name), args
    return name, args


def find_auto_review_denials(records, turn_id):
    """Denials in a turn's records. A turn whose context names another reviewer has none; a turn
    whose context line is outside the window relies on the denial text alone."""
    reviewer = None
    calls = {}
    denials = []
    unmatched = 0
    for kind, payload in records:
        if kind == "turn_context" and payload.get("turn_id") == turn_id:
            reviewer = payload.get("approvals_reviewer")
            continue
        call_id = payload.get("call_id")
        if kind != "response_item" or not isinstance(call_id, str) or not call_id:
            continue
        if payload.get("type") in CALL_ITEMS:
            calls[call_id] = payload
            continue
        if payload.get("type") not in OUTPUT_ITEMS:
            continue
        call = calls.get(call_id)
        if call is not None and call.get("type") == "custom_tool_call" and call.get("name") == CODE_MODE_TOOL:
            found = code_mode_denial(payload.get("output"))
            if found is None:
                continue
            nested, reason = found
            tool_name, tool_input = code_mode_hook_tool(nested, call)
        else:
            reason = denial_reason(payload.get("output"))
            if reason is None:
                continue
            if call is None:
                unmatched += 1
                continue
            tool_name, tool_input = hook_tool(call)
        denial = {"tool_use_id": call_id, "tool_name": tool_name, "tool_input": tool_input, "turn_id": turn_id}
        if reason:
            denial["reason"] = reason
        denials.append(denial)
    if reviewer is not None and reviewer not in AUTO_REVIEWERS:
        return []
    if unmatched:
        debug.log("auto-review denials without their call in the window: " + str(unmatched))
    return denials[:MAX_DENIALS]


@timing.span("auto_review")
def auto_review_denials(event):
    """Auto-review denials of the turn this turn-end event closes, read from its transcript."""
    key = "agent_transcript_path" if event.get("hook_event_name") == "SubagentStop" else "transcript_path"
    path, turn_id = event.get(key), event.get("turn_id")
    if not isinstance(path, str) or not path or not isinstance(turn_id, str) or not turn_id:
        return []
    try:
        raw = _transcript_window(path)
    except Exception as e:
        debug.exc("transcript read", e)
        return []
    records, started = turn_records(raw, turn_id)
    if not started:
        debug.log("turn start not in the transcript window")
    denials = find_auto_review_denials(records, turn_id)
    timing.mark("auto_review_denials", len(denials))
    return denials


def _remaining(total_seconds):
    return total_seconds - (time.monotonic() - STARTED)


def send_auto_review_denials(event, denials, api_key, key_scope, budget_seconds):
    """POST the denials as one NomaAutoReviewDenials event; the response is never printed, so the
    carrying hook's own stdout stays the only thing Codex reads."""
    payload = {key: event[key] for key in DENIAL_CONTEXT_FIELDS if key in event}
    payload.update(hook_event_name=AUTO_REVIEW_DENIALS_EVENT, source_hook_event_name=event.get("hook_event_name"),
                   denials=denials, hook_version=HOOK_VERSION)
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    debug.log("sending " + str(len(denials)) + " auto-review denial(s)")
    discard = lambda response: None  # noqa: E731
    if key_scope == credentials.KeyScope.DATA_COLLECTOR_KEY:
        return transport.post(body, api_key, NOMA_API_URL, HOOKS_PATH_V2, scheme="", on_response=discard,
                              budget_seconds=budget_seconds)
    return transport.post(body, api_key, NOMA_API_URL, HOOKS_PATH, on_response=discard,
                          budget_seconds=budget_seconds)


def main():
    api_key, key_scope = credentials.resolve_api_key(KEYCHAIN_SERVICE, NOMA_API_URL)
    if not api_key:
        debug.log("no API key resolved; nothing to send")
        return 0

    raw = engine.read_stdin()
    try:
        with timing.span("stdin"):
            event = json.loads(raw)
    except Exception as e:
        debug.exc("stdin JSON parse", e)
        return 0
    if not isinstance(event, dict):
        debug.log("stdin JSON is not an object; nothing to send")
        return 0

    event["hook_version"] = HOOK_VERSION
    hook_event_name = event.get("hook_event_name")

    if hook_event_name in TRANSCRIPT_ONLY_EVENTS:
        # The backend has no use for these events themselves, only for the denials of their turn.
        denials = auto_review_denials(event)
        if not denials:
            return 0
        budget = INTERRUPT_BUDGET_SECONDS if hook_event_name == "Interrupt" else transport.BUDGET_SECONDS
        return send_auto_review_denials(enrich(event), denials, api_key, key_scope, _remaining(budget))

    if reports_skills(event):
        add_skill_fingerprints(event)

    if hook_event_name == "UserPromptSubmit":
        # Prompt only: resolving it parses the Codex config, and the backend keeps it for
        # the session's other events.
        engine.add_llm_base_url(event, lambda: llm_base_url(event))
        debug.log("event UserPromptSubmit; building MCP inventory")
        event = add_mcp_artifacts(event)

    event = enrich(event)
    with timing.span("serialize"):
        payload = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
    if key_scope == credentials.KeyScope.DATA_COLLECTOR_KEY:
        rc = transport.post(payload, api_key, NOMA_API_URL, HOOKS_PATH_V2, scheme="")
    else:
        rc = transport.post(payload, api_key, NOMA_API_URL, HOOKS_PATH)
    if hook_event_name == "Stop":
        denials = auto_review_denials(event)
        if denials:
            send_auto_review_denials(event, denials, api_key, key_scope, _remaining(transport.BUDGET_SECONDS))
    return rc


if __name__ == "__main__":
    sys.exit(main())
