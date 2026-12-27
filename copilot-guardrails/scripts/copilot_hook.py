#!/usr/bin/env python3
"""Noma guardrails hook adapter for GitHub Copilot CLI.

Reads a Copilot hook event from stdin, enriches it with endpoint identity,
attaches the MCP inventory on userPromptSubmitted, and forwards it to Noma.
The backend's Copilot-native response is written unchanged by the shared
transport. Stdlib only; Python 3.6+.
"""

import functools
import json
import os
import sys
import time

# Before the common import, so its cost counts as startup.
STARTED = time.monotonic()

try:
    from common import installed_config, credentials, directory, debug, engine, timing, transport
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from common import installed_config, credentials, directory, debug, engine, timing, transport

import copilot_transcript
from copilot_mcp_discovery import copilot_home, discover_copilot

timing.start(STARTED)


KEYCHAIN_SERVICE = "noma-guardrails"
# equals .version in .plugin/plugin.json; CI enforces it
HOOK_VERSION = "1.7.2"
timing.mark("hook_version", HOOK_VERSION)
HOOKS_PATH = "/github-copilot/v1/hooks"
HOOKS_PATH_V2 = "/github-copilot/v2/hooks"
DEBUG_LOG_FILENAME = "copilot-guardrails-debug.log"
SKILL_FINGERPRINT_BUDGET_SECONDS = 0.2
# Branded before the import-time config load so its debug lines land in this hook's log.
debug.set_log_filename(DEBUG_LOG_FILENAME)
installed_config.apply_installed_env()
NOMA_API_URL = transport.api_url()

_PLUGIN_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read_jsonc(path):
    """Parse a JSONC file (JSON with full-line `//` comments), or None. Only
    lines whose first non-whitespace is `//` are dropped, so `//` inside string
    values (e.g. URLs) is untouched. Never raises."""
    try:
        with open(path) as f:
            raw = f.read()
    except Exception as e:
        debug.exc("copilot config read " + str(path), e)
        return None
    kept = [line for line in raw.splitlines() if not line.lstrip().startswith("//")]
    try:
        return json.loads("\n".join(kept))
    except Exception as e:
        debug.exc("copilot config parse " + str(path), e)
        return None


def account_login():
    """The logged-in GitHub account from <copilot home>/config.json, or "".

    Copilot hook events carry no user identity. The loggedInUsers shape is
    undocumented, so it is parsed defensively (strings, {login/user/email}
    objects, or a map keyed by login) and used only when it names exactly one
    account. Only that field is read - config.json may hold auth state.

    Copilot writes config.json as JSONC (leading `//` comment lines), which
    stdlib json cannot parse, so full-line comments are stripped first. Even
    when present the identity is a GitHub login, not an email - Copilot never
    hands the hook an email.
    """
    home = os.environ.get("HOME") or os.path.expanduser("~")
    doc = _read_jsonc(os.path.join(copilot_home(home), "config.json"))
    users = doc.get("loggedInUsers") if engine.is_object(doc) else None
    if engine.is_object(users):
        entries = list(users.keys())
    elif isinstance(users, list):
        entries = users
    else:
        entries = []
    logins = []
    for entry in entries:
        login = entry
        if engine.is_object(entry):
            login = entry.get("login") or entry.get("user") or entry.get("email")
        if isinstance(login, str) and login != "" and login not in logins:
            logins.append(login)
    return logins[0] if len(logins) == 1 else ""


def plugin_version():
    """The installed plugin's manifest version, or "" (never raises)."""
    manifest = engine.read_json(os.path.join(_PLUGIN_ROOT, ".plugin", "plugin.json"))
    version = manifest.get("version") if engine.is_object(manifest) else None
    return version if isinstance(version, str) else ""


# A model record missing from this window costs only that event's model: AI-DR fills it from the session's prompt.
SESSION_TAIL_BYTES = 1024 * 1024
SESSION_LOG_FILENAME = "events.jsonl"
PROVIDERS_FILENAME = "providers.json"
# Root-agent session records naming the model in use, and the data key holding it.
MODEL_KEYS = {
    "session.usage_record": "model",
    "session.auto_mode_resolved": "chosenModel",
    "session.model_change": "newModel",
    "session.resume": "selectedModel",
    "assistant.message": "model",
}
# Records naming the model the user selected: "<provider>/<model>" for a model saved in providers.json.
SELECTION_KEYS = {
    "session.start": "selectedModel",
    "session.resume": "selectedModel",
    "session.model_change": "newModel",
}
USAGE_RECORD = "session.usage_record"
# session.start is the log's first record: once the tail misses a selection, only this much of the head is read.
HEAD_BYTES = 64 * 1024
# A sub-agent's usage marks itself with initiator "sub-agent" (github/copilot-cli#5518). source "agent" is not a
# marker: it is the root's model change on selecting a custom agent.
_SUBAGENT_MARKERS = (("initiator", "sub-agent"),)
# The record types that can still supply each fact.
_FACT_TYPES = (
    ("model", frozenset(MODEL_KEYS)),
    ("selected_model", frozenset(SELECTION_KEYS)),
    ("github_hosted", frozenset(SELECTION_KEYS) | {USAGE_RECORD}),
)
_RECORD_TYPES = frozenset(MODEL_KEYS) | frozenset(SELECTION_KEYS)
# Byte prefilter: only lines naming a still-needed type are parsed.
_TYPE_MARKERS = dict((name, ('"' + name + '"').encode("utf-8")) for name in _RECORD_TYPES)


def transcript_tail(transcript_path):
    """The tail agentStop reads its last message from, or None when it cannot be read."""
    try:
        return copilot_transcript.transcript_tail(transcript_path)
    except Exception as e:
        debug.exc("transcript read " + str(transcript_path), e)
        return None


def last_assistant_message(transcript_path, raw=None):
    """Final response text from Copilot's session events.jsonl (raw: its tail, when already read): agentStop
    hands the hook only its path. Tool-call-only turns carry content "" and are skipped."""
    if raw is None:
        raw = transcript_tail(transcript_path)
    if raw is None:
        return ""
    # JSONL delimits on LF only; str.splitlines() would also break on U+2028/U+2029
    # inside a message.
    lines = raw.decode("utf-8", "replace").split("\n")
    for line in reversed(lines):
        try:
            entry = json.loads(line)
        except Exception:
            continue
        if not engine.is_object(entry) or entry.get("type") != "assistant.message":
            continue
        data = entry.get("data")
        content = data.get("content") if engine.is_object(data) else None
        if isinstance(content, str) and content != "":
            return content
    debug.log("transcript has no assistant text " + str(transcript_path))
    return ""


def _agent_stop_transcript(event):
    """The transcript agentStop reads its last message and denials from, or None for other events."""
    path = event.get("transcriptPath")
    if event.get("hookEventName") != "agentStop" or not isinstance(path, str) or path == "":
        return None
    return path


def add_last_assistant_message(event, raw=None):
    """raw: the transcript's tail, when already read."""
    if event.get("stop_hook_active") is True:
        return event
    existing = event.get("lastAssistantMessage")
    if isinstance(existing, str) and existing != "":
        return event
    path = event.get("transcriptPath")
    if not isinstance(path, str) or path == "":
        return event
    message = last_assistant_message(path, raw)
    if message:
        event["lastAssistantMessage"] = message
    return event


def add_builtin_monitor_denials(event, raw=None):
    """Attach the Assisted Permissions denials of the turn this agentStop closes, so they reach Noma
    in agentStop's own request. raw: the transcript's tail, when already read."""
    # Imported here so every other event skips its load time.
    import copilot_builtin_monitor
    denials = copilot_builtin_monitor.judge_denials(event, raw)
    if denials:
        event[copilot_builtin_monitor.DENIALS_FIELD] = denials


def _session_log(event, home):
    """The session's events.jsonl: transcriptPath when it names one, else
    <copilot home>/session-state/<sessionId>/events.jsonl, else ""."""
    transcript = event.get("transcriptPath")
    if isinstance(transcript, str) and os.path.basename(transcript) == SESSION_LOG_FILENAME \
            and os.path.isfile(transcript):
        return transcript
    session_id = event.get("sessionId")
    if not isinstance(session_id, str) or session_id in ("", ".", "..") \
            or os.path.basename(session_id) != session_id:
        return ""
    return _copilot_file(home, "session-state", session_id, SESSION_LOG_FILENAME) or ""


def _copilot_file(home, *parts):
    """The first existing file under the Copilot home candidates, else None. Current Copilot keeps
    everything in ~/.copilot even when XDG_CONFIG_HOME is set (older versions used the XDG path)."""
    homes = [copilot_home(home)]
    if not os.environ.get("COPILOT_HOME"):
        homes.append(os.path.join(home, ".copilot"))
    for base in homes:
        path = os.path.join(base, *parts)
        if os.path.isfile(path):
            return path
    return None


def _is_subagent_record(entry, data):
    """Sub-agent records carry a top-level agentId, or mark themselves in data; the root agent's do neither."""
    return bool(entry.get("agentId")) or any(_data_value(data, key) == value for key, value in _SUBAGENT_MARKERS)


def _data_value(data, key):
    value = data.get(key)
    if value is None and engine.is_object(data.get("usage")):
        value = data["usage"].get(key)
    return value


def _string(value):
    return value if isinstance(value, str) and value != "" else None


def _root_records(raw, wanted):
    """(type, data) of the root agent's records in raw, newest first. wanted() names the record types still
    needed and is asked again for every line; only lines naming one of them are parsed, never message content."""
    for line in reversed(raw.split(b"\n")):
        types = wanted()
        if not types:
            return
        if not any(_TYPE_MARKERS[name] in line for name in types):
            continue
        try:
            entry = json.loads(line.decode("utf-8", "replace"))
        except Exception:
            continue
        entry_type = entry.get("type") if engine.is_object(entry) else None
        data = entry.get("data") if isinstance(entry_type, str) and entry_type in types else None
        if engine.is_object(data) and not _is_subagent_record(entry, data):
            yield entry_type, data


def _read_providers(home):
    """The parsed providers config (COPILOT_PROVIDERS_CONFIG, else providers.json in the Copilot home), or None."""
    path = os.environ.get("COPILOT_PROVIDERS_CONFIG")
    if not path and home:
        path = _copilot_file(home, PROVIDERS_FILENAME)
    if not path:
        debug.log("no providers config")
        return None
    return _read_jsonc(os.path.expanduser(path))


class SavedProviders(object):
    """The providers config of one hook run, read at most once and only for a selection holding "/".
    home None stands for no config, so no selection names a saved provider."""

    def __init__(self, home):
        self._home = home
        self._doc = None
        self._loaded = home is None

    def base_url(self, selection):
        """baseUrl of the saved provider a "<provider>/<model>" selection names: None when it names none (a
        GitHub model id can hold "/" too), "" when that provider has no baseUrl."""
        if not isinstance(selection, str) or "/" not in selection:
            return None
        if not self._loaded:
            self._loaded = True
            self._doc = _read_providers(self._home)
        return _provider_base_url(self._doc, selection.split("/", 1)[0])

    def model_id(self, selection):
        """The model id of a selection: the part after "<provider>/" only when that provider is saved."""
        return selection.split("/", 1)[1] if self.base_url(selection) is not None else selection


def session_facts(raw, providers=None):
    """{model, selected_model, github_hosted} from the newest root-agent records in a session log tail; a key
    is absent when no record names it. model is the model in use, "" after a switch to Auto; selected_model is the user's selection,
    "<provider>/<model>" for a model saved in providers.json; github_hosted tells whether the session runs on
    GitHub's model routing (Copilot 1.0.129 gives such selections a providerRouting object and such usage
    records a provider object; own-key ones get neither)."""
    providers = providers or SavedProviders(None)
    facts = {}

    def wanted():
        return frozenset().union(*(types for key, types in _FACT_TYPES if key not in facts))

    for entry_type, data in _root_records(raw, wanted):
        if "model" not in facts and entry_type in MODEL_KEYS:
            model = _string(_data_value(data, MODEL_KEYS[entry_type]))
            if model == "auto":
                # A switch to Auto: "" tells AI-DR the model is unknown until Copilot records the one it resolved.
                facts["model"] = ""
            elif model:
                facts["model"] = providers.model_id(model) if entry_type in SELECTION_KEYS else model
        if "selected_model" not in facts and entry_type in SELECTION_KEYS:
            selected = _string(data.get(SELECTION_KEYS[entry_type]))
            if selected:
                facts["selected_model"] = selected
        if "github_hosted" not in facts and entry_type == USAGE_RECORD:
            facts["github_hosted"] = engine.is_object(_data_value(data, "provider"))
        elif "github_hosted" not in facts and entry_type in SELECTION_KEYS:
            facts["github_hosted"] = engine.is_object(data.get("providerRouting"))
    return facts


def _head_facts(log, providers):
    """session_facts of the session.start record at the head of the log."""
    with open(log, "rb") as f:
        head = f.read(HEAD_BYTES)
    for entry_type, data in _root_records(head.rsplit(b"\n", 1)[0], lambda: frozenset(["session.start"])):
        return session_facts(json.dumps({"type": entry_type, "data": data}).encode("utf-8"), providers)
    return {}


@timing.span("session_log")
def read_session_log(event, home, providers, transcript=None):
    """session_facts for the event's session; {} when there is no log. The log's tail is read once (transcript:
    agentStop's tail of the transcript, when already read), and its head when the tail misses the selection or
    the routing; the head's selection counts only when the tail's model is that selection's model. With no model
    record in the tail, the model is the one the user selected in the tail, "" for Auto."""
    log, facts = "", {}
    try:
        log = _session_log(event, home)
        if not log:
            debug.log("no session log")
            return facts
        if transcript is not None and log == event.get("transcriptPath"):
            raw, window = transcript, copilot_transcript.TRANSCRIPT_TAIL_BYTES
        else:
            raw, window = copilot_transcript.transcript_tail(log, SESSION_TAIL_BYTES), SESSION_TAIL_BYTES
        facts = session_facts(raw, providers)
        if ("selected_model" not in facts or "github_hosted" not in facts) and os.path.getsize(log) > window:
            head = _head_facts(log, providers)
            # A /model switch can sit between head and tail: the head counts only while the tail runs its model.
            if facts.get("model") and facts["model"] == providers.model_id(head.get("selected_model") or ""):
                for key in ("selected_model", "github_hosted"):
                    if key in head:
                        facts.setdefault(key, head[key])
        selected = providers.model_id(facts.get("selected_model") or "")
        if "model" not in facts and selected:
            facts["model"] = "" if selected == "auto" else selected
    except Exception as e:
        debug.exc("session log read " + str(log), e)
    return facts


def _provider_base_url(doc, provider):
    """baseUrl of the named provider in a providers config: None when it is not defined there,
    "" when it is defined without one."""
    entries = doc.get("providers") if engine.is_object(doc) else doc
    if engine.is_object(entries):
        entries = [dict(entry, name=name) for name, entry in entries.items() if engine.is_object(entry)]
    if not isinstance(entries, list):
        return None
    for entry in entries:
        if engine.is_object(entry) and entry.get("name") == provider:
            url = entry.get("baseUrl")
            return url if isinstance(url, str) else ""
    return None


def llm_base_url(facts, providers):
    """The baseUrl of the saved provider the session's selected model names, NoLlmBaseUrl.DEFAULT when the
    session runs on GitHub's model routing, NoLlmBaseUrl.NOT_RESOLVED in every other case (a saved provider
    without a baseUrl included: "default" stands for GitHub's routing only)."""
    url = providers.base_url(facts.get("selected_model"))
    if url:
        return url
    if url is None and facts.get("github_hosted") is True:
        return engine.NoLlmBaseUrl.DEFAULT
    return engine.NoLlmBaseUrl.NOT_RESOLVED


def normalize(event, argv_event):
    """Fill in hookEventName from the hooks.json argv hint when the payload
    lacks it."""
    if "hookEventName" not in event and argv_event:
        event["hookEventName"] = argv_event
    return event


@timing.span("identity")
def enrich(event):
    """On userPromptSubmitted, username is the global git user.email when set
    (Copilot never exposes an account email), else the logged-in GitHub login,
    else the OS user; userIdv2 is the OS directory email, else the
    OS user (a GitHub login is never an email). Every other event carries the OS user, which starts no
    process: Noma attributes it to the username of its session's prompt."""
    os_user = (engine.USERNAME_SOURCE_OS_USER, functools.lru_cache(maxsize=None)(credentials.current_user))
    if event.get("hookEventName") == "userPromptSubmitted":
        sources = ((engine.USERNAME_SOURCE_GIT, credentials.git_email),
                   (engine.USERNAME_SOURCE_AGENT_ACCOUNT, account_login), os_user)
        identity_sources = ((directory.LOOKUP, directory.directory_identity), os_user)
    else:
        sources = identity_sources = (os_user,)
    engine.add_user_id_v2(event, *engine.resolve_identity(identity_sources, "userIdv2"))
    return engine.enrich_identity(event, *engine.resolve_identity(sources))


@timing.span("skill_fingerprints")
def add_skill_fingerprints(event, home):
    """Fingerprints of the skill folders the tool call invokes or touches."""
    try:
        # Imported here so every other event skips its load time.
        import copilot_skills
        deadline = time.monotonic() + SKILL_FINGERPRINT_BUDGET_SECONDS
        fingerprints = copilot_skills.tool_call_fingerprints(event, home, copilot_home(home), deadline)
    except Exception as e:
        debug.exc("skill fingerprints", e)
        return
    debug.log("skill fingerprints: " + str(len(fingerprints)))
    if fingerprints:
        event["skill_content_fingerprints"] = fingerprints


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

    event = normalize(event, sys.argv[1] if len(sys.argv) > 1 else None)
    home = os.environ.get("HOME") or os.path.expanduser("~")
    providers = SavedProviders(home)
    # agentStop's last message, its denials and the session's model share one read of the transcript.
    stop_transcript = _agent_stop_transcript(event)
    transcript = transcript_tail(stop_transcript) if stop_transcript else None
    facts = read_session_log(event, home, providers, transcript)

    if event.get("hookEventName") == "userPromptSubmitted":
        debug.log("event userPromptSubmitted; building MCP inventory")
        payload = enrich(engine.build_payload(event, discover_copilot, home, event.get("cwd", "")))
        debug.log("MCP inventory: " + str(len(payload.get("mcp_artifacts") or [])) + " artifact(s)")
    else:
        debug.log("event " + str(event.get("hookEventName")) + "; no inventory")
        if event.get("hookEventName") == "agentStop":
            event = add_last_assistant_message(event, transcript)
            add_builtin_monitor_denials(event, transcript)
        elif event.get("hookEventName") == "preToolUse":
            add_skill_fingerprints(event, home)
        payload = enrich(event)

    if "model" in facts:
        payload["model"] = facts["model"]
    engine.add_llm_base_url(payload, lambda: llm_base_url(facts, providers))
    payload["hookVersion"] = HOOK_VERSION
    version = plugin_version()
    if version:
        payload["pluginVersion"] = version

    with timing.span("serialize"):
        payload_str = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if key_scope == credentials.KeyScope.DATA_COLLECTOR_KEY:
        return transport.post(payload_str, api_key, NOMA_API_URL, HOOKS_PATH_V2, scheme="")
    return transport.post(payload_str, api_key, NOMA_API_URL, HOOKS_PATH)


if __name__ == "__main__":
    sys.exit(main())
