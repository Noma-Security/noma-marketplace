#!/usr/bin/env python3
"""Noma guardrails - unified cross-OS Claude Code hook.

One entry point for every hook event, invoked via uv so a single Python
implementation replaces the old per-OS bash and PowerShell hooks:

    uv run --no-project hook.py        # reads the hook event JSON on stdin

It resolves the API key from the environment or the OS credential store,
enriches the event with host/user, builds the MCP-server inventory on
UserPromptSubmit, and POSTs the result to the Noma hooks endpoint. The
credential-store reads and the POST live in the vendored common package
(credentials/transport); this file is just the per-event orchestration.

Stdlib only, no f-strings/annotations - runs on any python3 (the vendored
common package carries the same constraint; see common/).
"""

import collections
import functools
import json
import os
import re
import sys
import time

# Before the common import, so its cost counts as startup.
STARTED = time.monotonic()

try:
    from common import installed_config, engine, credentials, directory, transport, debug, redaction, timing
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from common import installed_config, engine, credentials, directory, transport, debug, redaction, timing

from mcp_discovery import MANAGED_SETTINGS_PATHS, discover_claude_code

NoLlmBaseUrl = engine.NoLlmBaseUrl
timing.start(STARTED)

# Noma-specific config, passed into the generic common/ package so it stays
# agent-agnostic.
KEYCHAIN_SERVICE = "noma-guardrails"
# equals .version in .claude-plugin/plugin.json; CI enforces it
HOOK_VERSION = "2.10.29"
timing.mark("hook_version", HOOK_VERSION)
HOOKS_PATH = "/claude/v1/hooks"
HOOKS_PATH_V2 = "/claude/v2/hooks"
DEBUG_LOG_FILENAME = "claude-code-guardrails-debug.log"
MAX_INSTRUCTIONS_BYTES = 256 * 1024
# Claude Code kills a hook at the 30 s timeout hooks.json sets; the rest covers uv startup and exit.
HOOK_BUDGET_SECONDS = 27
SKILL_TOOL_NAME = "Skill"
# The Skill call waits on hashing, which stops here and keeps only the folders it finished.
SKILL_FINGERPRINT_BUDGET_SECONDS = 0.2
# Events that report the session's git remote URL, and the event key holding the directory it is read from.
GIT_REMOTE_CWD_KEYS = {"UserPromptSubmit": "cwd", "CwdChanged": "new_cwd"}
# Branded before the import-time config load so its debug lines land in this hook's log.
debug.set_log_filename(DEBUG_LOG_FILENAME)
installed_config.apply_installed_env()
NOMA_API_URL = transport.api_url()
# Claude Code picks its LLM provider from the CLAUDE_CODE_USE_* flags alone, in this
# order, and each provider reads only its own base-URL variable (verified on 2.1.310).
LLM_BASE_URL_VARS = (
    ("CLAUDE_CODE_USE_BEDROCK", "ANTHROPIC_BEDROCK_BASE_URL"),
    ("CLAUDE_CODE_USE_FOUNDRY", "ANTHROPIC_FOUNDRY_BASE_URL"),
    ("CLAUDE_CODE_USE_ANTHROPIC_AWS", "ANTHROPIC_AWS_BASE_URL"),
    ("CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD", "ANTHROPIC_GOOGLE_CLOUD_BASE_URL"),
    ("CLAUDE_CODE_USE_MANTLE", "ANTHROPIC_BEDROCK_MANTLE_BASE_URL"),
    ("CLAUDE_CODE_USE_VERTEX", "ANTHROPIC_VERTEX_BASE_URL"),
)
ENV_TRUTHY = ("1", "true", "yes", "on")
# Claude Code reads a settings file whole; a larger one is not a settings file.
SETTINGS_MAX_BYTES = 1024 * 1024
# Anthropic's own API host. The Claude desktop app sets ANTHROPIC_BASE_URL to it, so it is the default endpoint.
DEFAULT_LLM_HOST = "api.anthropic.com"

# A record longer than a window hides the older replies, so a miss widens the read once.
MODEL_TAIL_WINDOWS = (256 * 1024, 4 * 1024 * 1024)
# Claude Code writes its own notices (errors, interrupts) as assistant records with this model.
SYNTHETIC_MODEL = "<synthetic>"
# Transcript records naming a model, and the key of the object holding it.
MODEL_HOLDERS = {"assistant": "message", "api-request": "params"}
AGENT_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
# Claude Code's subagent meta file is about 300 bytes.
SUBAGENT_META_MAX_BYTES = 64 * 1024


def account_email():
    """The logged-in Claude account's email from ~/.claude.json, or "".

    Claude Code hook events carry no user identity, so the account email
    (oauthAccount.emailAddress) is the closest stable one. Only that single
    field is read - the file's top level holds unrelated, sensitive state.
    """
    home = os.environ.get("HOME") or os.path.expanduser("~")
    doc = engine.read_json(os.path.join(home, ".claude.json"))
    account = doc.get("oauthAccount") if isinstance(doc, dict) else None
    email = account.get("emailAddress") if isinstance(account, dict) else None
    return email if isinstance(email, str) else ""


def llm_base_url(env=None):
    """Base URL Claude Code is configured to call, or NoLlmBaseUrl.DEFAULT when none is set
    (or Anthropic's own host is) and it calls its provider's default host.

    Read from the environment on every event: the settings `env` block lands there and
    an edit applies mid-session."""
    env = os.environ if env is None else env
    url_var = "ANTHROPIC_BASE_URL"
    for flag, var in LLM_BASE_URL_VARS:
        if (env.get(flag) or "").strip().lower() in ENV_TRUTHY:
            url_var = var
            break
    url = env.get(url_var)
    if not url or redaction.clean_url(url) == DEFAULT_LLM_HOST:
        return NoLlmBaseUrl.DEFAULT
    return url


def _settings_doc(path):
    """(the settings file's object, whether the file was read); an absent file reads as an empty object."""
    if not path:
        return {}, False
    try:
        os.stat(path)
    except FileNotFoundError:
        return {}, True
    except OSError as e:
        debug.exc("settings " + path, e)
        return {}, False
    doc = engine.read_json(path, SETTINGS_MAX_BYTES)
    if not engine.is_object(doc):
        return {}, False
    return doc, True


def _settings_env(path):
    """(the settings file's string env values, whether the file was read); an absent file reads as an empty env."""
    doc, read = _settings_doc(path)
    env = doc.get("env")
    if not engine.is_object(env):
        return {}, read
    return {key: value for key, value in env.items() if isinstance(key, str) and isinstance(value, str)}, True


def settings_files(cwd):
    """(Claude Code's settings files for a session in cwd: user, server-pushed, project, local project, managed;
    {project file: the folders its "/" Read rules start from}). Claude Code 2.1.310 read the session folder's two
    project files and, from any folder of a repository, the local file of its root (the main checkout's for a linked
    worktree), with that file's "/" rules starting from the session folder. A file that is a user or managed file as
    well, as in a session in the home folder, is no project file: unread, it has to send no file."""
    home = os.environ.get("HOME") or os.path.expanduser("~")
    config_dir = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(home, ".claude")
    user = [os.path.join(config_dir, "settings.json"), os.path.join(config_dir, "remote-settings.json")]
    managed_files = []
    for managed in MANAGED_SETTINGS_PATHS:
        drop_in = os.path.join(os.path.dirname(managed), "managed-settings.d")
        try:
            names = sorted(name for name in os.listdir(drop_in) if name.lower().endswith(".json"))
        except OSError:
            names = []
        managed_files += [managed] + [os.path.join(drop_in, name) for name in names]
    if os.name == "nt":
        import wsl_hook
        managed_files += wsl_hook.windows_managed_settings_files()
    roots = [root for root in (os.environ.get("CLAUDE_PROJECT_DIR"), cwd) if root]
    project = project_settings_files(roots)
    for root in roots:
        repository = engine.git_repository_root(root)
        if repository:
            project.setdefault(os.path.join(repository, ".claude", "settings.local.json"), roots)
    taken = {engine.canonical_path(path) for path in user + managed_files}
    for path in [path for path in project if engine.canonical_path(path) in taken]:
        del project[path]
    return user + list(project) + managed_files, project


def project_settings_files(roots):
    """{settings file of a project root: [the root]}, in Claude Code's order."""
    return collections.OrderedDict((os.path.join(root, ".claude", name), [root])
                                   for root in roots if root for name in ("settings.json", "settings.local.json"))


def read_deny_rules(paths, project_files):
    """(pattern, project root or None) of each Read deny rule in the settings files, "" for a bare Read: Claude Code
    attaches no mentioned file one of them covers. project_files gives, for a project's own settings file, the
    folders its "/" patterns start from. None when a user or managed file could not be read, so no file is sent on a
    guess; a project file that could not be read counts as empty, as Claude Code skips it and a repository can commit
    one. Rules given on the command line are not seen."""
    rules = []
    for path in paths:
        doc, read = _settings_doc(path)
        anchors = project_files.get(path)
        if not read and anchors is None:
            return None
        permissions = doc.get("permissions")
        deny = permissions.get("deny") if engine.is_object(permissions) else None
        for rule in deny if isinstance(deny, list) else []:
            if rule == "Read":
                pattern = ""
            elif isinstance(rule, str) and rule.startswith("Read(") and rule.endswith(")"):
                pattern = rule[len("Read("):-1]
            else:
                continue
            rules += [(pattern, root) for root in anchors or [None]]
    return rules


def wsl_llm_base_url(wsl, local_cwd):
    """llm_base_url for Claude Code inside WSL: its environment never reaches this Windows process, so the base URL
    comes from the env blocks of its settings files, in Claude Code's precedence. A shell export is not seen.
    NOT_RESOLVED instead of DEFAULT when a settings file could not be read."""
    import wsl_hook
    env, unread = {}, False
    for path in wsl_hook.settings_files(wsl, local_cwd):
        values, read = _settings_env(path)
        env.update(values)
        unread = unread or not read
    url = llm_base_url(env)
    return NoLlmBaseUrl.NOT_RESOLVED if unread and url is NoLlmBaseUrl.DEFAULT else url


@timing.span("identity")
def enrich(payload, prompt=False):
    """Add hostname/username to the payload dict (best-effort, never raises).

    username is the Claude account email when the user is logged in, else the
    OS username. On a prompt, userIdv2 puts the OS directory email first;
    other events carry the OS username, so they start no directory process. A WSL
    session takes the Windows user's identity too."""
    account = (engine.USERNAME_SOURCE_AGENT_ACCOUNT, functools.lru_cache(maxsize=None)(account_email))
    os_user = (engine.USERNAME_SOURCE_OS_USER, functools.lru_cache(maxsize=None)(credentials.current_user))
    if prompt:
        identity_sources = ((directory.LOOKUP, directory.directory_identity), account, os_user)
    else:
        identity_sources = (os_user,)
    engine.add_user_id_v2(payload, *engine.resolve_identity(identity_sources, "userIdv2"))
    return engine.enrich_identity(payload, *engine.resolve_identity((account, os_user)))


def transcript_file(event):
    """The transcript of the agent the event fired in: the session's transcript_path, or inside a
    subagent (agent_id set) its own <transcript without .jsonl>/subagents/agent-<agent_id>.jsonl."""
    path = event.get("transcript_path")
    agent_id = event.get("agent_id")
    if not isinstance(path, str) or path == "":
        return ""
    if not agent_id:
        return path
    if not isinstance(agent_id, str) or not AGENT_ID.match(agent_id):
        return ""
    return os.path.join(os.path.splitext(path)[0], "subagents", "agent-" + agent_id + ".jsonl")


def _tail(path, limit):
    """Whole JSONL records from the end of the file, at most limit bytes, and whether that is the whole file.
    One byte before the window is read to tell a record boundary from a cut record."""
    with open(path, "rb") as f:
        start = max(f.seek(0, os.SEEK_END) - limit - 1, 0)
        f.seek(start)
        raw = f.read()
    if start > 0:
        raw = raw[1:] if raw[:1] == b"\n" else raw.split(b"\n", 1)[-1]
    return raw, start == 0


def _newest_model(raw):
    """The model of the newest reply (assistant message.model) or model call (api-request params.model,
    written before the call, so it covers a subagent's first tool call; Claude Code 2.1.308+)."""
    for line in reversed(raw.split(b"\n")):
        if b'"assistant"' not in line and b'"api-request"' not in line:
            continue
        try:
            entry = json.loads(line.decode("utf-8", "replace"))
        except Exception:
            continue
        entry_type = entry.get("type") if engine.is_object(entry) else None
        holder = entry.get(MODEL_HOLDERS[entry_type]) if isinstance(entry_type, str) and entry_type in MODEL_HOLDERS else None
        model = holder.get("model") if engine.is_object(holder) else None
        if isinstance(model, str) and model != "" and model != SYNTHETIC_MODEL:
            return model
    return ""


def transcript_model(event):
    """The model of the agent's newest model call in its transcript, or "". Only each record's model key is
    read, never its content."""
    path = transcript_file(event)
    if not path or not os.path.isfile(path):
        return ""
    try:
        for limit in MODEL_TAIL_WINDOWS:
            raw, whole = _tail(path, limit)
            model = _newest_model(raw)
            if model or whole:
                return model
    except Exception as e:
        debug.exc("transcript read " + str(path), e)
    return ""


def subagent_meta_model(event):
    """The model in the subagent's <transcript>/subagents/agent-<agent_id>.meta.json (Claude Code 2.1.330+), or "".
    Older versions leave it out or write the requested alias (`haiku`, `inherit`) instead of a model id."""
    path = transcript_file(event)
    if not event.get("agent_id") or not path.endswith(".jsonl"):
        return ""
    meta = engine.read_json(path[: -len(".jsonl")] + ".meta.json", SUBAGENT_META_MAX_BYTES)
    model = meta.get("model") if engine.is_object(meta) else None
    # ponytail: an alias has no "-" and a model id does; a known-alias list if a model id ever lacks one.
    return model if isinstance(model, str) and "-" in model else ""


def event_model(event):
    """The model to add to the event, or "". Noma keeps a session's current model from SessionStart (`model`)
    and PostModelSwitch (`to_model`), so main-agent events send none. Every subagent event sends the
    subagent's own: from its meta file, else from its transcript."""
    if event.get("agent_id"):
        with timing.span("transcript_tail"):
            return subagent_meta_model(event) or transcript_model(event)
    return ""


def invokes_skill(event):
    """A model Skill call, or a prompt typed as "/name args", which loads each skill it starts with."""
    hook_event_name = event.get("hook_event_name")
    if hook_event_name == "PreToolUse":
        return event.get("tool_name") == SKILL_TOOL_NAME
    prompt = event.get("prompt")
    return hook_event_name == "UserPromptSubmit" and isinstance(prompt, str) and prompt.startswith("/")


@timing.span("skill_fingerprints")
def add_skill_fingerprints(event):
    """Fingerprints of every folder each invoked skill may be; the malicious_skill policy matches on them."""
    try:
        # Imported here so every event other than a Skill call skips its load time.
        import skill_resolution
        home = os.environ.get("HOME") or os.path.expanduser("~")
        deadline = time.monotonic() + SKILL_FINGERPRINT_BUDGET_SECONDS
        if event.get("hook_event_name") == "UserPromptSubmit":
            field, value = "invoked_skills", skill_resolution.typed_skills(event, home, deadline)
        else:
            fingerprints = skill_resolution.invoked_skill_fingerprints(event, home, deadline)
            field, value = "skill_content_fingerprints", fingerprints
    except Exception as e:
        debug.exc("skill fingerprints", e)
        return
    debug.log("skill fingerprints: " + str(len(value)) + " " + field)
    if value:
        event[field] = value


@timing.span("git_remote")
def add_git_remote_url(event, wsl):
    """The session's git remote URL, which Noma stores on the session and on its later events."""
    try:
        # Imported here so every other event skips its load time.
        from common import git_remote
        cwd = event.get(GIT_REMOTE_CWD_KEYS[event.get("hook_event_name")]) or event.get("cwd")
        if wsl is not None:
            cwd = wsl.to_windows(cwd)
            # An unknown distro maps a distro path to "": keep the session's URL rather than clear it.
            if not cwd:
                return
        url = git_remote.remote_url(cwd)
    except Exception as e:
        debug.exc("git remote url", e)
        return
    debug.log("git remote url: " + ("unreadable" if url is None else "yes" if url else "no"))
    # "" clears the session's URL when it leaves a repository; an absent field (an unreadable config, an error here,
    # an HTTP hook) keeps it.
    if url is not None:
        event["git_remote_url"] = url


@timing.span("mentioned_files")
def add_mentioned_files(event, wsl):
    """The text of the files the prompt attaches with @-mentions: Claude Code sends it to the model with the prompt
    and fires no tool hook for it."""
    try:
        # Imported here so every other event skips its load time.
        import prompt_mentions
        if wsl is None:
            home = os.environ.get("HOME") or os.path.expanduser("~")
            deny = lambda: read_deny_rules(*settings_files(event.get("cwd")))  # noqa: E731
            files = prompt_mentions.mentioned_files(event.get("prompt"), event.get("cwd"), home, deny)
        else:
            import wsl_hook
            local_cwd = wsl.to_windows(event.get("cwd")) if event.get("cwd") else None
            roots = [wsl_hook.project_root(local_cwd, wsl.to_windows)] if local_cwd else []
            deny = lambda: read_deny_rules(wsl_hook.settings_files(wsl, local_cwd),  # noqa: E731
                                           project_settings_files(roots))
            files = prompt_mentions.mentioned_files(event.get("prompt"), event.get("cwd"), None, deny, wsl.to_windows)
    except Exception as e:
        debug.exc("mentioned files", e)
        return
    debug.log("mentioned files: " + str(len(files)))
    if files:
        event["mentioned_files"] = files


def add_prompt_images(event, wsl):
    """The bytes of the images the prompt attaches: Claude Code sends them to the model and names only their files."""
    attachments = event.get("attachments")
    if not isinstance(attachments, list) or not attachments:
        return 0
    try:
        with timing.span("prompt_images"):
            # Imported here so every other event skips its load time.
            from common import prompt_images
            count = prompt_images.add_image_data(attachments, wsl.to_windows if wsl is not None else None)
    except Exception as e:
        debug.exc("prompt images", e)
        return 0
    debug.log("prompt images: " + str(count))
    return count


def with_inventory(event, local, wsl):
    """The event plus the per-scope MCP inventory; the engine degrades to the event alone if discovery turns up
    nothing. A WSL event is discovered from the distro's files and reports their Linux paths. With the distro
    unknown, or its user's home unknown or unreadable, it sends no inventory, which the backend reads as "config
    unknown"; an empty one would claim no servers are configured."""
    debug.log("event UserPromptSubmit; building MCP inventory")
    if wsl is None:
        home = os.environ.get("HOME") or os.path.expanduser("~")
        payload = engine.build_payload(event, discover_claude_code, home, os.getcwd())
    else:
        import wsl_hook
        payload = wsl_hook.with_inventory(event, local, wsl)
    debug.log("MCP inventory: " + str(len(payload.get("mcp_artifacts") or [])) + " artifact(s)")
    return payload


def main():
    api_key, key_scope = credentials.resolve_api_key(KEYCHAIN_SERVICE, NOMA_API_URL)
    if not api_key:
        # Degrade quietly: with no key there's nothing to send, and a hook must
        # never surface an error in the user's session. Do nothing, exit clean.
        debug.log("no API key resolved (env/settings/credential store); nothing to send")
        return 0

    raw = engine.read_stdin()
    debug.log("read " + str(len(raw)) + " bytes from stdin")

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

    # Cursor runs Claude Code hooks alongside its own; Noma's Cursor hook reports its events.
    if event is not None and event.get("cursor_version"):
        debug.log("event " + str(event.get("hook_event_name")) + " from Cursor; skipped")
        return 0
    # Grok Build runs Claude Code plugins' hooks too; Noma's Grok hook reports its events. A Claude Code session that
    # only inherited Grok's variables has another session id.
    grok_session = os.environ.get("GROK_HOOK_EVENT") and os.environ.get("GROK_SESSION_ID")
    if grok_session and event is not None and event.get("session_id") == grok_session:
        debug.log("event " + str(event.get("hook_event_name")) + " from Grok Build; skipped")
        return 0

    wsl, local = None, event
    # Only Windows Python receives events from Claude Code inside WSL, so other platforms never load the WSL code.
    if event is not None and sys.platform == "win32":
        import wsl_hook
        wsl = wsl_hook.detect(event)
        if wsl is not None:
            local = wsl_hook.local_view(event, wsl)
    if event is not None:
        if wsl is None:
            engine.add_llm_base_url(event, llm_base_url)
        else:
            engine.add_llm_base_url(event, lambda: wsl_llm_base_url(wsl, local.get("cwd")))

    model = event_model(local) if event is not None else ""
    if model:
        event["model"] = model

    if (event is not None and event.get("hook_event_name") == "InstructionsLoaded"
            and event.get("file_content") is None):
        content = engine.read_text_file(local.get("file_path"), MAX_INSTRUCTIONS_BYTES)
        if content is not None:
            event["file_content"] = content

    # The resolver reads the Windows user's skill folders, never a WSL distro's, so a WSL event carries none.
    if event is not None and wsl is None and invokes_skill(event):
        add_skill_fingerprints(event)

    if event is not None and event.get("hook_event_name") in GIT_REMOTE_CWD_KEYS:
        add_git_remote_url(event, wsl)

    if event is not None and event.get("hook_event_name") == "UserPromptSubmit":
        add_mentioned_files(event, wsl)
        add_prompt_images(event, wsl)
        payload = enrich(with_inventory(event, local, wsl), prompt=True)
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

    budget = HOOK_BUDGET_SECONDS - (time.monotonic() - STARTED)
    if key_scope == credentials.KeyScope.DATA_COLLECTOR_KEY:
        return transport.post(payload_str, api_key, NOMA_API_URL, HOOKS_PATH_V2, scheme="", budget_seconds=budget)
    return transport.post(payload_str, api_key, NOMA_API_URL, HOOKS_PATH, budget_seconds=budget)


if __name__ == "__main__":
    sys.exit(main())
