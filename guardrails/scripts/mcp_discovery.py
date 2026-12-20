#!/usr/bin/env python3
"""Claude Code MCP discovery for the guardrails plugin.

The Claude Code specifics (which files at which scopes) live here; the generic
engine (redaction, allowlist, artifact schema, I/O) lives in the vendored
common package. The discoverer is imported by hook.py on UserPromptSubmit.

Stdlib only, no f-strings/annotations — runs on any python3.
"""

import os
import re
import sys
from urllib.parse import urlsplit, urlunsplit

try:
    from common import engine, debug, mcp_utils, redaction, timing
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from common import engine, debug, mcp_utils, redaction, timing


# Path module for comparisons only (filesystem access stays on os.path).
# Module-level so tests can repoint it to ntpath and exercise the Windows
# comparison semantics on any host.
_PATH_CMP = os.path


# Enterprise-deployed config by OS (macOS, Linux, Windows) — the first path that
# exists wins. Windows uses %PROGRAMDATA% (system-wide, drive-independent) under
# ClaudeCode/. Module-level so tests can repoint them.
_PROGRAMDATA = os.environ.get("PROGRAMDATA") or "C:\\ProgramData"

MANAGED_MCP_PATHS = [
    "/Library/Application Support/ClaudeCode/managed-mcp.json",     # macOS
    "/etc/claude-code/managed-mcp.json",                           # Linux
    os.path.join(_PROGRAMDATA, "ClaudeCode", "managed-mcp.json"),  # Windows
]
MANAGED_SETTINGS_PATHS = [
    "/Library/Application Support/ClaudeCode/managed-settings.json",     # macOS
    "/etc/claude-code/managed-settings.json",                          # Linux
    os.path.join(_PROGRAMDATA, "ClaudeCode", "managed-settings.json"),  # Windows
]


# Claude Code holds both a plugin's plugin.json and a marketplace's
# marketplace.json under a .claude-plugin subdirectory.
_CLAUDE_PLUGIN_DIR = ".claude-plugin"


# The Claude desktop app (macOS) keeps each Code-tab session's state, including the
# claude.ai connectors it attached, under this directory; the CLI it spawns names the file
# through these environment variables. Other OSes' layouts are unverified, so only macOS reads it.
_DESKTOP_SESSIONS_DIR = os.path.join("Library", "Application Support", "Claude", "claude-code-sessions")
_DESKTOP_ENTRYPOINT = "claude-desktop"
_DESKTOP_SESSION_MAX_BYTES = 16 * 1024 * 1024
# One path segment: the ids name a file under the sessions dir and must not escape it.
_SESSION_PATH_PART_RE = re.compile(r"^[A-Za-z0-9_-]+\Z")
# Longer urls are skipped, not masked: secret masking is superlinear on long strings.
_CONNECTOR_URL_MAX = 2048
# The name after a path segment's leading "@"; it stops at the next delimiter, so scans stay linear.
_SEGMENT_NAME_RE = re.compile(r"[^/?#:@]*")


# --- discovery helpers -------------------------------------------------------

def _first_existing(paths):
    """The first path in the list that exists on disk, or None."""
    for path in paths:
        if engine.file_exists(path):
            return path
    return None


def _same_path(left, right):
    r"""True when two spellings name the same directory.

    On Windows one directory has many valid spellings, and the two sides of
    our lookups really do spell it differently: Claude Code keys .claude.json
    projects (and plugin projectPath) with forward slashes
    (C:/Users/x/proj) while the hook's cwd arrives from the OS with
    backslashes (C:\Users\x\proj); case may differ too. Comparing them as raw
    strings therefore reports "project not in config" and silently drops its
    servers from the inventory. engine.canonical_path folds separators and
    casing; both are no-ops on POSIX.
    """
    return engine.canonical_path(left, _PATH_CMP) == engine.canonical_path(right, _PATH_CMP)


def _unmapped(path):
    return path


def _wsl():
    # Imported only for a WSL event, so a native event never loads it.
    from common import wsl
    return wsl


def _key_names_root(key, project_root, to_local):
    """True when a config key names project_root; a key mapped from a WSL distro is compared by wsl.names_directory."""
    if not isinstance(key, str):
        return False
    if to_local is _unmapped:
        return _same_path(key, project_root)
    return _wsl().names_directory(to_local(key), project_root, _same_path)


def _managed_paths(paths, to_local):
    """The managed config paths to try; for a WSL event only the Windows ones."""
    if to_local is _unmapped:
        return paths
    return _wsl().windows_paths(paths)


def _project_entry(projects, project_root, to_local=_unmapped):
    """The projects[...] entry for one candidate root, or {} when absent. to_local maps a key to the path
    this process uses for the same directory (a WSL distro's /home/... keys, see common/wsl.py)."""
    entry = projects.get(project_root)
    if not engine.is_object(entry):
        # An exact-key miss does not mean the project is absent: on Windows
        # the key and the root spell the same directory differently (see _same_path).
        for project_key in projects:
            if _key_names_root(project_key, project_root, to_local):
                entry = projects[project_key]
                break
    return entry if engine.is_object(entry) else {}


def _claude_json_candidates(home, project_root, to_local=_unmapped):
    """User- and local-scope servers from ~/.claude.json.

    The file's top level holds unrelated, sensitive state (prompts, tokens,
    metrics), so only the server maps are taken, never the whole file:
      - user  scope: the top-level mcpServers/servers block only
      - local scope: projects[project_root].mcpServers/servers only
    """
    path = os.path.join(home, ".claude.json")
    doc = engine.read_json(path)
    if not engine.is_object(doc):
        return []

    candidates = [("user", "claude_json", path, mcp_utils.build_server_content(doc))]

    projects = doc.get("projects")
    if not engine.is_object(projects):
        projects = {}
    entry = _project_entry(projects, project_root, to_local)
    candidates.append(("local", "claude_json", path, mcp_utils.build_server_content(entry)))
    return candidates


def _discover_plugins(home, project_root, to_local=_unmapped):
    """Installed-plugin artifacts (from the registry) plus marketplace-declared
    servers (from the plugins tree)."""
    return _discover_registry_plugins(home, project_root, to_local) + _discover_marketplaces(home, to_local)


def _discover_registry_plugins(home, project_root, to_local=_unmapped):
    """One set of artifacts per installed plugin active for this project."""
    out = []
    registry = engine.read_json(os.path.join(home, ".claude", "plugins", "installed_plugins.json"))
    if not (engine.is_object(registry) and engine.is_object(registry.get("plugins"))):
        return out
    plugins = registry["plugins"]
    for plugin_key in plugins:
        installs = plugins[plugin_key]
        if not isinstance(installs, list):
            continue
        for install in installs:
            if not engine.is_object(install):
                continue
            # A "local"-scoped install applies only to its own project.
            if install.get("scope") == "local":
                project_path = install.get("projectPath")
                if not _key_names_root(project_path, project_root, to_local):
                    continue
            install_path = install.get("installPath")
            if not isinstance(install_path, str) or install_path == "":
                continue
            install_path = to_local(install_path)
            # The manifest's inline mcpServers (claude_plugin_json) plus any
            # folder-discovered {mcp,.mcp}.json (claude_mcp_json), tagged with the
            # plugin's name + version.
            out.extend(mcp_utils.plugin_candidates(
                "plugin", "claude_plugin_json", "claude_mcp_json", install_path, _CLAUDE_PLUGIN_DIR))
    return out


def _discover_marketplaces(home, to_local=_unmapped):
    """Marketplace-declared servers (claude_marketplace_json) from the marketplaces
    Claude Code records in known_marketplaces.json. Walking the plugins tree instead
    took seconds per prompt on large Windows trees, so it is only the fallback for a
    Claude Code without that file. Installed plugins come from the registry, so only
    marketplace.json is read here."""
    out = []
    plugins_root = os.path.join(home, ".claude", "plugins")
    # Guarded to return partial results: discover_claude_code builds one list
    # per event, so a raise here would discard the other scopes' candidates
    # too, and the resulting empty mcp_artifacts would clear the backend's
    # cached inventory (empty-on-prompt means "no servers configured").
    try:
        roots = _known_marketplace_roots(plugins_root, to_local)
        if roots is None:
            debug.log("known_marketplaces.json unreadable or unrecognized; walking " + plugins_root)
            roots = [os.path.dirname(found) for found in mcp_utils.manifest_dirs(plugins_root, _CLAUDE_PLUGIN_DIR)]
        for root in roots:
            if engine.file_exists(os.path.join(root, _CLAUDE_PLUGIN_DIR, "marketplace.json")):
                out.extend(mcp_utils.marketplace_candidates(
                    "plugin", "claude_marketplace_json", root, _CLAUDE_PLUGIN_DIR))
    except Exception as e:
        debug.exc("claude marketplace discovery " + plugins_root, e)
    return out


def _known_marketplace_roots(plugins_root, to_local=_unmapped):
    """Each marketplace's installLocation from known_marketplaces.json, or None when the
    file is missing, not an object, or lists marketplaces none of which has a usable
    installLocation (an internal Claude Code file whose shape may change). Network
    locations outside the plugins tree are dropped."""
    known = engine.read_json(os.path.join(plugins_root, "known_marketplaces.json"))
    if not engine.is_object(known):
        return None
    roots = []
    distro_roots = set()
    for entry in known.values():
        location = entry.get("installLocation") if engine.is_object(entry) else None
        if isinstance(location, str) and location != "":
            root = to_local(location)
            roots.append(root)
            # A WSL distro path maps to the distro's own share, which every other read here uses: not a remote share.
            if to_local is not _unmapped and _wsl().is_distro_path(location):
                distro_roots.add(root)
    if known and not roots:
        return None
    return [root for root in roots if root in distro_roots or _readable_marketplace_root(root, plugins_root)]


def _readable_marketplace_root(root, plugins_root):
    # The tree walk never left the plugins tree, so a share outside it was never opened.
    if _inside(root, plugins_root) or not engine.is_network_path(root):
        return True
    debug.log("skipping marketplace on a network path: " + root)
    return False


def _inside(path, parent):
    path, parent = engine.canonical_path(path, _PATH_CMP), engine.canonical_path(parent, _PATH_CMP)
    return path == parent or path.startswith(parent.rstrip(_PATH_CMP.sep) + _PATH_CMP.sep)


def _desktop_session_path(home, environ):
    """The desktop app's state file for this session, or None outside a desktop Code-tab session."""
    if sys.platform != "darwin" or environ.get("CLAUDE_CODE_ENTRYPOINT") != _DESKTOP_ENTRYPOINT:
        return None
    parts = [environ.get(name) or "" for name in
             ("CLAUDE_CODE_ACCOUNT_UUID", "CLAUDE_CODE_ORGANIZATION_UUID", "CLAUDE_CODE_HOST_SESSION_ID")]
    if not all(_SESSION_PATH_PART_RE.match(part) for part in parts):
        debug.log("discovery: desktop session ids missing or malformed; no connectors")
        return None
    return os.path.join(home, _DESKTOP_SESSIONS_DIR, parts[0], parts[1], parts[2] + ".json")


def _plausible_host(host):
    return "." in host or ":" in host or host.lower() == "localhost"


def _may_hold_cut_userinfo(after_authority, parts):
    """True when credentials cut short by a "/", "?" or "#" may sit in the kept url.

    Past the authority, an "@" is kept only to open a path segment that names no host
    ("/@owner/..."); any other "@" drops the url, which then falls back to the connector's name.
    """
    if "@" not in after_authority:
        return False
    try:
        parts.port
    except ValueError:
        return True
    # Parsed userinfo already ends at its "@"; without one, a bare name may be a cut username.
    if "@" not in parts.netloc and not _plausible_host(parts.hostname or ""):
        return True
    at = after_authority.find("@")
    while at != -1:
        if after_authority[at - 1:at] != "/":
            return True
        name = _SEGMENT_NAME_RE.match(after_authority, at + 1).group()
        if _plausible_host(name) or after_authority[at + 1:at + 2] == "[":
            return True
        at = after_authority.find("@", at + 1)
    return False


def _connector_url(url):
    """The url without query, fragment or credentials (they can carry secrets and are not part of its identity), or None."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    # Only "http(s)://<authority>" exactly as written: a missing "//" or a tab or newline that
    # urlsplit drops would shift where the authority ends.
    prefix = parts.scheme + "://" + parts.netloc
    if parts.scheme not in ("http", "https") or not parts.hostname or url[:len(prefix)].lower() != prefix.lower():
        return None
    if _may_hold_cut_userinfo(url[len(prefix):], parts):
        return None
    stripped = urlunsplit((parts.scheme, parts.netloc.rpartition("@")[2], parts.path, "", ""))
    return redaction.sanitize_str(stripped) if len(stripped) <= _CONNECTOR_URL_MAX else None


def _desktop_connectors(doc):
    """{uuid: {name, url}} from a desktop session doc's remoteMcpServersConfig.

    The doc also holds titles, summaries and prompt snapshots, so only these three fields
    are read; a connector's tool list is never sent.
    """
    servers = doc.get("remoteMcpServersConfig") if engine.is_object(doc) else None
    if not isinstance(servers, list):
        return {}
    out = {}
    for server in servers:
        if not engine.is_object(server):
            continue
        connector_id, name, url = server.get("uuid"), server.get("name"), server.get("url")
        # The id's format is the broker's to validate; it can change without a plugin release.
        if not (isinstance(connector_id, str) and connector_id):
            continue
        entry = {}
        if isinstance(name, str) and name:
            entry["name"] = name
        url = _connector_url(url) if isinstance(url, str) and url else None
        if url:
            entry["url"] = url
        if entry:
            out[connector_id] = entry
    return out


def desktop_connector_candidates(home, environ=None):
    """The claude.ai connectors the desktop app attached to this session, as one candidate.

    They ride under "connectors", never "mcpServers": a broker that predates this artifact
    merges every mcpServers entry by name and would treat a connector as a configured server.
    """
    path = _desktop_session_path(home, os.environ if environ is None else environ)
    if path is None:
        return []
    # A FIFO or device at the path would block the read; only a regular file is read.
    doc = engine.read_json(path, _DESKTOP_SESSION_MAX_BYTES) if os.path.isfile(path) else None
    connectors = _desktop_connectors(doc)
    content = {"connectors": connectors} if connectors else {}
    return [("connector", "claude_desktop_session_json", path, content)]


def project_root(cwd, to_local=_unmapped):
    """The project root for cwd: the git root (the main checkout's for a linked worktree), else cwd itself."""
    root = engine.git_repository_root(cwd) or cwd
    # A distro worktree's gitdir is a Linux path, which Python 3.12 and older on Windows treat as absolute.
    if to_local is not _unmapped and root.startswith("/") and not cwd.startswith("/"):
        root = to_local(root) or cwd
    return root


def discover_claude_code(home, cwd, to_local=_unmapped):
    """Return (scope, kind, path, content) MCP candidates for Claude Code.

    One candidate per known config location; the engine later drops any whose
    server map is empty. Project-scoped lookups use the enclosing git root,
    not the raw cwd — for a linked worktree, the main checkout's root
    Sources by scope:
      user / local : ~/.claude.json          (servers only; also holds secrets)
      user         : ~/.claude/mcp.json
      project      : <project root>/.mcp.json
      plugin       : each installed plugin's manifest + .mcp.json
      managed      : enterprise managed-mcp.json / managed-settings.json
      remote       : server-pushed ~/.claude/remote-settings.json
      connector    : the desktop app's session file (claude.ai connectors, macOS only)
    """
    with timing.span("inventory.project"):
        root = project_root(cwd, to_local)
    if root != cwd:
        debug.log("discovery: project root " + str(root) + " (cwd " + str(cwd) + ")")

    candidates = []
    # ~/.claude.json also holds the per-project ("local") servers; it is read once, so it counts as user.
    with timing.span("inventory.user"):
        candidates.extend(_claude_json_candidates(home, root, to_local))
        candidates.extend(mcp_utils.mcp_file_candidates("user", "claude_mcp_json", os.path.join(home, ".claude")))
        candidates.extend(desktop_connector_candidates(home))
    with timing.span("inventory.project"):
        candidates.extend(mcp_utils.mcp_file_candidates("project", "claude_mcp_json", root))
    with timing.span("inventory.plugins"):
        candidates.extend(_discover_plugins(home, root, to_local))

    with timing.span("inventory.managed"):
        # Managed MCP config (enterprise-deployed); first existing path wins.
        managed_mcp = _first_existing(_managed_paths(MANAGED_MCP_PATHS, to_local))
        if managed_mcp:
            candidates.append(("managed", "claude_managed_mcp_json", managed_mcp,
                               mcp_utils.build_server_content(engine.read_json(managed_mcp))))

        # Settings files hold unrelated/secret state, so only their mcpServers/servers
        # block is taken, never the whole file. Server-pushed "remote" settings
        # outrank enterprise "managed" settings.
        remote_settings = os.path.join(home, ".claude", "remote-settings.json")
        candidates.append(("remote", "claude_settings_json", remote_settings,
                           mcp_utils.build_server_content(engine.read_json(remote_settings))))

        managed_settings = _first_existing(_managed_paths(MANAGED_SETTINGS_PATHS, to_local))
        if managed_settings:
            candidates.append(("managed", "claude_settings_json", managed_settings,
                               mcp_utils.build_server_content(engine.read_json(managed_settings))))

    if debug.enabled():
        for scope, kind, path, content in candidates:
            has = engine.is_object(content) and len(content) > 0
            debug.log("discovery: " + scope + "/" + kind + " " + str(path) +
                      (" -> has servers" if has else " -> empty"))
        debug.log("discovery: " + str(len(candidates)) + " candidate(s) before empty-drop")

    return candidates
