#!/usr/bin/env python3
"""Fingerprints of the skill folders a Claude Code Skill tool call, or each skill a prompt types as a slash command,
may load.

Claude Code picks one folder for a skill name by precedence the hook can't see, so
the hook sends the fingerprint of every folder the name could be: a bare name is
looked up in the managed, user and project skill roots, "plugin:name" in that
plugin's installs. A bare name typed as a command is also looked up in every
plugin's installs, since Claude Code runs a plugin skill typed without its
prefix. Roots, owner and link rules mirror Noma's endpoint discovery
(mdm_scripts discover.py _discover_claude_code), so each fingerprint equals the
skill inventory's. Design: design-log/llm_firewall/NOM-15772-malicious-skill-policy.md.

Stdlib only, no f-strings/annotations - runs on any python3.
"""

import itertools
import os
import sys
import time

try:
    from common import engine, skill_fingerprint, skill_folders
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from common import engine, skill_fingerprint, skill_folders

SKILL_TOOL_NAME = "Skill"
# Claude Code stacks up to six skills typed at the start of an interactive prompt ("/a /b args"); -p loads the first.
MAX_TYPED_SKILLS = 6
# Share of the time left that listing a stacked prompt's roots keeps when it pauses to hash the later skills' folders.
LATER_SKILLS_HASH_SHARE = 0.25
# Module-level so tests can repoint it.
MANAGED_SKILLS_DIR = os.path.join(
    "C:\\Program Files\\ClaudeCode" if skill_fingerprint.IS_WINDOWS
    else "/etc/claude-code" if sys.platform.startswith("linux")
    else "/Library/Application Support/ClaudeCode",
    ".claude", "skills")


def invoked_skill_fingerprints(event, home, deadline=None):
    """Deduplicated fingerprints of every folder the event's Skill call may name; [] when none.

    Once time.monotonic() passes deadline, returns the folders hashed so far: the deadline bounds finding the
    folders too, since candidates are found one at a time between hashes."""
    tool_input = event.get("tool_input")
    if event.get("tool_name") != SKILL_TOOL_NAME or not engine.is_object(tool_input):
        return []
    name = _skill_name(tool_input.get("skill"))
    if name is None:
        return []
    project_root = _project_root(event)
    plugin, separator, skill = name.partition(":")
    if separator:
        candidates = _plugin_skill_dirs(home, project_root, {plugin.lower(): {skill.lower(): [name]}}, {}, deadline)
    else:
        candidates = _bare_skill_dirs(home, project_root, {name.lower(): [name]}, deadline)
    return _fingerprints_by_name(candidates, [name], deadline).get(name, [])


def typed_skills(event, home, deadline=None):
    """{"name", "skill_content_fingerprints"} for each skill the prompt types at its start, in order; [] when none.

    Every typed name is resolved, since the hook can't tell an interactive session, which loads them all, from -p.
    A name no folder matches is left out. Each skills root is listed once for all the names, so the work does not
    grow with their count. Roots and folders go in typed order, so a deadline that passes costs the later names, and
    listing pauses early enough to hash the later names' folders found so far, then goes on to the deadline."""
    names = _typed_skill_names(event.get("prompt"))
    if not names:
        return []
    bare, by_plugin, leading_plugins = {}, {}, []
    for name in names:
        plugin, separator, skill = name.partition(":")
        if separator:
            by_plugin.setdefault(plugin.lower(), {}).setdefault(skill.lower(), []).append(name)
            if not bare and plugin.lower() not in leading_plugins:
                leading_plugins.append(plugin.lower())
        else:
            bare.setdefault(name.lower(), []).append(name)
    project_root = _project_root(event)
    pause = None
    if deadline is not None and len(names) > 1:
        pause = _once_past(deadline - max(deadline - time.monotonic(), 0) * LATER_SKILLS_HASH_SHARE)
    seen_installs = set()
    # Plugins typed before the first bare name go first; a bare name is also looked up in every plugin's installs.
    candidates = itertools.chain(
        _plugin_skill_dirs(home, project_root, by_plugin, bare, deadline, leading_plugins, seen_installs, pause=pause),
        _bare_skill_dirs(home, project_root, bare, deadline, pause),
        _plugin_skill_dirs(home, project_root, by_plugin, bare, deadline, None, seen_installs, leading_plugins, pause))
    found = _fingerprints_by_name(candidates, names, deadline)
    return [{"name": name, "skill_content_fingerprints": found[name]} for name in names if found.get(name)]


def _typed_skill_names(prompt):
    """Each "/name" token the prompt starts with, up to MAX_TYPED_SKILLS: Claude Code reads them only when "/" comes
    first, each name ending at whitespace, and stops at the first token that is not one."""
    if not (isinstance(prompt, str) and prompt.startswith("/")):
        return []
    names = []
    for token in prompt.split(None, MAX_TYPED_SKILLS)[:MAX_TYPED_SKILLS]:
        name = _skill_name(token) if token.startswith("/") else None
        if name is None:
            break
        if name not in names:
            names.append(name)
    return names


def _skill_name(raw):
    if not isinstance(raw, str):
        return None
    name = raw.strip()
    if name.startswith("/"):
        name = name[1:]
    if not name or "/" in name or "\\" in name or any(part == "" for part in name.split(":", 1)):
        return None
    return name


def _once_past(moment):
    """A check that is true the first time it runs after time.monotonic() passes moment, and false otherwise."""
    pending = [True]

    def check():
        if pending[0] and time.monotonic() > moment:
            pending[0] = False
            return True
        return False
    return check


def _fingerprints_by_name(candidates, names, deadline):
    """{name: deduplicated fingerprints of the candidate folders it matched}, hashing each folder once.

    Folders are hashed in the order of names: the first name's as they are found, the others' when listing pauses
    and once it ends, even at the deadline. Once the deadline passes, each name keeps the folders hashed so far."""
    found = {}
    deferred = []
    try:
        for candidate in candidates:
            if candidate is skill_folders.LISTING_PAUSED:
                deferred = _hash_later_names(found, deferred, names, deadline)
            elif names[0] in candidate[3]:
                _hash_candidate(found, candidate, deadline)
            else:
                deferred.append(candidate)
    except skill_fingerprint.DeadlineExceeded:
        pass
    _hash_later_names(found, deferred, names, deadline)
    return found


def _hash_later_names(found, deferred, names, deadline):
    """Hashes the deferred folders in the order of names[1:]; returns those still unhashed ([] once past deadline)."""
    try:
        for name in names[1:]:
            waiting = []
            for candidate in deferred:
                if name in candidate[3]:
                    _hash_candidate(found, candidate, deadline)
                else:
                    waiting.append(candidate)
            deferred = waiting
    except skill_fingerprint.DeadlineExceeded:
        return []
    return deferred


def _hash_candidate(found, candidate, deadline):
    skill_dir, follow_file_symlinks, owner_uid, names = candidate
    fingerprint = skill_fingerprint.folder_fingerprint(skill_dir, follow_file_symlinks, owner_uid, deadline)
    if fingerprint is None:
        return
    for name in names:
        fingerprints = found.setdefault(name, [])
        if fingerprint not in fingerprints:
            fingerprints.append(fingerprint)


def _project_root(event):
    project_dir = os.environ.get("CLAUDE_PROJECT_DIR")
    if project_dir:
        return project_dir
    cwd = event.get("cwd")
    if not (isinstance(cwd, str) and cwd):
        cwd = os.getcwd()
    return engine.git_repository_root(cwd) or cwd


def _bare_skill_dirs(home, project_root, wanted, deadline, pause=None):
    if not wanted:
        return
    roots = (
        (MANAGED_SKILLS_DIR, False, None),
        (os.path.join(home, ".claude", "skills"), not skill_fingerprint.IS_WINDOWS, skill_folders.home_owner_uid(home)),
        (os.path.join(project_root, ".claude", "skills"), False, None),
    )
    for skills_root, follow_file_symlinks, owner_uid in roots:
        for candidate in skill_folders.matching_skill_dirs(skills_root, wanted, follow_file_symlinks, owner_uid, deadline, pause):
            yield candidate


def _plugin_skill_dirs(home, project_root, wanted_by_plugin, wanted_in_every_plugin, deadline, only=None, seen=None,
                       skip=(), pause=None):
    """Skill folders in plugin installs: those wanted_by_plugin[plugin] names in that plugin, and those
    wanted_in_every_plugin names in every plugin. Both map a lowercase skill name to the names it answers for.

    only lists just those plugins, in its order; skip leaves plugins out; seen holds the installs already listed."""
    if not (wanted_by_plugin or wanted_in_every_plugin) or only == []:
        return
    plugins_dir = os.path.join(home, ".claude", "plugins")
    registry = engine.read_json(os.path.join(plugins_dir, "installed_plugins.json"))
    if not (engine.is_object(registry) and engine.is_object(registry.get("plugins"))):
        return
    plugins_root = engine.canonical_path(os.path.realpath(plugins_dir))
    seen = set() if seen is None else seen
    entries = [(plugin_key, installs, plugin_key.partition("@")[0].lower())
               for plugin_key, installs in registry["plugins"].items()
               if isinstance(plugin_key, str) and isinstance(installs, list)]
    if only is not None:
        entries = [entry for plugin in only for entry in entries if entry[2] == plugin]
    for plugin_key, installs, plugin in entries:
        if plugin in skip:
            continue
        wanted = _merged_names(wanted_in_every_plugin, wanted_by_plugin.get(plugin))
        if not wanted:
            continue
        for install in installs:
            install_path = _active_install_path(install, project_root)
            if install_path is None:
                continue
            resolved = engine.canonical_path(os.path.realpath(install_path))
            # Discovery inventories only installs under the plugins tree.
            if resolved in seen or not resolved.startswith(plugins_root.rstrip(os.sep) + os.sep):
                continue
            seen.add(resolved)
            for candidate in skill_folders.matching_skill_dirs(os.path.join(install_path, "skills"), wanted, False, None, deadline,
                                                  pause):
                yield candidate


def _merged_names(first, second):
    merged = dict((key, list(names)) for key, names in first.items())
    for key, names in (second or {}).items():
        merged.setdefault(key, []).extend(names)
    return merged


def _active_install_path(install, project_root):
    if not engine.is_object(install):
        return None
    # A "local"-scoped install applies only to its own project.
    if install.get("scope") == "local":
        project_path = install.get("projectPath")
        if not (isinstance(project_path, str)
                and engine.canonical_path(project_path) == engine.canonical_path(project_root)):
            return None
    install_path = install.get("installPath")
    return install_path if isinstance(install_path, str) and install_path else None
