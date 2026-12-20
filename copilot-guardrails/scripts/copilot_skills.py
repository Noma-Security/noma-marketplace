#!/usr/bin/env python3
"""Fingerprints of the skill folders a GitHub Copilot tool call invokes or touches.

Copilot loads a skill, model-picked or typed as "/name", through one "skill" tool
call, so that call reports every folder its name could be. Any other call reports
the skill folder of each path it names: a skill's own files and scripts. Roots,
owner and link rules mirror Noma's endpoint discovery (mdm_scripts discover.py
copilot_skill_artifacts), so each fingerprint equals the skill inventory's.
Design: design-log/llm_firewall/NOM-15772-malicious-skill-policy.md.

Stdlib only, no f-strings/annotations - runs on any python3.
"""

import glob
import json
import os
import stat
import sys

try:
    from common import engine, skill_fingerprint, skill_folders
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from common import engine, skill_fingerprint, skill_folders

SKILL_TOOL_NAME = "skill"
# The agent folders Copilot loads project skills from.
PROJECT_AGENT_DIRS = (".github", ".agents", ".claude")
APP_SKILLS_ROOT_NAME = "app-skills"
# A path names a skill only under a folder with one of these names, so any other path costs no disk read.
SKILLS_ROOT_NAMES = ("skills", APP_SKILLS_ROOT_NAME)
MAX_SKILL_DIRECTORIES = 16
SETTINGS_MAX_BYTES = 1024 * 1024
SETTINGS_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)


def tool_call_fingerprints(event, home, copilot_home, deadline=None):
    """Deduplicated fingerprints of the folders a "skill" call's name matches, or of the skill folders any other
    call's paths sit in.

    Once time.monotonic() passes deadline, returns the folders hashed so far."""
    tool_args = _tool_args(event)
    user_skills_roots = _user_skills_roots(home, copilot_home)
    if event.get("toolName") != SKILL_TOOL_NAME:
        skill_dirs = skill_folders.path_skill_dirs(_called_paths(tool_args), _cwd(event), home, SKILLS_ROOT_NAMES)
        return skill_folders.fingerprints(skill_dirs, home, user_skills_roots, deadline)
    found = []
    hashed = []
    try:
        # Each folder is hashed as it is found, so a slow later root never costs an earlier match its fingerprint.
        for skill_dir in _invoked_skill_dirs(event, tool_args, home, copilot_home, deadline):
            if skill_dir in hashed:
                continue
            hashed.append(skill_dir)
            for fingerprint in skill_folders.fingerprints([skill_dir], home, user_skills_roots, deadline):
                if fingerprint not in found:
                    found.append(fingerprint)
            if len(hashed) == skill_folders.MAX_SKILL_DIRS:
                break
    except skill_fingerprint.DeadlineExceeded:
        pass
    return found


def _tool_args(event):
    tool_args = event.get("toolArgs")
    if isinstance(tool_args, str):
        try:
            tool_args = json.loads(tool_args)
        except ValueError:
            return {}
    return tool_args if engine.is_object(tool_args) else {}


def _cwd(event):
    cwd = event.get("cwd")
    return cwd if isinstance(cwd, str) and os.path.isabs(cwd) else None


def _user_skills_roots(home, copilot_home):
    return [os.path.join(copilot_home, "skills"), os.path.join(home, ".agents", "skills")]


def _invoked_skill_dirs(event, tool_args, home, copilot_home, deadline):
    name = tool_args.get("skill")
    if not isinstance(name, str) or not name or "/" in name or "\\" in name or "\0" in name:
        return
    wanted = {name.lower(): [name]}
    for skills_root, follow_file_symlinks, owner_uid in _skills_roots(event, home, copilot_home):
        if _is_skill_dir(skills_root):
            # A skillDirectories entry can be one skill folder, not a root of them.
            if _is_named(skills_root, wanted):
                yield skills_root
            continue
        for candidate in skill_folders.matching_skill_dirs(skills_root, wanted, follow_file_symlinks, owner_uid,
                                                           deadline, max_depth=skill_fingerprint.WALK_MAX_DEPTH):
            yield candidate[0]


def _is_skill_dir(folder):
    skill_md = os.path.join(folder, skill_folders.SKILL_FILE_NAME)
    return os.path.isfile(skill_md) and not os.path.islink(skill_md)


def _is_named(skill_dir, wanted):
    if os.path.basename(os.path.normpath(skill_dir)).lower() in wanted:
        return True
    return skill_folders.frontmatter_name(os.path.join(skill_dir, skill_folders.SKILL_FILE_NAME)) in wanted


def _skills_roots(event, home, copilot_home):
    """(root, follow file links, owner) in discovery's order: user, app, plugin, custom, then the project's."""
    owner_uid = skill_folders.home_owner_uid(home)
    for skills_root in _user_skills_roots(home, copilot_home):
        yield skills_root, not skill_fingerprint.IS_WINDOWS, owner_uid
    yield os.path.join(copilot_home, APP_SKILLS_ROOT_NAME), False, None
    plugin_roots = os.path.join(glob.escape(os.path.join(copilot_home, "installed-plugins")), "*", "*", "skills")
    for skills_root in sorted(glob.glob(plugin_roots)):
        yield skills_root, False, None
    for skills_root in _skill_directories(home, copilot_home):
        yield skills_root, False, None
    for project_root in _project_roots(event):
        for agent_dir in PROJECT_AGENT_DIRS:
            yield os.path.join(project_root, agent_dir, "skills"), False, None


def _skill_directories(home, copilot_home):
    """The absolute skillDirectories of Copilot's settings.json, "~" expanded."""
    settings = _read_lenient_json(os.path.join(copilot_home, "settings.json"), SETTINGS_MAX_BYTES)
    directories = settings.get("skillDirectories") if engine.is_object(settings) else None
    if not isinstance(directories, list):
        return []
    found = []
    for directory in directories[:MAX_SKILL_DIRECTORIES]:
        if not isinstance(directory, str) or "\0" in directory:
            continue
        if directory == "~" or directory.startswith(("~/", "~\\")):
            directory = home + directory[1:]
        if os.path.isabs(directory):
            found.append(directory)
    return found


def _read_lenient_json(path, max_bytes):
    """A file of at most max_bytes parsed as JSON, else as JSON with comments and trailing commas, as discovery reads
    it (mdm_scripts discover.py _parse_config_json); None when it is neither."""
    # O_NONBLOCK so a FIFO swapped in can't block open() outside the hashing budget; the type check is on the open fd.
    try:
        fd = os.open(path, SETTINGS_OPEN_FLAGS)
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                return None
            raw = handle.read(max_bytes + 1)
    except (OSError, ValueError):
        return None
    if len(raw) > max_bytes:
        return None
    try:
        return json.loads(raw)
    except UnicodeDecodeError:
        return None
    except (ValueError, RecursionError):
        pass
    try:
        without_comments = _strip_jsonc_comments(raw.decode("utf-8-sig"))
        return None if without_comments is None else json.loads(_strip_jsonc_trailing_commas(without_comments))
    except (ValueError, RecursionError):
        return None


def _strip_jsonc_comments(text):
    out = []
    i = 0
    length = len(text)
    in_string = False
    while i < length:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < length:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
        elif ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            newline = text.find("\n", i)
            i = length if newline == -1 else newline
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end == -1:
                return None
            out.append(" ")
            i = end + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _strip_jsonc_trailing_commas(text):
    out = []
    in_string = False
    last_significant = ""
    i = 0
    length = len(text)
    while i < length:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < length:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
                last_significant = ch
        elif ch == '"':
            in_string = True
            out.append(ch)
        elif ch == ",":
            next_index = i + 1
            while next_index < length and text[next_index] in " \t\r\n":
                next_index += 1
            closes_container = next_index < length and text[next_index] in "}]"
            follows_value = last_significant not in ("", "{", "[", ",")
            if not (closes_container and follows_value):
                out.append(ch)
                last_significant = ch
        else:
            out.append(ch)
            if ch not in " \t\r\n":
                last_significant = ch
        i += 1
    return "".join(out)


def _project_roots(event):
    cwd = _cwd(event)
    if cwd is None:
        return []
    return skill_folders.unique([engine.git_repository_root(cwd) or cwd, cwd])


def _called_paths(tool_args):
    """Every top-level argument as a path candidate; a command gives its words."""
    paths = []
    for key, value in tool_args.items():
        if key == "command":
            paths.extend(skill_folders.command_paths(value))
        else:
            paths.extend(value if isinstance(value, list) else [value])
    return paths
