#!/usr/bin/env python3
"""Fingerprints of the skill folders a Codex tool call touches or a prompt mentions.

Codex has no Skill tool. The model loads a skill by reading its SKILL.md with a
shell command, and a skill the user mentions as "$name" is added to the prompt
with no read at all. So a tool call reports the skill folder of every path it
names, and a prompt reports every folder each "$name" it holds could be. Roots,
owner and link rules mirror Noma's endpoint discovery (mdm_scripts discover.py
codex_skill_artifacts), so each fingerprint equals the skill inventory's.
Design: design-log/llm_firewall/NOM-15772-malicious-skill-policy.md.

Stdlib only, no f-strings/annotations - runs on any python3.
"""

import glob
import os
import re
import sys

try:
    from common import engine, skill_fingerprint, skill_folders
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from common import engine, skill_fingerprint, skill_folders
from codex_mcp_discovery import project_config_dirs, project_root_markers

# The agent folders Codex loads project skills from, in every folder from the cwd up to the project root.
PROJECT_AGENT_DIRS = (".codex", ".agents")
SYSTEM_SKILLS_ROOT_NAME = ".system"
# A path names a skill only under a folder with one of these names, so any other path costs no disk read.
SKILLS_ROOT_NAMES = ("skills", SYSTEM_SKILLS_ROOT_NAME)
# Codex's skill mention, anywhere in the prompt; the broker reads the prompt with the same rule.
SKILL_MENTION = re.compile(r"\$([A-Za-z0-9_][A-Za-z0-9_:-]*)")
MENTION_TRAILING_PUNCTUATION = ":-"
PLUGIN_NAMESPACE_SEPARATOR = ":"
# The headers of a Codex patch that name a file it adds, updates, deletes or moves to, as Codex's parser reads them.
PATCH_FILE_HEADERS = ("*** Add File:", "*** Update File:", "*** Delete File:", "*** Move to:")
PATCH_LINE_PADDING = " \t\r"


def tool_call_fingerprints(event, home, codex_home, deadline=None):
    """Deduplicated fingerprints of the skill folders the call's paths sit in.

    Once time.monotonic() passes deadline, returns the folders hashed so far."""
    tool_input = event.get("tool_input")
    if not engine.is_object(tool_input):
        return []
    skill_dirs = skill_folders.path_skill_dirs(_call_paths(tool_input), _cwd(event), home, SKILLS_ROOT_NAMES)
    return skill_folders.fingerprints(skill_dirs, home, _user_skills_roots(home, codex_home), deadline,
                                      [_system_skills_root(codex_home)])


def prompt_skills(event, home, codex_home, deadline=None):
    """{"name", "skill_content_fingerprints"} for each skill the prompt mentions as "$name", in prompt order;
    [] when none.

    A name no folder matches is left out. The roots are walked for all the names at once. Once
    time.monotonic() passes deadline, each name keeps the folders hashed so far."""
    names = mentioned_skill_names(event.get("prompt"))
    found = skill_folders.named_fingerprints(names, _skills_roots(event, home, codex_home), deadline, _mention_keys)
    return skill_folders.typed_skills(names, found)


def _mention_keys(name):
    # A plugin's skill is mentioned as "plugin:skill" and its folder carries the skill's own name.
    return [name.lower(), name.lower().rpartition(PLUGIN_NAMESPACE_SEPARATOR)[2]]


def mentioned_skill_names(prompt):
    """Each "$name" of the prompt, in order, without repeats."""
    if not isinstance(prompt, str):
        return []
    names = []
    seen = set()
    for mention in SKILL_MENTION.finditer(prompt):
        name = mention.group(1).rstrip(MENTION_TRAILING_PUNCTUATION)
        if name and name not in seen:
            seen.add(name)
            names.append(name)
    return names


def _call_paths(tool_input):
    """The files a patch in the call names, wherever they sit in it, then every argument word; a patch's words alone
    would push its later files past MAX_CALL_PATHS."""
    texts = [text for value in tool_input.values() for text in (value if isinstance(value, list) else [value])
             if isinstance(text, str)]
    return [path for text in texts for path in _patch_paths(text)] + skill_folders.argument_paths(tool_input)


def _patch_paths(text):
    """The paths the patch headers in text name, in order. A line scan, not a regex: a tool argument is any size, and
    a backtracking pattern over a long run of blanks would stall the hook past its timeout."""
    paths = []
    for line in text.split("\n"):
        line = line.strip(PATCH_LINE_PADDING)
        if line.startswith(PATCH_FILE_HEADERS):
            path = line.partition(":")[2].strip(PATCH_LINE_PADDING)
            if path:
                paths.append(path)
    return paths


def _skills_roots(event, home, codex_home):
    """(root, follow file links, owner) in discovery's order: user, system, plugin, then the project's."""
    owner_uid = skill_folders.home_owner_uid(home)
    for skills_root in _user_skills_roots(home, codex_home):
        yield skills_root, not skill_fingerprint.IS_WINDOWS, owner_uid
    yield _system_skills_root(codex_home), False, None
    plugin_roots = os.path.join(glob.escape(os.path.join(codex_home, "plugins", "cache")), "*", "*", "*", "skills")
    for skills_root in sorted(glob.glob(plugin_roots)):
        yield skills_root, False, None
    for project_dir in _project_dirs(event, codex_home):
        for agent_dir in PROJECT_AGENT_DIRS:
            yield os.path.join(project_dir, agent_dir, "skills"), False, None


def _user_skills_roots(home, codex_home):
    return [os.path.join(codex_home, "skills"), os.path.join(home, ".agents", "skills")]


def _system_skills_root(codex_home):
    return os.path.join(codex_home, "skills", SYSTEM_SKILLS_ROOT_NAME)


def _project_dirs(event, codex_home):
    """The folders from the project root down to the cwd, the root being the nearest folder above the cwd that holds
    one of Codex's project_root_markers; the cwd alone outside a project."""
    cwd = _cwd(event)
    if cwd is None:
        return []
    return project_config_dirs(cwd, project_root_markers(codex_home))


def _cwd(event):
    cwd = event.get("cwd")
    return cwd if isinstance(cwd, str) and os.path.isabs(cwd) else None
