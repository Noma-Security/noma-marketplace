#!/usr/bin/env python3
"""Fingerprints of the skill folders a Claude Code Skill tool call may load.

Claude Code picks one folder for a skill name by precedence the hook can't see, so
the hook sends the fingerprint of every folder the name could be: a bare name is
looked up in the managed, user and project skill roots, "plugin:name" in that
plugin's installs. Roots, owner and link rules mirror Noma's endpoint discovery
(mdm_scripts discover.py _discover_claude_code), so each fingerprint equals the
skill inventory's. Design: design-log/llm_firewall/NOM-15772-malicious-skill-policy.md.

Stdlib only, no f-strings/annotations - runs on any python3.
"""

import os
import re
import stat
import sys

try:
    from common import engine
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from common import engine

import skill_fingerprint

SKILL_TOOL_NAME = "Skill"
SKILL_FILE_NAME = "SKILL.md"
FRONTMATTER_MAX_BYTES = 16 * 1024
NAME_KEYS = ("name", '"name"', "'name'")
# In a plain scalar a comment starts at a "#" after whitespace, so "C#-helper" keeps its "#".
INLINE_COMMENT = re.compile(r"\s#")
# A ">" folded or "|" literal block scalar header, with optional chomping and indentation indicators.
BLOCK_SCALAR_HEADER = re.compile(r"^[>|][-+]?[1-9]?[-+]?$")
NULL_SCALARS = frozenset(("~", "null", "Null", "NULL"))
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
    name = _invoked_skill_name(event)
    if name is None:
        return []
    project_root = _project_root(event)
    plugin, separator, skill = name.partition(":")
    if separator:
        candidates = _plugin_skill_dirs(home, project_root, plugin, skill, deadline)
    else:
        candidates = _bare_skill_dirs(home, project_root, name, deadline)
    fingerprints = []
    try:
        for skill_dir, follow_file_symlinks, owner_uid in candidates:
            fingerprint = skill_fingerprint.folder_fingerprint(skill_dir, follow_file_symlinks, owner_uid, deadline)
            if fingerprint is not None and fingerprint not in fingerprints:
                fingerprints.append(fingerprint)
    except skill_fingerprint.DeadlineExceeded:
        pass
    return fingerprints


def _invoked_skill_name(event):
    tool_input = event.get("tool_input")
    if event.get("tool_name") != SKILL_TOOL_NAME or not engine.is_object(tool_input):
        return None
    name = tool_input.get("skill")
    if not isinstance(name, str):
        return None
    name = name.strip()
    if name.startswith("/"):
        name = name[1:]
    if not name or "/" in name or "\\" in name or any(part == "" for part in name.split(":", 1)):
        return None
    return name


def _project_root(event):
    project_dir = os.environ.get("CLAUDE_PROJECT_DIR")
    if project_dir:
        return project_dir
    cwd = event.get("cwd")
    if not (isinstance(cwd, str) and cwd):
        cwd = os.getcwd()
    return engine.git_repository_root(cwd) or cwd


def _home_owner_uid(home):
    try:
        return os.stat(home).st_uid
    except (OSError, ValueError):
        return None


def _bare_skill_dirs(home, project_root, name, deadline):
    roots = (
        (MANAGED_SKILLS_DIR, False, None),
        (os.path.join(home, ".claude", "skills"), not skill_fingerprint.IS_WINDOWS, _home_owner_uid(home)),
        (os.path.join(project_root, ".claude", "skills"), False, None),
    )
    for skills_root, follow_file_symlinks, owner_uid in roots:
        for candidate in _matching_skill_dirs(skills_root, name, follow_file_symlinks, owner_uid, deadline):
            yield candidate


def _plugin_skill_dirs(home, project_root, plugin, name, deadline):
    plugins_dir = os.path.join(home, ".claude", "plugins")
    registry = engine.read_json(os.path.join(plugins_dir, "installed_plugins.json"))
    if not (engine.is_object(registry) and engine.is_object(registry.get("plugins"))):
        return
    plugins_root = engine.canonical_path(os.path.realpath(plugins_dir))
    wanted = plugin.lower()
    seen = set()
    for plugin_key, installs in registry["plugins"].items():
        if not (isinstance(plugin_key, str) and plugin_key.partition("@")[0].lower() == wanted
                and isinstance(installs, list)):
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
            for candidate in _matching_skill_dirs(os.path.join(install_path, "skills"), name, False, None, deadline):
                yield candidate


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


def _matching_skill_dirs(skills_root, name, follow_file_symlinks, owner_uid, deadline):
    """(folder, follow, owner) for each direct child skill folder named name, as discovery would capture it.

    Raises DeadlineExceeded once time.monotonic() passes deadline (None: no limit)."""
    skill_fingerprint.check_deadline(deadline)
    if not os.path.isdir(skills_root):
        return
    try:
        children = sorted(os.listdir(skills_root))
        if follow_file_symlinks and owner_uid is None:
            owner_uid = os.lstat(skills_root).st_uid
    except (OSError, ValueError):
        return
    if owner_uid is None or (not skill_fingerprint.IS_WINDOWS and owner_uid == 0):
        follow_file_symlinks = False
    wanted = name.lower()
    for child in children:
        skill_fingerprint.check_deadline(deadline)
        skill_dir = os.path.join(skills_root, child)
        if skill_fingerprint.is_link_or_junction(skill_dir) and not (
                follow_file_symlinks and skill_fingerprint.is_safe_symlinked(skill_dir, owner_uid, stat.S_ISDIR)):
            continue
        if not os.path.isdir(skill_dir):
            continue
        skill_md = os.path.join(skill_dir, SKILL_FILE_NAME)
        if os.path.islink(skill_md):
            if not (follow_file_symlinks and skill_fingerprint.is_safe_symlinked(skill_md, owner_uid)):
                continue
        elif not os.path.isfile(skill_md):
            continue
        if child.lower() == wanted or _frontmatter_name(skill_md) == wanted:
            yield skill_dir, follow_file_symlinks, owner_uid


def _frontmatter_name(skill_md):
    """The SKILL.md frontmatter's top-level name, lowercased, or None.

    The value is read as YAML reads it, like the skill inventory (insights_digestion/skills/frontmatter.go):
    quotes, inline comments, block scalars and continuation lines."""
    text = engine.read_text_file(skill_md, FRONTMATTER_MAX_BYTES)
    lines = (text or "").lstrip("\ufeff").splitlines()
    if not lines or lines[0].strip() != "---":
        return None
    for index in range(1, len(lines)):
        line = lines[index]
        if line.strip() == "---":
            return None
        key, separator, value = line.partition(":")
        if separator and key.rstrip() in NAME_KEYS:
            value = _yaml_scalar(value.strip(), _indented_lines(lines[index + 1:])).strip()
            return value.lower() or None
    return None


def _indented_lines(lines):
    """The lines that still belong to a top-level key's value: blank or indented, up to the closing fence."""
    taken = []
    for line in lines:
        if line.strip() == "---" or (line.strip() and not line[0].isspace()):
            break
        taken.append(line)
    return taken


def _yaml_scalar(first, following):
    """A top-level scalar's text, from the rest of its key line and the indented lines after it."""
    first_text, commented = _strip_comment(first)
    if BLOCK_SCALAR_HEADER.match(first_text):
        return _block_scalar(first_text[0], [line.strip() for line in following])
    if first_text[:1] in ("'", '"'):
        return _quoted_scalar(first_text)
    parts = [first_text]
    for line in following if not commented else ():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            break
        text, commented = _strip_comment(stripped)
        parts.append(text)
        if commented:
            break
    value = " ".join(part for part in parts if part)
    return "" if value in NULL_SCALARS else value


def _strip_comment(value):
    """(value without its inline comment, whether there was one)."""
    if value.startswith("#"):
        return "", True
    if value[:1] in ("'", '"'):
        return value, False
    comment = INLINE_COMMENT.search(value)
    if comment is None:
        return value, False
    return value[:comment.start()].strip(), True


def _block_scalar(style, lines):
    """Literal ("|") keeps line breaks; folded (">") joins lines and breaks only at blank lines."""
    while lines and not lines[-1]:
        lines = lines[:-1]
    while lines and not lines[0]:
        lines = lines[1:]
    if style == "|":
        return "\n".join(lines)
    paragraphs, paragraph = [], []
    for line in lines:
        if line:
            paragraph.append(line)
        else:
            paragraphs.append(" ".join(paragraph))
            paragraph = []
    return "\n".join(paragraphs + [" ".join(paragraph)])


def _quoted_scalar(value):
    """A quoted scalar's text with its quote escapes resolved; "" when text other than a comment follows it."""
    quote = value[0]
    text = []
    index = 1
    while index < len(value):
        char = value[index]
        following = value[index + 1:index + 2]
        if quote == '"' and char == "\\" and following in ('"', "\\"):
            text.append(following)
            index += 2
            continue
        if quote == "'" and char == "'" and following == "'":
            text.append("'")
            index += 2
            continue
        if char == quote:
            rest = value[index + 1:].strip()
            return "".join(text) if not rest or rest.startswith("#") else ""
        text.append(char)
        index += 1
    return value[1:]
