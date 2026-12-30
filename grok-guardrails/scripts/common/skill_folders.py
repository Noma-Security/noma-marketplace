#!/usr/bin/env python3
"""Skill folders under a skills root, matched by folder or SKILL.md frontmatter name.

Each folder is taken as Noma's endpoint discovery takes it (mdm_scripts discover.py
append_skills_in_root), so a folder found here is one the skill inventory shows. The
agent's own roots live with each plugin's resolver, not here.

Stdlib only, no f-strings/annotations - runs on any python3.
"""

import os
import re
import stat
import unicodedata

from . import engine, skill_fingerprint

LISTING_PAUSED = object()
SKILL_FILE_NAME = "SKILL.md"
FRONTMATTER_MAX_BYTES = 16 * 1024
NAME_KEYS = ("name", '"name"', "'name'")
# In a plain scalar a comment starts at a "#" after whitespace, so "C#-helper" keeps its "#".
INLINE_COMMENT = re.compile(r"\s#")
# A ">" folded or "|" literal block scalar header, with optional chomping and indentation indicators.
BLOCK_SCALAR_HEADER = re.compile(r"^[>|][-+]?[1-9]?[-+]?$")
NULL_SCALARS = frozenset(("~", "null", "Null", "NULL"))
MAX_CALL_PATHS = 64
MAX_PATH_CHARS = 4096
# How a path or a shell word spells the user's home folder, lowercased: a shell expands it, the hook sees it as typed.
HOME_PREFIXES = ("~", "$home", "${home}", "$env:userprofile", "%userprofile%")
# The number of fingerprints the broker keeps for one call.
MAX_SKILL_DIRS = 64
# The broker keeps this many skills of a prompt.
MAX_TYPED_SKILLS = 16
GIT_ENTRY_NAME = ".git"


def home_owner_uid(home):
    try:
        return os.stat(home).st_uid
    except (OSError, ValueError):
        return None


def descends_into(folder):
    """Whether discovery's recursive walk looks for skills below a folder that holds no SKILL.md."""
    name = os.path.basename(folder)
    return not (name.startswith(".") or name in skill_fingerprint.WALK_SKIP_DIRS or os.path.islink(folder))


def matching_skill_dirs(skills_root, wanted, follow_file_symlinks, owner_uid, deadline, pause=None, max_depth=1,
                        by_folder_name=True, by_frontmatter=True):
    """(folder, follow, owner, names) for each skill folder of the root whose folder or frontmatter name is a key of
    wanted, as discovery would capture it; names joins the wanted lists of the keys it matched. by_folder_name and
    by_frontmatter pick which of the two names are compared.

    max_depth 1 takes the root's direct children. skill_fingerprint.WALK_MAX_DEPTH is for an agent whose roots
    discovery reads recursively: a folder with no SKILL.md is searched too, and a skill folder is never searched for
    more.
    Yields LISTING_PAUSED in between when pause() is true. Raises DeadlineExceeded once time.monotonic() passes
    deadline (None: no limit)."""
    skill_fingerprint.check_deadline(deadline)
    if pause is not None and pause():
        yield LISTING_PAUSED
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
    for found in _matching_children(skills_root, children, wanted, follow_file_symlinks, owner_uid, deadline, pause,
                                    max_depth, (by_folder_name, by_frontmatter)):
        yield found


def _matching_children(parent, children, wanted, follow_file_symlinks, owner_uid, deadline, pause, depth_left,
                       match_by):
    by_folder_name, by_frontmatter = match_by
    for child in children:
        skill_fingerprint.check_deadline(deadline)
        if pause is not None and pause():
            yield LISTING_PAUSED
        skill_dir = os.path.join(parent, child)
        if skill_fingerprint.is_link_or_junction(skill_dir) and not (
                follow_file_symlinks and skill_fingerprint.is_safe_symlinked(skill_dir, owner_uid, stat.S_ISDIR)):
            continue
        if not os.path.isdir(skill_dir):
            continue
        skill_md = os.path.join(skill_dir, SKILL_FILE_NAME)
        if os.path.islink(skill_md):
            capturable = follow_file_symlinks and skill_fingerprint.is_safe_symlinked(skill_md, owner_uid)
        else:
            capturable = os.path.isfile(skill_md)
        if not capturable:
            if depth_left > 1 and descends_into(skill_dir):
                try:
                    grandchildren = sorted(os.listdir(skill_dir))
                except (OSError, ValueError):
                    continue
                for found in _matching_children(skill_dir, grandchildren, wanted, follow_file_symlinks, owner_uid,
                                                deadline, pause, depth_left - 1, match_by):
                    yield found
            continue
        keys = [child.lower()] if by_folder_name and child.lower() in wanted else []
        if by_frontmatter and len(keys) < len(wanted):
            named = frontmatter_name(skill_md)
            if named in wanted and named not in keys:
                keys.append(named)
        if keys:
            yield skill_dir, follow_file_symlinks, owner_uid, [name for key in keys for name in wanted[key]]


def slash_skill_names(prompt):
    """Each "/name" word of the prompt, in order, without repeats. A word with a second separator is a path, not a
    skill."""
    if not isinstance(prompt, str):
        return []
    names = []
    seen = set()
    for word in prompt.split():
        name = word[1:] if word.startswith("/") else ""
        if name and "/" not in name and "\\" not in name and name not in seen:
            seen.add(name)
            names.append(name)
    return names


def typed_skills(names, found):
    """{"name", "skill_content_fingerprints"} for the first MAX_TYPED_SKILLS names found has, in order.

    Only matched names count toward the limit, so words such as "/tmp" never push a skill out."""
    return [{"name": name, "skill_content_fingerprints": found[name]} for name in names if name in found][
        :MAX_TYPED_SKILLS]


def named_fingerprints(names, skills_roots, deadline, name_keys=None):
    """{name: fingerprints} of the skill folders under the (root, follow file links, owner) roots whose folder or
    frontmatter name is one of the name's keys: name_keys(name), else the name lowercased. A name no folder matches has
    no entry.

    Folder names are compared across all roots before any SKILL.md is read, so a deadline hit while reading the
    frontmatter of many other folders keeps the folder-name matches. Once time.monotonic() passes deadline, each name
    keeps the folders hashed so far."""
    found = {}
    wanted = {}
    for name in names:
        for key in unique(name_keys(name) if name_keys is not None else [name.lower()]):
            if key:
                wanted.setdefault(key, []).append(name)
    if not wanted:
        return found
    skills_roots = list(skills_roots)
    hashed = {}
    try:
        for by_folder_name in (True, False):
            for skills_root, follow_file_symlinks, owner_uid in skills_roots:
                for skill_dir, follow, owner, matched in matching_skill_dirs(
                        skills_root, wanted, follow_file_symlinks, owner_uid, deadline,
                        max_depth=skill_fingerprint.WALK_MAX_DEPTH, by_folder_name=by_folder_name,
                        by_frontmatter=not by_folder_name):
                    if skill_dir not in hashed:
                        hashed[skill_dir] = skill_fingerprint.folder_fingerprint(skill_dir, follow, owner, deadline)
                    for name in matched if hashed[skill_dir] else ():
                        if hashed[skill_dir] not in found.setdefault(name, []):
                            found[name].append(hashed[skill_dir])
    except skill_fingerprint.DeadlineExceeded:
        pass
    return found


def argument_paths(arguments):
    """Every top-level argument of a tool call as a path candidate; a command, or each item of one sent as a list,
    gives its words."""
    paths = []
    for key, value in arguments.items():
        values = value if isinstance(value, list) else [value]
        if key == "command":
            for command in values:
                paths.extend(command_paths(command))
        else:
            paths.extend(values)
    return paths


def command_paths(command):
    """The command's words, each a path candidate; "--flag=path" and "VAR=path" also give the part after the "="."""
    if not isinstance(command, str):
        return []
    # Imported here so only a shell call pays its load time.
    import shlex
    try:
        words = shlex.split(command, posix=not skill_fingerprint.IS_WINDOWS)
    except ValueError:
        words = command.split()
    paths, whole_words = [], []
    for word in words:
        name, equals, value = word.partition("=")
        # Only a flag or a variable name ends at the first "="; a "=" after a separator is part of the path.
        if equals and "/" not in name and "\\" not in name:
            paths.append(value.strip("'\""))
            whole_words.append(word.strip("'\""))
        else:
            paths.append(word.strip("'\""))
    # Whole words go last, so they never push a later word past the callers' MAX_CALL_PATHS.
    return paths + whole_words


def path_skill_dirs(paths, cwd, home, skills_root_names):
    """The skill folders of each of the first MAX_CALL_PATHS paths, in order, without repeats."""
    return unique(skill_dir for path in paths[:MAX_CALL_PATHS]
                  for skill_dir in skill_dirs_of(path, cwd, home, skills_root_names))


def skill_dirs_of(path, cwd, home, skills_root_names):
    """The skill folders path sits in (or is), nearest first: one under each folder above it that is named as a skills
    root and has one, so a skill nested in a skill never hides the outer one. A path with no such component costs no
    disk read."""
    if not isinstance(path, str) or not path or len(path) > MAX_PATH_CHARS or "\0" in path:
        return []
    path = _home_expanded(path, home)
    if not os.path.isabs(path):
        if not cwd:
            return []
        path = os.path.join(cwd, path)
    if path.startswith("//") and not skill_fingerprint.IS_WINDOWS:
        # POSIX opens "//home/u" as "/home/u", so both spellings give one folder.
        path = "/" + path.lstrip("/")
    parts = os.path.normpath(path).split(os.sep)
    # macOS and Windows open a folder under any case of its name.
    root_indexes = [index for index in range(len(parts) - 2, 0, -1) if parts[index].lower() in skills_root_names]
    # On Windows a share is never opened: it can block past the hashing budget and is sent the user's credentials.
    if not root_indexes or (skill_fingerprint.IS_WINDOWS and engine.is_network_path(path)):
        return []
    skill_dirs = []
    for index in root_indexes:
        skill_dir = _skill_dir_below(parts, index)
        if skill_dir is not None and skill_dir not in skill_dirs:
            skill_dirs.append(skill_dir)
    return skill_dirs


def _home_expanded(path, home):
    lowered = path.lower()
    for prefix in HOME_PREFIXES:
        if lowered == prefix or lowered.startswith((prefix + "/", prefix + "\\")):
            return home + path[len(prefix):]
    return path


def _skill_dir_below(parts, root_index):
    """The first folder down the path from the skills root that holds a SKILL.md, found as discovery walks the root."""
    for end in range(root_index + 2, min(len(parts), root_index + 1 + skill_fingerprint.WALK_MAX_DEPTH) + 1):
        folder = os.sep.join(parts[:end])
        if os.path.isfile(os.path.join(folder, SKILL_FILE_NAME)):
            return folder
        if not descends_into(folder):
            return None
    return None


def fingerprints(skill_dirs, home, user_skills_roots, deadline, no_link_roots=()):
    """Deduplicated fingerprints of the first MAX_SKILL_DIRS folders; once time.monotonic() passes deadline, those
    hashed so far. File links are followed only in user_skills_roots, as discovery does, and never in no_link_roots,
    which discovery reads on their own even inside a user root."""
    found = []
    try:
        for skill_dir in unique(skill_dirs)[:MAX_SKILL_DIRS]:
            follow_file_symlinks, owner_uid = _link_rules(skill_dir, home, user_skills_roots, no_link_roots)
            fingerprint = skill_fingerprint.folder_fingerprint(skill_dir, follow_file_symlinks, owner_uid, deadline)
            if fingerprint is not None and fingerprint not in found:
                found.append(fingerprint)
    except skill_fingerprint.DeadlineExceeded:
        pass
    return found


def workspace_roots(cwd):
    """The repository root above cwd, then cwd; cwd alone outside a repository. A linked worktree's root is the
    worktree's own folder, not its main checkout's, since the agent and discovery read the worktree's files."""
    folder = cwd
    while not engine.file_exists(os.path.join(folder, GIT_ENTRY_NAME)):
        parent = os.path.dirname(folder)
        if parent == folder:
            return [cwd]
        folder = parent
    return unique([folder, cwd])


def unique(items):
    kept = []
    for item in items:
        if item not in kept:
            kept.append(item)
    return kept


def _link_rules(skill_dir, home, user_skills_roots, no_link_roots):
    owner_uid = home_owner_uid(home)
    if skill_fingerprint.IS_WINDOWS or owner_uid is None or owner_uid == 0:
        return False, None
    user_roots = [os.path.realpath(root) for root in user_skills_roots]
    unlinked_roots = [os.path.realpath(root) for root in no_link_roots]
    folder = os.path.realpath(os.path.dirname(skill_dir))
    for _ in range(skill_fingerprint.WALK_MAX_DEPTH):
        if any(_is_same_folder(folder, root) for root in unlinked_roots):
            return False, None
        if any(_is_same_folder(folder, root) for root in user_roots):
            return True, owner_uid
        folder = os.path.dirname(folder)
    return False, None


def _is_same_folder(folder, other):
    """Equal as text, or one folder spelled in another case or Unicode form; another path to the folder (a bind mount)
    is not the same."""
    if folder == other:
        return True
    try:
        return _folded(folder) == _folded(other) and os.path.samefile(folder, other)
    except (OSError, ValueError):
        return False


def _folded(path):
    return unicodedata.normalize("NFC", path.lower())


def frontmatter_name(skill_md):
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
