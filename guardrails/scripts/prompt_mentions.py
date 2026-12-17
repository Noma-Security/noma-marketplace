#!/usr/bin/env python3
"""The text files a prompt attaches with @-mentions.

Claude Code sends a mentioned file's text to the model with the prompt and fires no tool hook for it, so
UserPromptSubmit carries only the "@path". This reads the same files so Noma scans what the model receives.

Stdlib only, no f-strings/annotations: runs on any python3.
"""

import ntpath
import os
import posixpath
import re

from common import debug, engine

# Claude Code attaches a text file up to this size; a larger one reaches the model as a note without content, even
# when the mention names a line range.
MAX_FILE_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 1024 * 1024
MAX_FILES = 20
# The file caps count only files that were read. Missing and denied mentions cost time too, and a hook that outlasts
# its time budget sends nothing at all.
MAX_MENTIONS = 500
# Of a longer text Claude Code attaches only the first lines, and nothing when those are too long as well; the model
# gets the rest with Read calls, which have their own hook events. It counts a token as four UTF-16 units.
MAX_ATTACHED_TOKENS = 25000
MAX_ATTACHED_LINES = 2000
# Claude Code sends these as an image or a stub, never as text.
NON_TEXT_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf")

# Claude Code's own patterns. Its \b is ASCII-only, so it is spelled out: the mention ends where a letter, digit or
# underscore meets any other character, which drops trailing punctuation ("@a.txt," names a.txt).
_WORD = "[A-Za-z0-9_]"
_BOUNDARY = "(?:(?<=" + _WORD + ")(?!" + _WORD + ")|(?<!" + _WORD + ")(?=" + _WORD + "))"
QUOTED_MENTION = re.compile(r'(?:^|\s)@"([^"]+)"')
BARE_MENTION = re.compile(r"(?:^|\s)@([^\s]+)" + _BOUNDARY)
LINE_RANGE = re.compile(r"^([^#]+)(?:#L(\d+)(?:-(\d+))?)?(?:#[^#]*)?$")


def mentions(prompt):
    """(path, first line, last line) of each @-mention, in Claude Code's order; the lines are None without "#L"."""
    names = [name for name in QUOTED_MENTION.findall(prompt) if not name.endswith(" (agent)")]
    names += [name for name in BARE_MENTION.findall(prompt) if not name.startswith('"')]
    found, seen = [], set()
    for name in names:
        match = LINE_RANGE.match(name)
        if not match:
            continue
        first = int(match.group(2)) if match.group(2) else None
        last = int(match.group(3)) if match.group(3) else first
        mention = (match.group(1), first, last)
        if mention not in seen:
            seen.add(mention)
            found.append(mention)
    return found


def _resolve(name, cwd, home, path_mod):
    if name == "~" or name.startswith("~/"):
        if not home:
            return None
        return path_mod.normpath(path_mod.join(home, name[2:]))
    if path_mod.isabs(name):
        return path_mod.normpath(name)
    if not cwd:
        return None
    return path_mod.normpath(path_mod.join(cwd, name))


def _too_long(text):
    units = len(text.encode("utf-16-le", "surrogatepass")) // 2
    return (units + 2) // 4 > MAX_ATTACHED_TOKENS


def _read(path, first, last):
    if os.path.splitext(path)[1].lower() in NON_TEXT_EXTENSIONS:
        return None
    if not os.path.isfile(path) or os.path.getsize(path) > MAX_FILE_BYTES:
        return None
    content = engine.read_text_file(path, MAX_FILE_BYTES)
    # As Claude Code does: "#L0" attaches the whole file, and only a newline ends a line (not a form feed or U+2028).
    lines = re.split("\r?\n", content or "")
    if first:
        lines = lines[first - 1:last]
    content = "\n".join(lines)
    # A NUL marks a binary file, which Claude Code does not attach.
    if not content or "\x00" in content:
        return None
    if _too_long(content):
        content = "\n".join(lines[:MAX_ATTACHED_LINES])
        if _too_long(content):
            return None
    return content


def _real(path):
    """The path with its links resolved, or as written when Windows cannot reach it (an unmounted share raises)."""
    try:
        return os.path.realpath(path)
    except (OSError, ValueError):
        return path


def _normal(path):
    """A path as "/part/part" in lower case without a drive colon: one form for POSIX, Windows and WSL share paths."""
    return "/" + path.replace("\\", "/").replace(":", "").strip("/").lower()


def _glob(pattern):
    """A gitignore glob as a regex: "*" and "?" stay inside one path part, "**" crosses parts."""
    regex, index = "", 0
    while index < len(pattern):
        if pattern.startswith("**/", index):
            regex, index = regex + "(?:.*/)?", index + 3
        elif pattern.startswith("**", index):
            regex, index = regex + ".*", index + 2
        elif pattern[index] == "*":
            regex, index = regex + "[^/]*", index + 1
        elif pattern[index] == "?":
            regex, index = regex + "[^/]", index + 1
        elif pattern[index] == "[" and "]" in pattern[index + 2:]:
            # ponytail: any character class matches any one character, wider than the class and never narrower.
            regex, index = regex + "[^/]", pattern.index("]", index + 2) + 1
        else:
            regex, index = regex + re.escape(pattern[index]), index + 1
    return regex


def _denied(paths, rules, cwd, home):
    """Whether a Read deny rule covers one of the paths, as Claude Code 2.1.348 was seen to match them: a gitignore
    glob under the rule's root ("//" the filesystem, "~/" home, "/" the project of its settings file, else cwd, where
    a pattern without a slash matches at any depth), covering a file or a folder above it. rules are (pattern, that
    project or None). A rule whose root is unknown is tried at any depth of the whole path: none is read around."""
    candidates = set(_normal(candidate) for path in paths for candidate in (path, _real(path)))
    for pattern, project in rules:
        pattern = pattern.replace("\\", "/").replace(":", "").lower()
        any_depth = False
        if pattern.startswith("//"):
            roots, pattern = ["/"], pattern[2:]
        elif pattern.startswith("~/"):
            roots, pattern = [home], pattern[2:]
        elif pattern.startswith("/"):
            roots, pattern = [project], pattern[1:]
        else:
            roots, pattern = [cwd], pattern[2:] if pattern.startswith("./") else pattern
            any_depth = "/" not in pattern.rstrip("/")
        pattern = pattern.rstrip("/")
        if not pattern:
            return True
        if not roots[0]:
            roots, any_depth = ["/"], True
        covers = re.compile(("(?:.*/)?" if any_depth else "") + _glob(pattern) + "$")
        for root in set(_normal(root).rstrip("/") for root in (roots[0], _real(roots[0]))):
            for candidate in candidates:
                if not candidate.startswith(root + "/"):
                    continue
                parts = candidate[len(root) + 1:].split("/")
                if any(covers.match("/".join(parts[:end])) for end in range(1, len(parts) + 1)):
                    return True
    return False


def mentioned_files(prompt, cwd, home, read_deny_rules, to_local=None):
    """[{"file_path", "content"}] for the text files the prompt mentions. cwd and home are the session's own; under
    WSL they are Linux paths and to_local maps a resolved path to the Windows path this process can read.
    read_deny_rules() gives the session's Read deny rules as _denied takes them, or None when they are unknown."""
    if not isinstance(prompt, str) or "@" not in prompt:
        return []
    found = mentions(prompt)
    if len(found) > MAX_MENTIONS:
        debug.log("mentioned files: more than " + str(MAX_MENTIONS) + " mentions; the rest are not read")
        found = found[:MAX_MENTIONS]
    deny = read_deny_rules() if found else []
    if deny is None:
        debug.log("mentioned files: Read deny rules unknown; none sent")
        return []
    path_mod = posixpath if to_local is not None else (ntpath if os.name == "nt" else posixpath)
    files, total = [], 0
    for name, first, last in found:
        if len(files) >= MAX_FILES:
            debug.log("mentioned files: more than " + str(MAX_FILES) + "; the rest are not sent")
            break
        path = _resolve(name, cwd, home, path_mod)
        local_path = to_local(path) if path and to_local is not None else path
        if not local_path:
            continue
        # A WSL distro file maps to the distro's own share, which is this machine's; a mount under /mnt/ may be remote.
        own_share = False
        if to_local is not None:
            from common import wsl
            own_share = wsl.is_distro_path(path)
        if not own_share and engine.is_network_path(local_path):
            continue
        if _denied([path, local_path], deny, cwd, home):
            debug.log("mentioned file under a Read deny rule; not sent")
            continue
        try:
            content = _read(local_path, first, last)
        except Exception as e:
            debug.exc("mentioned file " + local_path, e)
            continue
        if content is None:
            continue
        size = len(content.encode("utf-8", "replace"))
        if total + size > MAX_TOTAL_BYTES:
            debug.log("mentioned files: over " + str(MAX_TOTAL_BYTES) + " bytes in all; the rest are not sent")
            break
        total += size
        files.append({"file_path": path, "content": content})
    return files
