#!/usr/bin/env python3
"""Fingerprints of the skill folders a Cursor tool call touches, a session has attached, or a prompt invokes.

Cursor has no Skill tool. The model loads a skill by reading its SKILL.md, and a
skill typed or picked as "/name" is attached to the prompt with no read at all.
So a tool call reports the skill folder of every path it names, plus the skills
attached to the session so far (its transcript lists them), and a prompt reports
every folder each "/name" it types could be. Roots, owner and link rules mirror
Noma's endpoint discovery (mdm_scripts discover.py cursor_skill_artifacts), so
each fingerprint equals the skill inventory's.
Design: design-log/llm_firewall/NOM-15772-malicious-skill-policy.md.

Stdlib only, no f-strings/annotations - runs on any python3.
"""

import glob
import json
import os
import re
import stat
import sys
import time

try:
    from common import engine, skill_fingerprint, skill_folders
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from common import engine, skill_fingerprint, skill_folders

# The agent folders Cursor loads skills from, under the home folder and under each workspace root.
AGENT_DIRS = (".cursor", ".agents", ".claude", ".codex", ".grok")
MANAGED_SKILLS_ROOT_NAME = "skills-cursor"
# A path names a skill only under a folder with one of these names, so any other path costs no disk read.
SKILLS_ROOT_NAMES = ("skills", MANAGED_SKILLS_ROOT_NAME)
MAX_TYPED_SKILLS = 16
MAX_WORKSPACE_ROOTS = 8
TRANSCRIPT_MAX_BYTES = 64 * 1024 * 1024
# Cursor creates the transcript a few tens of ms after a session's first tool call starts its hook.
TRANSCRIPT_WAIT_SECONDS = 0.1
TRANSCRIPT_POLL_SECONDS = 0.02
ATTACHED_SKILLS_MARKER = "<manually_attached_skills>"
# Read past the block's closing tag too: an attached SKILL.md could write that tag to hide the skills after it.
ATTACHED_SKILL_PATH = re.compile(r"^Path: (.+[/\\]SKILL\.md)[ \t\r]*$", re.MULTILINE)
CONVERSATION_ID = re.compile(r"^[0-9A-Za-z-]{1,64}$")
TRANSCRIPT_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)


def tool_call_fingerprints(event, home, deadline=None):
    """Deduplicated fingerprints of the skill folders the call's paths sit in and of the session's attached skills.

    The call's own folders are hashed before the transcript is read, so a long transcript never costs them. Once
    time.monotonic() passes deadline, returns the folders hashed so far."""
    called = skill_folders.unique(_called_skill_dirs(event, home))[:skill_folders.MAX_SKILL_DIRS]
    fingerprints = _fingerprints(called, home, deadline)
    attached = []
    try:
        # extend keeps the folders found before the deadline passes.
        attached.extend(_attached_skill_dirs(event, home, deadline))
    except skill_fingerprint.DeadlineExceeded:
        pass
    attached = [skill_dir for skill_dir in skill_folders.unique(attached) if skill_dir not in called]
    for fingerprint in _fingerprints(attached[:skill_folders.MAX_SKILL_DIRS - len(called)], home, deadline):
        if fingerprint not in fingerprints:
            fingerprints.append(fingerprint)
    return fingerprints


def prompt_skills(event, home, deadline=None):
    """{"name", "skill_content_fingerprints"} for each skill the prompt types as "/name", in typed order, then an
    unnamed entry for each skill folder its attached files sit in, MAX_TYPED_SKILLS entries at most; [] when none.

    A name no folder matches is left out. Each skills root is listed once for all the names. Once time.monotonic()
    passes deadline, each name keeps the folders hashed so far."""
    names = typed_skill_names(event.get("prompt"))
    found = {}
    try:
        for candidate in _named_skill_dirs(event, home, names, deadline):
            skill_dir, follow_file_symlinks, owner_uid, matched = candidate
            fingerprint = skill_fingerprint.folder_fingerprint(skill_dir, follow_file_symlinks, owner_uid, deadline)
            for name in matched if fingerprint else ():
                if fingerprint not in found.setdefault(name, []):
                    found[name].append(fingerprint)
    except skill_fingerprint.DeadlineExceeded:
        pass
    # Only matched names count toward the limit, so words such as "/tmp" never push a skill out.
    skills = [{"name": name, "skill_content_fingerprints": found[name]}
              for name in names if found.get(name)][:MAX_TYPED_SKILLS]
    attached = skill_folders.unique(_path_skill_dirs(_attachment_paths(event), None, home))
    # The broker keeps MAX_TYPED_SKILLS entries of a prompt, so the attached skills take the room the typed ones left.
    for fingerprint in _fingerprints(attached[:MAX_TYPED_SKILLS - len(skills)], home, deadline):
        skills.append({"skill_content_fingerprints": [fingerprint]})
    return skills


def typed_skill_names(prompt):
    """Each "/name" word of the prompt, in order, without repeats: Cursor attaches a skill typed or picked anywhere in
    the prompt. A word with a second separator is a path, not a skill."""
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


def _named_skill_dirs(event, home, names, deadline):
    wanted = {}
    for name in names:
        wanted.setdefault(name.lower(), []).append(name)
    if not wanted:
        return
    for skills_root, follow_file_symlinks, owner_uid in _skills_roots(event, home):
        for candidate in skill_folders.matching_skill_dirs(skills_root, wanted, follow_file_symlinks, owner_uid,
                                                           deadline, max_depth=skill_fingerprint.WALK_MAX_DEPTH):
            yield candidate


def _skills_roots(event, home):
    """(root, follow file links, owner) in discovery's order: user, managed, plugin, then each workspace root's."""
    owner_uid = skill_folders.home_owner_uid(home)
    for skills_root in _user_skills_roots(home):
        yield skills_root, not skill_fingerprint.IS_WINDOWS, owner_uid
    yield os.path.join(home, ".cursor", MANAGED_SKILLS_ROOT_NAME), False, None
    plugin_roots = os.path.join(glob.escape(os.path.join(home, ".cursor", "plugins", "cache")), "*", "*", "*", "skills")
    for skills_root in sorted(glob.glob(plugin_roots)):
        yield skills_root, False, None
    for workspace_root in _workspace_roots(event):
        for agent_dir in AGENT_DIRS:
            yield os.path.join(workspace_root, agent_dir, "skills"), False, None


def _workspace_roots(event):
    roots = event.get("workspace_roots")
    if not isinstance(roots, list):
        return []
    return [root for root in roots if isinstance(root, str) and os.path.isabs(root)][:MAX_WORKSPACE_ROOTS]


def _called_skill_dirs(event, home):
    cwd = event.get("cwd")
    if not (isinstance(cwd, str) and os.path.isabs(cwd)):
        cwd = (_workspace_roots(event) or [None])[0]
    return _path_skill_dirs(_called_paths(event), cwd, home)


def _called_paths(event):
    hook_event_name = event.get("hook_event_name")
    if hook_event_name == "beforeReadFile":
        return [event.get("file_path")] + _attachment_paths(event)
    if hook_event_name == "beforeShellExecution":
        return skill_folders.command_paths(event.get("command"))
    tool_input = event.get("tool_input")
    if hook_event_name != "preToolUse" or not engine.is_object(tool_input):
        return []
    paths = []
    for value in tool_input.values():
        paths.extend(value if isinstance(value, list) else [value])
    return paths


def _attachment_paths(event):
    attachments = event.get("attachments")
    if not isinstance(attachments, list):
        return []
    return [attachment.get("file_path") for attachment in attachments if engine.is_object(attachment)]


def _attached_skill_dirs(event, home, deadline):
    """The folders of the skills attached to the session's prompts, read from its transcript."""
    transcript = _transcript_path(event, home, deadline)
    if transcript is None:
        return
    for text in _attached_skills_texts(transcript, deadline):
        for match in ATTACHED_SKILL_PATH.finditer(text, text.index(ATTACHED_SKILLS_MARKER)):
            # A skill body or the query can write a Path line too, so it is read as any path a call names.
            for skill_dir in _path_skill_dirs([match.group(1)], None, home):
                yield skill_dir


def _transcript_path(event, home, deadline):
    """The session's transcript file; Cursor sends no path on a session's first events, so it is looked up by id,
    waiting up to TRANSCRIPT_WAIT_SECONDS for Cursor to create it."""
    transcript = event.get("transcript_path")
    if isinstance(transcript, str) and transcript.endswith(".jsonl"):
        return transcript
    conversation_id = event.get("conversation_id")
    if not (isinstance(conversation_id, str) and CONVERSATION_ID.match(conversation_id)):
        return None
    pattern = os.path.join(glob.escape(os.path.join(home, ".cursor", "projects")), "*", "agent-transcripts",
                           conversation_id, conversation_id + ".jsonl")
    wait_until = time.monotonic() + TRANSCRIPT_WAIT_SECONDS
    if deadline is not None:
        wait_until = min(wait_until, deadline)
    while True:
        found = glob.glob(pattern)
        if found:
            return found[0]
        if time.monotonic() + TRANSCRIPT_POLL_SECONDS > wait_until:
            return None
        time.sleep(TRANSCRIPT_POLL_SECONDS)


def _attached_skills_texts(transcript, deadline):
    """The text of each user message in the transcript that attaches skills."""
    marker = ATTACHED_SKILLS_MARKER.encode("utf-8")
    try:
        fd = os.open(transcript, TRANSCRIPT_OPEN_FLAGS)
    except (OSError, ValueError):
        return
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            return
        read = 0
        for line in handle:
            skill_fingerprint.check_deadline(deadline)
            read += len(line)
            if read > TRANSCRIPT_MAX_BYTES:
                return
            if marker not in line:
                continue
            for text in _user_message_texts(line):
                if ATTACHED_SKILLS_MARKER in text:
                    yield text


def _user_message_texts(line):
    try:
        entry = json.loads(line.decode("utf-8", "replace"))
    except ValueError:
        return []
    if not engine.is_object(entry) or entry.get("role") != "user" or not engine.is_object(entry.get("message")):
        return []
    content = entry["message"].get("content")
    if isinstance(content, str):
        return [content]
    if not isinstance(content, list):
        return []
    return [part["text"] for part in content if engine.is_object(part) and isinstance(part.get("text"), str)]


def _fingerprints(skill_dirs, home, deadline):
    return skill_folders.fingerprints(skill_dirs, home, _user_skills_roots(home), deadline)


def _path_skill_dirs(paths, cwd, home):
    return skill_folders.path_skill_dirs(paths, cwd, home, SKILLS_ROOT_NAMES)


def _user_skills_roots(home):
    return [os.path.join(home, agent_dir, "skills") for agent_dir in AGENT_DIRS]
