#!/usr/bin/env python3
"""Fingerprints of the skill folders a Kiro tool call touches or a prompt invokes.

Kiro has no Skill tool. Kiro CLI loads a skill the model picks with its
disclose_context tool, which carries the skill's name and no path; the model can
also read a SKILL.md, and a skill the user types as "/name" can reach the model
with no tool call at all. So a disclose_context call reports every folder its
name could be, any other tool call reports the skill folder of every path it
names, and a prompt reports every folder each "/name" it types could be. The
user root, its owner and link rules mirror Noma's endpoint discovery
(mdm_scripts discover.py _discover_kiro), so each fingerprint equals the skill
inventory's.
Design: design-log/llm_firewall/NOM-15772-malicious-skill-policy.md.

Stdlib only, no f-strings/annotations - runs on any python3.
"""

import os
import sys

try:
    from common import engine, skill_fingerprint, skill_folders
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from common import engine, skill_fingerprint, skill_folders

# A path names a skill only under a folder with this name, so any other path costs no disk read.
SKILLS_ROOT_NAMES = ("skills",)
# Kiro CLI's tool that loads a skill into the model's context, by name: {"name": "<skill>"}.
SKILL_LOADER_TOOL_NAME = "disclose_context"


def tool_call_fingerprints(event, home, kiro_home, deadline=None):
    """Deduplicated fingerprints of the skill folders the call's paths sit in, or, for disclose_context, of every
    folder the skill it names could be.

    Once time.monotonic() passes deadline, returns the folders hashed so far."""
    tool_input = event.get("tool_input")
    if not engine.is_object(tool_input):
        return []
    if event.get("tool_name") == SKILL_LOADER_TOOL_NAME:
        name = tool_input.get("name")
        found = skill_folders.named_fingerprints([name] if isinstance(name, str) and name else [],
                                                 _skills_roots(event, home, kiro_home), deadline)
        return found.get(name, [])
    skill_dirs = skill_folders.path_skill_dirs(skill_folders.argument_paths(tool_input), _call_cwd(event, tool_input),
                                               home, SKILLS_ROOT_NAMES)
    return skill_folders.fingerprints(skill_dirs, home, [_user_skills_root(kiro_home)], deadline)


def prompt_skills(event, home, kiro_home, deadline=None):
    """{"name", "skill_content_fingerprints"} for each skill the prompt types as "/name", in typed order; [] when
    none.

    A name no folder matches is left out. The roots are walked for all the names at once. Once
    time.monotonic() passes deadline, each name keeps the folders hashed so far."""
    names = skill_folders.slash_skill_names(event.get("prompt"))
    found = skill_folders.named_fingerprints(names, _skills_roots(event, home, kiro_home), deadline)
    return skill_folders.typed_skills(names, found)


def _skills_roots(event, home, kiro_home):
    """(root, follow file links, owner): the user root as discovery reads it, then the workspace's, at the
    repository root and at the cwd."""
    yield _user_skills_root(kiro_home), not skill_fingerprint.IS_WINDOWS, skill_folders.home_owner_uid(home)
    cwd = _cwd(event)
    if cwd is not None:
        for workspace_root in skill_folders.workspace_roots(cwd):
            yield os.path.join(workspace_root, ".kiro", "skills"), False, None


def _user_skills_root(kiro_home):
    return os.path.join(kiro_home, "skills")


def _cwd(event):
    cwd = event.get("cwd")
    return cwd if isinstance(cwd, str) and os.path.isabs(cwd) else None


def _call_cwd(event, tool_input):
    """A shell call's own cwd argument, else the event's."""
    cwd = tool_input.get("cwd")
    return cwd if isinstance(cwd, str) and os.path.isabs(cwd) else _cwd(event)
