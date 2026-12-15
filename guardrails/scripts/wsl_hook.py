#!/usr/bin/env python3
"""Claude Code inside WSL2 running this Windows hook over interop (wslInheritsWindowsSettings).

hook.py imports this module only on Windows. It finds the distro (common/wsl.py), maps the paths this process
reads to Windows, and builds the MCP inventory from the distro's files.

Stdlib only, no f-strings/annotations: runs on any python3.
"""

import os
import sys

try:
    from common import debug, engine, timing, wsl
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from common import debug, engine, timing, wsl

from mcp_discovery import discover_claude_code, project_root


def detect(event):
    """The event's WslContext when it came from Claude Code inside WSL, else None. A session under /mnt/<drive> takes
    its distro from the process tree."""
    context = wsl.detect(event)
    if context is None:
        return None
    timing.mark("wsl_distro_source", "working_dir" if context.distro else "process_tree")
    if not context.distro:
        with timing.span("wsl_distro_lookup"):
            context = context.with_distro(wsl.distro_from_process_tree())
    # Distro names are case-insensitive in WSL; the backend logs this mark but never tags a metric with it.
    timing.mark("wsl_distro", context.distro.lower())
    return context


def local_view(event, context):
    """The event with the paths this process reads (transcript, instructions file, cwd) mapped to Windows. The sent
    event keeps its own paths."""
    local = dict(event)
    for key in ("transcript_path", "file_path", "cwd"):
        local[key] = context.to_windows(event.get(key))
    return local


def with_inventory(event, local, context):
    """The event plus the inventory from the distro's files, or the event alone when the distro home is unreadable or
    anything fails: no inventory, never a broken hook."""
    try:
        if not context.has_readable_home():
            debug.log("WSL event with no readable distro home; no MCP inventory")
            return event
        discovered = engine.build_payload(dict(local),
                                          lambda home, cwd: discover_claude_code(home, cwd, context.to_windows),
                                          context.windows_home(), local.get("cwd"))
        artifacts = [dict(artifact, path=context.to_linux(artifact.get("path")))
                     for artifact in discovered.get("mcp_artifacts") or []]
    except Exception as e:
        debug.exc("WSL MCP inventory; none sent", e)
        return event
    event["mcp_artifacts"] = artifacts
    return event


def windows_managed_settings_files():
    """Windows managed settings files, lowest precedence first: managed-settings.json, then the managed-settings.d
    drop-ins in name order. Claude Code in WSL applies them through wslInheritsWindowsSettings."""
    root = os.path.join(os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles") or "C:\\Program Files",
                        "ClaudeCode")
    drop_in = os.path.join(root, "managed-settings.d")
    try:
        names = sorted(name for name in os.listdir(drop_in) if name.lower().endswith(".json"))
    except OSError:
        names = []
    return [os.path.join(root, "managed-settings.json")] + [os.path.join(drop_in, name) for name in names]


def settings_files(context, local_cwd):
    """Claude Code's settings files for the session, in its precedence order (user, project, local project, managed);
    "" for the user file when the distro home is unknown."""
    paths = [os.path.join(context.windows_home(), ".claude", "settings.json") if context.windows_home() else ""]
    if local_cwd:
        root = project_root(local_cwd, context.to_windows)
        paths += [os.path.join(root, ".claude", "settings.json"), os.path.join(root, ".claude", "settings.local.json")]
    return paths + windows_managed_settings_files()
