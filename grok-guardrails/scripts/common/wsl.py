"""Claude Code running inside a WSL2 distro whose events reach this Windows hook over interop.

With wslInheritsWindowsSettings, Claude Code in WSL runs the Windows hook command, so this process
is Windows Python while the event's paths (cwd, transcript_path, file_path) and the user's
~/.claude files belong to the distro. A WslContext maps those Linux paths to the Windows paths
that reach the same files (\\\\wsl.localhost\\<distro>\\..., or C:\\... for /mnt/c/...) and back.

Agent-agnostic: any hook whose agent runs inside WSL with the Windows hook command can use it.
Stdlib only, no f-strings/annotations: runs on any python3.
"""

import os
import re
import sys

from . import debug, timing

WSL_SHARE = "\\\\wsl.localhost\\"
# Interop starts a Windows process in the distro's directory as \\wsl.localhost\<distro>\... (or the older
# \\wsl$\<distro>\...); a directory under /mnt/<drive> arrives as <DRIVE>:\... and names no distro.
_DISTRO_CWD = re.compile(r"^\\\\(?:\?\\UNC\\)?(wsl\.localhost|wsl\$)\\([^\\]+)", re.IGNORECASE)
_MOUNTED_DRIVE = re.compile(r"^/mnt/([A-Za-z])(?=/|$)")
_WINDOWS_DRIVE = re.compile(r"^([A-Za-z]):[\\/]?")
_CLAUDE_PROJECTS = "/.claude/projects/"


def is_distro_path(path):
    """True for an absolute Linux path inside the distro: it maps to the distro's own share. Anything under /mnt/ is
    not, because a mount there (a drive, /mnt/wsl, a network share) may be remote and slow to read."""
    return isinstance(path, str) and path.startswith("/") and not path.startswith("/mnt/")


def windows_paths(paths):
    """The Windows paths of a list: a Linux one such as /etc/... would resolve against this process's working
    directory, which may be the distro share."""
    return [path for path in paths if not path.startswith("/")]


def names_directory(mapped, directory, same_path):
    """True when a path mapped by to_windows names directory. A distro share path is compared exactly: distro paths
    are case-sensitive, so case folding would match a case-only sibling. A drive path is compared with same_path,
    as Windows does."""
    if isinstance(mapped, str) and not mapped.startswith("\\\\"):
        return same_path(mapped, directory)
    return mapped == directory


class WslContext(object):
    def __init__(self, distro, home, share=WSL_SHARE):
        # The distro's name, or "" when the event came from a /mnt/<drive> directory, which names none.
        self.distro = distro
        # The distro user's home as a Linux path, or "" when the event did not reveal it.
        self.home = home
        self.share = share

    def to_windows(self, path):
        """The Windows path reaching a Linux path's file; "" for a distro path when the distro is unknown, and
        the input unchanged when it is not an absolute Linux path."""
        if not isinstance(path, str) or not path.startswith("/"):
            return path
        mounted = _MOUNTED_DRIVE.match(path)
        if mounted:
            return mounted.group(1).upper() + ":\\" + path[mounted.end():].lstrip("/").replace("/", "\\")
        if not self.distro:
            return ""
        return self.share + self.distro + path.replace("/", "\\")

    def to_linux(self, path):
        """The Linux path the distro uses for a path to_windows produced, or the input unchanged."""
        if not isinstance(path, str):
            return path
        prefix = self.share + self.distro
        if self.distro and path.lower().startswith(prefix.lower()):
            rest = path[len(prefix):].replace("\\", "/")
            return rest if rest.startswith("/") else "/" + rest
        drive = _WINDOWS_DRIVE.match(path)
        if drive:
            return "/mnt/" + drive.group(1).lower() + "/" + path[drive.end():].replace("\\", "/")
        return path

    def with_distro(self, distro):
        return WslContext(distro, self.home, self.share)

    @timing.span("wsl_home_check")
    def has_readable_home(self):
        """True when the distro user's home is known, can be listed, and its ~/.claude.json (if any) can be read; not,
        for example, a session run as another user than the one the share reads as: the home's config is then unknown."""
        home = self.windows_home()
        return bool(home) and _listable(home) and _readable_if_present(os.path.join(home, ".claude.json"))

    def windows_home(self):
        """The distro user's home as a Windows path, or "" when the distro or the home is unknown: home-based
        reads must then be skipped, never fall back to the Windows user's files."""
        return self.to_windows(self.home) if self.home else ""


def _listable(path):
    try:
        os.listdir(path)
        return True
    except Exception as e:
        debug.exc("list " + path, e)
        return False


def _readable_if_present(path):
    try:
        open(path, "rb").close()
        return True
    except FileNotFoundError:
        return True
    except Exception as e:
        debug.exc("open " + path, e)
        return False


def _linux_home(event):
    """The distro user's home from the event: transcript_path is <home>/.claude/projects/..., else a cwd
    under /home/<user> or /root."""
    transcript = event.get("transcript_path")
    if isinstance(transcript, str) and _CLAUDE_PROJECTS in transcript:
        return transcript.split(_CLAUDE_PROJECTS, 1)[0]
    cwd = event.get("cwd")
    if isinstance(cwd, str):
        parts = cwd.split("/")
        if len(parts) >= 3 and parts[1] == "home" and parts[2]:
            return "/home/" + parts[2]
        if cwd == "/root" or cwd.startswith("/root/"):
            return "/root"
    return ""


def detect(event, platform=None, getcwd=os.getcwd):
    """A WslContext when this Windows hook got an event from Claude Code inside WSL, else None.

    The event is WSL's when its cwd is a Linux path while this process runs on Windows. The distro comes
    from this process's interop working directory; under /mnt/<drive> that names none, and the context
    then maps only drive paths until with_distro names it (see distro_from_process_tree).
    """
    platform = sys.platform if platform is None else platform
    cwd = event.get("cwd") if isinstance(event, dict) else None
    if platform != "win32" or not isinstance(cwd, str) or not cwd.startswith("/"):
        return None
    try:
        match = _DISTRO_CWD.match(getcwd())
    except Exception as e:
        debug.exc("getcwd", e)
        match = None
    home = _linux_home(event)
    if not match:
        debug.log("WSL event (cwd " + cwd + ") from no distro directory")
        return WslContext("", home)
    debug.log("WSL event from distro " + match.group(2) + ", home " + (home or "(unknown)"))
    return WslContext(match.group(2), home, "\\\\" + match.group(1) + "\\")


_DISTRO_ID = re.compile(r"--distro-id\s+\"?\{?([0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12})\}?")
_LXSS = "Software\\Microsoft\\Windows\\CurrentVersion\\Lxss"
_MAX_ANCESTORS = 12


def _distro_id_near(pid, procs, cmdline_of):
    """The --distro-id GUID of the session's interop server, or "". WSL starts a Windows process as a child of the
    session's wsl.exe, whose child wslhost.exe --distro-id {GUID} serves interop; once wsl.exe exits, that
    wslhost.exe is the parent itself. procs maps pid -> (parent pid, image name); cmdline_of reads a command line."""
    seen = set()
    ancestor = procs.get(pid, (0, ""))[0]
    while ancestor in procs and ancestor not in seen and len(seen) < _MAX_ANCESTORS:
        seen.add(ancestor)
        if procs[ancestor][1].lower() == "wslhost.exe":
            hosts = [ancestor]
        else:
            hosts = [p for p, (parent, name) in procs.items() if parent == ancestor and name.lower() == "wslhost.exe"]
        for host in hosts:
            match = _DISTRO_ID.search(cmdline_of(host) or "")
            if match:
                return match.group(1)
        ancestor = procs[ancestor][0]
    return ""


def _distro_name(guid):
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _LXSS + "\\{" + guid + "}") as key:
        return winreg.QueryValueEx(key, "DistributionName")[0]


def distro_from_process_tree():
    """The name of the WSL distro that started this Windows process, or "". Reads the process tree and the
    registry only (no process start, no distro share opened); undocumented WSL internals, so any miss is "".
    About 25 ms, so callers use it only when the working directory named no distro (a /mnt/<drive> session)."""
    if sys.platform != "win32":
        return ""
    try:
        from . import _wsl_win32
        guid = _distro_id_near(os.getpid(), _wsl_win32.process_table(), _wsl_win32.command_line)
        name = _distro_name(guid) if guid else ""
    except Exception as e:
        debug.exc("distro from process tree", e)
        return ""
    name = name if isinstance(name, str) else ""
    debug.log("distro from process tree: " + (name or "(none)"))
    return name
