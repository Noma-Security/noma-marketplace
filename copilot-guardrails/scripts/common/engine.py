"""Generic inventory core: filesystem/stdio helpers, the (scope, kind, path,
content) artifact schema, and the discoverer harness.

Agent-agnostic and OS-agnostic. A *discoverer* is any callable ``(home, cwd)``
returning a list of ``(scope, kind, path, content)`` candidates; the core drops
empty content and emits the rest. Stdlib only.
"""

import codecs
import enum
import json
import os
import re
import socket
import stat
import sys

from . import debug, redaction, timing


def is_object(v):
    """True for a JSON object (dict); JSON arrays are list, null is None."""
    return isinstance(v, dict)


# --- filesystem / stdio (every failure degrades to None/"") ------------------


def read_json(path, max_bytes=None):
    """Parse bounded JSON, or None on any size/read/decode/parse failure."""
    try:
        with open(path, "rb") as f:
            raw = f.read(max_bytes + 1) if max_bytes is not None else f.read()
    except Exception as e:
        debug.exc("read_json open/read " + str(path), e)
        return None
    if max_bytes is not None and len(raw) > max_bytes:
        debug.log("read_json too large " + str(path))
        return None
    try:
        obj = json.loads(raw.decode("utf-8-sig"))
    except Exception as e:
        debug.exc("read_json parse " + str(path), e)
        return None
    debug.log("read_json ok " + str(path))
    return obj


@timing.span("file_read")
def read_text_file(path, max_bytes):
    """The first max_bytes of the file at path as text, or None if it can't be read."""
    if not isinstance(path, str) or not path:
        return None
    return _read_text_file(path, max_bytes)


def _read_text_file(path, max_bytes):
    try:
        # O_NONBLOCK so a FIFO swapped in for the file can't block open(); the type check is on the open fd.
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                debug.log("read_text_file not a regular file " + path)
                return None
            data = handle.read(max_bytes + 1)
        truncated = len(data) > max_bytes
        encoding = "utf-16" if data[:2] in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE) else "utf-8-sig"
        # final=False on a cut read drops a character split at the cap instead of appending U+FFFD.
        return codecs.getincrementaldecoder(encoding)("replace").decode(data[:max_bytes], final=not truncated)
    except Exception as e:
        debug.exc("read_text_file " + path, e)
        return None


def file_exists(path):
    return os.path.exists(path)


_DRIVE_REMOTE = 4
_DEVICE_PATH_PREFIXES = ("\\\\?\\", "\\\\.\\", "\\??\\")
# The device paths of a local volume, lowercased, after the prefix: a volume GUID or a disk volume.
_LOCAL_VOLUME = re.compile(r"(volume\{[0-9a-f-]+\}|globalroot\\device\\harddiskvolume[0-9]+)(\\|$)")


def _drive_type(root):
    import ctypes
    return ctypes.windll.kernel32.GetDriveTypeW(root)


def is_network_path(path):
    """True for a UNC path or, on Windows, a drive letter mapped to a share: opening either
    can block for tens of seconds while the share is offline."""
    if not isinstance(path, str):
        return False
    text = path.replace("/", "\\")
    if text.startswith(_DEVICE_PATH_PREFIXES):
        text = text[4:]
        # Windows resolves ".." in a device path, so "HarddiskVolume3\\..\\Mup\\host" or "C:\\..\\UNC\\host" is a share.
        if any(segment and not segment.strip(". ") for segment in text.split("\\")):
            return True
        if _LOCAL_VOLUME.match(text.lower()):
            return False
        # Any other device path but a drive letter can name a share: UNC\host, GLOBALROOT\Device\Mup\host.
        if text[1:2] != ":":
            return True
    elif text.startswith("\\\\"):
        return True
    if sys.platform != "win32" or len(text) < 2 or text[1] != ":":
        return False
    try:
        return _drive_type(text[:2].upper() + "\\") == _DRIVE_REMOTE
    except Exception as e:
        debug.exc("drive type of " + path, e)
        return False


def canonical_path(path, path_mod=os.path):
    """A path folded to one canonical spelling: separators/`.`/`..` collapsed
    (normpath) and case normalized (normcase). Both are no-ops on POSIX.

    For comparing two spellings of the same path ONLY. normcase lowercases on
    Windows: opening the result usually still works (NTFS is case-insensitive
    by default) but breaks on case-sensitive NTFS dirs (WSL trees) and SMB
    shares, and a reported/shown path must keep its on-disk spelling — so use
    real paths for I/O and artifacts, canonical ones for comparison keys.
    path_mod defaults to os.path; pass ntpath to force Windows semantics (tests).
    """
    return path_mod.normcase(path_mod.normpath(path))


def gitdir_redirect(git_entry):
    """The Git directory a .git file's gitdir: line points to (linked worktree, submodule), else None."""
    if not os.path.isfile(git_entry):
        return None
    try:
        with open(git_entry, "r") as handle:
            value = handle.read(4097)
    except Exception as e:
        debug.exc("gitdir read " + str(git_entry), e)
        return None
    redirect = value.strip()
    if len(value) > 4096 or not redirect.startswith("gitdir:"):
        return None
    git_dir = redirect[len("gitdir:"):].strip()
    if git_dir == "":
        return None
    if not os.path.isabs(git_dir):
        git_dir = os.path.normpath(os.path.join(os.path.dirname(git_entry), git_dir))
    return git_dir


def git_repository_root(cwd):
    """Nearest Git root, resolving valid linked worktrees to the main checkout."""
    current = cwd
    while isinstance(current, str) and current != "":
        git_entry = os.path.join(current, ".git")
        if file_exists(git_entry):
            git_dir = gitdir_redirect(git_entry)
            if git_dir is None:
                return current
            worktrees_dir = os.path.dirname(git_dir)
            main_git_dir = os.path.dirname(worktrees_dir)
            if os.path.basename(worktrees_dir) != "worktrees" \
                    or os.path.basename(main_git_dir) != ".git" \
                    or not os.path.isdir(git_dir):
                return current
            return os.path.dirname(main_git_dir)
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    return None


@timing.span("stdin")
def read_stdin():
    try:
        return sys.stdin.buffer.read().decode("utf-8-sig")
    except Exception as e:
        debug.exc("read_stdin", e)
        return ""


# username_source / userIdv2Source values: where the hook found the identity it reports. A directory email
# carries the name of the directory source it came from (common.directory).
USERNAME_SOURCE_AGENT_ACCOUNT = "agent_account"
USERNAME_SOURCE_GIT = "git"
USERNAME_SOURCE_OS_USER = "os_user"


def enrich_identity(payload, username, source=None):
    """Add endpoint identity to a payload, best-effort."""
    try:
        hostname = socket.gethostname()
    except Exception as e:
        debug.exc("gethostname", e)
        hostname = ""
    if hostname:
        payload["hostname"] = hostname
    if username:
        payload["username"] = username
        if source:
            payload["username_source"] = source
    debug.log("enriched hostname=" + ("yes" if hostname else "no") +
              " username=" + ("yes" if username else "no"))
    return payload


def add_user_id_v2(payload, username, source):
    """The directory-first identity, beside the username the hook has always sent (NOM-15442):
    the backend picks which one a session shows."""
    if username:
        payload["userIdv2"] = username
        payload["userIdv2Source"] = source
    return payload


class NoLlmBaseUrl(enum.Enum):
    """Sent as llm_base_url when there is no URL to send. The backend cleans the value as a host:
    a lower-case word without spaces is stored and shown as it is, and an empty value stores nothing."""
    DEFAULT = "default"  # none configured: the agent calls its own default endpoint
    NOT_RESOLVED = ""  # one may be configured, but it could not be read or cleaned


@timing.span("llm_base_url")
def add_llm_base_url(event, resolve):
    """Add llm_base_url to the event: the host of the URL resolve() returns, or the NoLlmBaseUrl
    value it returns (NOT_RESOLVED also when resolve() or the cleaning fails)."""
    try:
        url = resolve()
        sent = url.value if isinstance(url, NoLlmBaseUrl) else redaction.clean_url(url)
    except Exception as e:
        debug.exc("llm base url", e)
        sent = ""
    event["llm_base_url"] = sent or NoLlmBaseUrl.NOT_RESOLVED.value


def resolve_username(sources):
    """First non-empty identity from ordered (name, resolve) pairs, or ""."""
    return resolve_identity(sources)[0]


def resolve_identity(sources, field="username"):
    """(identity, name) of the first non-empty identity from ordered (name, resolve) pairs, or
    ("", None). A resolver may return (identity, name) to name its own source, as the directory lookup does.
    A resolver that raises is logged and skipped so identity never breaks a hook."""
    for source, resolve in sources:
        try:
            username = resolve()
        except Exception as e:
            debug.exc(field + " lookup (" + source + ")", e)
            continue
        if isinstance(username, tuple):
            username, source = username
        if username:
            debug.log(field + " source=" + source)
            return username, source
    return "", None


# --- artifact / payload assembly ---------------------------------------------


def make_artifact(scope, kind, path, content):
    return {"scope": scope, "kind": kind, "path": path, "content": content}


@timing.span("inventory")
def build_inventory(discoverer, home, cwd):
    """Run a discoverer and keep only non-empty artifacts. Best-effort: a
    discoverer error yields whatever was collected so far (never raises), so a
    discovery failure can't break the hook."""
    artifacts = []
    try:
        for scope, kind, path, content in discoverer(home, cwd):
            if is_object(content) and len(content) > 0:
                artifacts.append(make_artifact(scope, kind, path, content))
    except Exception as e:
        debug.exc("build_inventory discoverer", e)
    timing.mark("inventory_artifacts", len(artifacts))
    debug.log("build_inventory: " + str(len(artifacts)) + " artifact(s) kept")
    return artifacts


def build_payload(event, discoverer, home, cwd_fallback):
    """Add the per-scope MCP inventory to a parsed hook event and return it.

    Pure (no stdin/stdout/env) so it is directly unit-testable. ``event`` is the
    already-parsed event dict; its own cwd wins, and cwd_fallback is used only
    when the event omits it.
    """
    if isinstance(event.get("cwd"), str) and event["cwd"] != "":
        cwd = event["cwd"]
    else:
        cwd = cwd_fallback
    event["mcp_artifacts"] = build_inventory(discoverer, home, cwd) if discoverer else []
    return event
