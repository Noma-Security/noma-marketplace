"""Timings of a hook's local work before its POST, sent as the x-noma-hook-timings header.

One recorder per process (module state). ``start()`` starts the clock, ``span(name)`` times
a block (repeats of a name sum; a dotted name is a child of its prefix and is included in
it), ``mark(name, value)`` records a fact (key_source, inventory_artifacts, payload_bytes).
``header_value(attempt)`` encodes the snapshot as base64url (no padding) of compact JSON, within
the caps the backend enforces (NOM-15278); the snapshot is frozen at the first call, so a retry
resends it with only ``attempt`` changed, under the same random ``request_id``. Names and
integers only: never a secret, path, hostname or username.

Every function swallows its own errors: timing must never break or change a hook.
Stdlib only, no f-strings/annotations - runs on any python3.
"""

import base64
import functools
import json
import os
import re
import struct
import sys
import time

from . import debug

HEADER = "x-noma-hook-timings"
VERSION = 1
KILL_SWITCH = "NOMA_HOOK_TIMINGS"
MAX_ENCODED_BYTES = 2048
MAX_SPANS = 32
MAX_MS = 10 * 60 * 1000
NAME = re.compile(r"^[a-z0-9_.]{1,48}\Z")
MARK_STRING = re.compile(r"^[a-z0-9_.-]{0,64}\Z")
# The backend's bounds for the integer marks; any other integer mark is capped at the artifacts bound.
MARK_LIMITS = {"payload_bytes": 1 << 30, "inventory_artifacts": 1000000}
DEFAULT_MARK_LIMIT = 1000000
RESERVED = ("v", "total_ms", "spans_ms", "os", "python", "truncated", "request_id", "attempt")
# Image names (lowercase, no .exe) of what the hook commands start python from; any other parent is the agent itself.
LAUNCHERS = ("powershell", "pwsh", "cmd", "uv", "sh", "bash", "dash", "zsh")
# Launchers followed above python's parent: Git Bash alone is two bash.exe, and a command that starts a shell
# of its own (the MDM PowerShell wrapper, run_hook.cmd) adds one.
MAX_AGENT_SHELL_HOPS = 4

_state = {"start": None, "spans": {}, "marks": {}, "truncated": False, "frozen": None, "entry": False,
          "created": None}


def _now():
    return time.monotonic()


def _ms(seconds, limit=MAX_MS):
    return min(max(int(round(seconds * 1000)), 0), limit)


def start(started=None):
    """Start the clock at started (a time.monotonic() value; default now); the time from
    started until now is recorded as `startup`. An entry script passes the STARTED it took
    right after its stdlib imports, so the snapshot also reports `interpreter`: the time from
    the OS creating the process until started."""
    try:
        now = _now()
        _state["start"] = now if started is None else started
        if started is not None:
            _state["entry"] = True
            _add("startup", now - started)
    except Exception as e:
        debug.exc("timing start", e)


def _add(name, seconds):
    if not isinstance(name, str) or not NAME.match(name):
        debug.log("timing span dropped: invalid name")
        return
    spans = _state["spans"]
    if name not in spans and len(spans) >= MAX_SPANS:
        _state["truncated"] = True
        return
    spans[name] = spans.get(name, 0.0) + max(seconds, 0.0)


class span(object):
    """with timing.span("credentials.store"): ... - adds the block's wall time to the span;
    @timing.span("config") on a function does the same for each of its calls. An exception
    propagates unchanged."""

    def __init__(self, name):
        self.name = name
        self.began = None

    def __enter__(self):
        try:
            if _state["start"] is None:
                _state["start"] = _now()
            self.began = _now()
        except Exception as e:
            debug.exc("timing span", e)
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            if self.began is not None:
                _add(self.name, _now() - self.began)
        except Exception as e:
            debug.exc("timing span", e)
        return False

    def __call__(self, fn):
        name = self.name

        @functools.wraps(fn)
        def timed(*args, **kwargs):
            with span(name):  # a fresh instance per call, so recursion and threads don't share began
                return fn(*args, **kwargs)
        return timed


def mark(name, value):
    """Record a top-level fact: a non-negative int (capped) or a short [a-z0-9_.-] string."""
    try:
        if not isinstance(name, str) or not NAME.match(name) or name in RESERVED:
            debug.log("timing mark dropped: invalid name")
            return
        if isinstance(value, int) and not isinstance(value, bool):
            _state["marks"][name] = min(max(value, 0), MARK_LIMITS.get(name, DEFAULT_MARK_LIMIT))
        elif isinstance(value, str) and MARK_STRING.match(value):
            _state["marks"][name] = value
        else:
            debug.log("timing mark " + name + " dropped: invalid value")
    except Exception as e:
        debug.exc("timing mark", e)


def os_name():
    plat = sys.platform
    if plat == "darwin":
        return "darwin"
    if plat.startswith("linux"):
        return "linux"
    if plat == "win32":
        return "windows"
    return "other"


def _process_age():
    """Seconds since the OS created this process, or None. Stdlib only; never raises."""
    try:
        started = _own_started()
        return _os_now() - started
    except Exception as e:
        debug.exc("timing process age", e)
        return None


def _own_started():
    """This process's creation time from _started, read once; raises when it cannot be read."""
    if _state["created"] is None:
        _state["created"] = _started(os.getpid())[0]
    return _state["created"]


def _os_now():
    """Now on the clock _started reads: since boot on Linux, the wall clock elsewhere."""
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes
        now = wintypes.FILETIME()
        ctypes.WinDLL("kernel32").GetSystemTimePreciseAsFileTime(ctypes.byref(now))  # same 100 ns UTC clock as created
        return ((now.dwHighDateTime << 32) | now.dwLowDateTime) / 1e7
    if sys.platform.startswith("linux"):
        with open("/proc/uptime") as f:
            return float(f.read().split()[0])
    return time.time()


def _started(pid):
    """(creation time of pid in seconds on an OS clock every process shares, its image name);
    raises when it cannot be read. Stdlib only."""
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes
        kernel32 = ctypes.WinDLL("kernel32")  # own instance: no restype shared with other modules
        kernel32.OpenProcess.restype = wintypes.HANDLE
        handle = wintypes.HANDLE(kernel32.OpenProcess(0x1000, False, pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle.value:
            raise OSError("OpenProcess failed")
        try:
            created, exited, kernel, user = [wintypes.FILETIME() for _ in range(4)]
            name = ctypes.create_unicode_buffer(1024)
            size = wintypes.DWORD(len(name))
            if not kernel32.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(exited),
                                            ctypes.byref(kernel), ctypes.byref(user)):
                raise OSError("GetProcessTimes failed")
            if not kernel32.QueryFullProcessImageNameW(handle, 0, name, ctypes.byref(size)):
                raise OSError("QueryFullProcessImageNameW failed")
            return ((created.dwHighDateTime << 32) | created.dwLowDateTime) / 1e7, name.value
        finally:
            kernel32.CloseHandle(handle)
    if sys.platform.startswith("linux"):
        with open("/proc/%d/stat" % pid) as f:
            name, fields = f.read().split("(", 1)[1].rsplit(")", 1)
        return int(fields.split()[19]) / float(os.sysconf("SC_CLK_TCK")), name  # field 22 starttime
    if sys.platform == "darwin":
        info = _darwin_kinfo_proc(pid)
        sec, usec = struct.unpack_from("qi", info, 0)  # kp_proc.p_starttime is the first field
        return sec + usec / 1e6, info.raw[243:260].split(b"\0", 1)[0].decode("ascii", "replace")  # kp_proc.p_comm
    raise OSError("unsupported platform")


def _darwin_kinfo_proc(pid):
    """struct kinfo_proc of pid; raises when there is no such process."""
    import ctypes
    libc = ctypes.CDLL("/usr/lib/libc.dylib")
    info = ctypes.create_string_buffer(648)  # sizeof(struct kinfo_proc)
    size = ctypes.c_size_t(len(info))
    mib = (ctypes.c_int * 4)(1, 14, 1, pid)  # CTL_KERN, KERN_PROC, KERN_PROC_PID
    if libc.sysctl(mib, 4, info, ctypes.byref(size), None, 0) != 0 or not size.value:  # no such pid: 0 bytes
        raise OSError("sysctl failed")
    return info


def _parent_pid(pid):
    """The pid the OS recorded as the creator of pid; raises when it cannot be read. That process may have
    exited and its pid may belong to another one by now: the caller checks the creation times."""
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes
        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.OpenProcess.restype = wintypes.HANDLE
        handle = wintypes.HANDLE(kernel32.OpenProcess(0x1000, False, pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle.value:
            raise OSError("OpenProcess failed")
        try:
            # PROCESS_BASIC_INFORMATION is six pointer-sized fields; the last is InheritedFromUniqueProcessId.
            info = (ctypes.c_void_p * 6)()
            query = ctypes.WinDLL("ntdll").NtQueryInformationProcess
            query.argtypes = [wintypes.HANDLE, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p]
            query.restype = ctypes.c_long
            if query(handle, 0, ctypes.byref(info), ctypes.sizeof(info), None) != 0:
                raise OSError("NtQueryInformationProcess failed")
            return info[5] or 0
        finally:
            kernel32.CloseHandle(handle)
    if sys.platform.startswith("linux"):
        with open("/proc/%d/stat" % pid) as f:
            return int(f.read().rsplit(")", 1)[1].split()[1])  # field 4 ppid
    if sys.platform == "darwin":
        return struct.unpack_from("i", _darwin_kinfo_proc(pid), 560)[0]  # kp_eproc.e_ppid
    raise OSError("unsupported platform")


def _launcher_ms():
    """ms from the OS creating the process that launched this python until it created this one,
    or None: the parent is not one of LAUNCHERS (the agent started python itself, so the parent
    is the long-lived agent), it cannot be read, or the value is implausible. Never raises."""
    try:
        parent_started, name = _started(os.getppid())
        if _image(name) not in LAUNCHERS:
            return None
        seconds = _own_started() - parent_started
        # ponytail: the last hop only (_agent_shell_ms has the launchers above it), and only the 60 s bound
        # tells a launcher shell from a terminal the hook was run in.
        return _ms(seconds) if 0 <= seconds <= 60 else None
    except Exception as e:
        debug.exc("timing launcher", e)
        return None


def _image(name):
    """An image name as LAUNCHERS lists it: no directory, lowercase, no .exe."""
    name = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name[:-4] if name.endswith(".exe") else name


def _agent_shell_ms():
    """ms from the OS creating the first launcher the agent started until it created the launcher that started
    this python, or None: python's parent is not a launcher, or nothing above it is one. With the agent running
    the hook command in a shell and the command starting one of its own (Claude Code on Windows: Git Bash, then
    the MDM PowerShell wrapper), this is the agent's shell; `launcher` stays the last hop. Never raises."""
    try:
        pid = os.getppid()
        launched, name = _started(pid)
        if _image(name) not in LAUNCHERS:
            return None
        first = launched
        for _ in range(MAX_AGENT_SHELL_HOPS):
            try:
                pid = _parent_pid(pid)
                started, name = _started(pid)
            except Exception:  # the chain ends at a process this user may not read, the agent's included
                break
            # A recorded parent may be gone and its pid reused: only a launcher created before its child, and
            # not long before, belongs to this chain.
            if _image(name) not in LAUNCHERS or not 0 <= first - started <= 60:
                break
            first = started
        return _ms(launched - first) if first < launched else None
    except Exception as e:
        debug.exc("timing agent shell", e)
        return None


def _interpreter_ms(began):
    """ms from the OS creating this process until the clock started at began, or None when
    unknown or implausible (a wall-clock jump). Time before python exists is _launcher_ms."""
    age = _process_age()
    if age is None:
        return None
    seconds = age - (_now() - began)
    # ponytail: 60 s bound only rejects clock jumps; a real interpreter start is far below it.
    return _ms(seconds) if 0 <= seconds <= 60 else None


def snapshot():
    """The decoded header: v, total_ms, spans_ms, the marks, os, python, truncated, request_id; None on failure.
    total_ms is the whole time before the POST: the clock since start() plus `interpreter`,
    `launcher` and `agent_shell`, each only when known."""
    try:
        before = {}
        spans = _state["spans"]
        if _state["entry"] and "interpreter" not in spans and len(spans) < MAX_SPANS - 3:
            probe = _now()
            launcher = _launcher_ms()
            before = {"interpreter": _interpreter_ms(_state["start"]), "launcher": launcher,
                      "agent_shell": None if launcher is None else _agent_shell_ms()}
            _add("interpreter_probe", _now() - probe)  # the OS reads' own cost, inside total_ms, even when they fail
        now = _now()
        began = _state["start"] if _state["start"] is not None else now
        snap = {"v": VERSION, "total_ms": _ms(now - began),
                "spans_ms": dict((name, _ms(seconds)) for name, seconds in spans.items())}
        for name, ms in before.items():
            if ms is not None:
                snap["spans_ms"][name] = ms
                snap["total_ms"] = min(snap["total_ms"] + ms, MAX_MS)
        snap.update(_state["marks"])
        snap.update({"os": os_name(), "python": "%d.%d.%d" % tuple(sys.version_info[:3]),
                     "truncated": _state["truncated"], "request_id": os.urandom(16).hex()})
        return snap
    except Exception as e:
        debug.exc("timing snapshot", e)
        return None


def _encode(snap):
    raw = json.dumps(snap, separators=(",", ":"), sort_keys=True).encode("ascii")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def fit(snap):
    """base64url of snap within MAX_ENCODED_BYTES, dropping child spans before parents (and
    flagging truncated) until it fits; None when it cannot. Trims snap in place."""
    value = _encode(snap)
    spans = snap["spans_ms"]
    order = sorted(name for name in spans if "." in name) + sorted(name for name in spans if "." not in name)
    while len(value) > MAX_ENCODED_BYTES:
        if not order:
            return None
        del spans[order.pop(0)]
        snap["truncated"] = True
        value = _encode(snap)
    return value


def _disabled():
    from . import installed_config  # at call time: installed_config imports engine, which imports this module
    return (installed_config.env_value(KILL_SWITCH)[0] or "").strip() == "0"


def header_value(attempt=1):
    """The x-noma-hook-timings value for the given send attempt (1 = first request off the
    machine), or None when NOMA_HOOK_TIMINGS=0, too large, or on any failure. With NOMA_DEBUG
    the decoded snapshot is logged as one line."""
    try:
        if _disabled():
            return None
        if _state["frozen"] is None:
            _state["frozen"] = snapshot()
        if _state["frozen"] is None:
            return None
        snap = dict(_state["frozen"], spans_ms=dict(_state["frozen"]["spans_ms"]), attempt=attempt)
        value = fit(snap)
        debug.log("hook timings " + json.dumps(snap, separators=(",", ":"), sort_keys=True)
                  + ("" if value else " (too large; not sent)"))
        return value
    except Exception as e:
        debug.exc("timing header", e)
        return None


def _reset():
    """Forget everything recorded; for tests (the live hook records once per process)."""
    _state.update({"start": None, "spans": {}, "marks": {}, "truncated": False, "frozen": None, "entry": False,
                   "created": None})
