"""The Cursor desktop app's own files, read-only and under a wall-clock cap."""

import os
import sys
import threading

from common import debug

# Wall-clock cap on one read of the app's state database: a slow disk must not delay a hook.
IDE_LOOKUP_TIMEOUT_SECONDS = 0.5


def ide_app_root(home):
    """The Cursor IDE's folder under the OS's app-data root."""
    if sys.platform == "darwin":
        base = os.path.join(home, "Library", "Application Support")
    elif sys.platform.startswith("win"):
        base = os.environ.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
    return os.path.join(base, "Cursor")


def ide_state_db(home):
    """The Cursor IDE's global state database."""
    return os.path.join(ide_app_root(home), "User", "globalStorage", "state.vscdb")


def capped(read):
    """read(), or None when it takes longer than IDE_LOOKUP_TIMEOUT_SECONDS.
    ponytail: an abandoned read finishes in its daemon thread and dies with the process."""
    result = []
    worker = threading.Thread(target=lambda: result.append(read()))
    worker.daemon = True
    worker.start()
    worker.join(IDE_LOOKUP_TIMEOUT_SECONDS)
    if worker.is_alive():
        debug.log("cursor state read: gave up after " + str(IDE_LOOKUP_TIMEOUT_SECONDS) + "s")
        return None
    return result[0] if result else None
