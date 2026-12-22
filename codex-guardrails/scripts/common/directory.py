"""The OS directory's email for the logged-in user, from the first source that has one, with that source's name.

macOS, one ``dscl`` read: the Kandji Passport and Jamf Connect login accounts, then EMailAddress (set by MDM,
Platform SSO or a directory bind). Windows, in-process: ``GetUserNameExW(NameUserPrincipal)`` (domain accounts; the
API ``whoami /upn`` calls, since starting whoami.exe is slow under an EDR), then the Entra identity cache and the
workplace-join email from the registry. These are the sources the MDM discovery script reports, under the same
names and in the same order. ("", None) on Linux and on any failure.

OS-portable, stdlib only, no f-strings/annotations - runs on any python3.
"""

import os
import re
import subprocess
import sys
import threading

from . import credentials
from . import debug

# The (name, resolve) pair engine.resolve_identity takes; the lookup names its own source.
LOOKUP = "directory"
# One cap for every hook: the lookup runs on prompts, which wait for it.
DEFAULT_TIMEOUT_SECONDS = 1
DSCL = "/usr/bin/dscl"
# Sent as userIdv2Source; the MDM-reported ones keep the MDM discovery script's names.
SOURCE_WINDOWS_UPN = "windows_upn"
SOURCE_ENTRA_IDENTITY_CACHE = "entra_identity_cache"
SOURCE_ENTRA_WORKPLACE_JOIN = "entra_workplace_join"
SOURCE_MACOS_DSCL_EMAIL = "macos_dscl_email"
SOURCE_KANDJI_PASSPORT = "kandji_passport"
SOURCE_JAMF_CONNECT_OIDC = "jamf_connect_oidc"
# The MDM discovery script's order: the login accounts before the directory email.
DSCL_ATTRIBUTES = (("dsAttrTypeNative:io.kandji.KandjiLogin.LinkedAccountName", SOURCE_KANDJI_PASSPORT),
                   ("dsAttrTypeNative:OIDCProviderUserName", SOURCE_JAMF_CONNECT_OIDC),
                   ("dsAttrTypeStandard:EMailAddress", SOURCE_MACOS_DSCL_EMAIL))
_MAX_EMAIL_CHARS = 320
_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+$")
NAME_USER_PRINCIPAL = 8  # EXTENDED_NAME_FORMAT NameUserPrincipal
PROFILE_LIST = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
IDENTITY_CACHE = r"SOFTWARE\Microsoft\IdentityStore\Cache\%s\IdentityCache\%s"
# The identity cache keeps the user's entry under the user's own SID or under LocalSystem's.
SYSTEM_SID = "S-1-5-18"
WORKPLACE_JOIN_INFO = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\WorkplaceJoin\JoinInfo"


def directory_identity(timeout=DEFAULT_TIMEOUT_SECONDS):
    """(email, source), or ("", None). Never raises."""
    user = credentials.current_user()
    if not user:
        return "", None
    plat = sys.platform  # via a local so static analysis doesn't prune branches
    if plat == "darwin":
        attributes = [attribute for attribute, _ in DSCL_ATTRIBUTES]
        return _first_email(_dscl_values(_run([DSCL, "-plist", ".", "-read", "/Users/" + user] + attributes, timeout)))
    if plat.startswith("win"):
        return _with_timeout(_windows_identity, timeout, "Windows")
    return "", None


def _dscl_values(out):
    """(value, source) pairs from dscl's -plist output, in DSCL_ATTRIBUTES order; a missing attribute is skipped."""
    if not out:
        return []
    import plistlib  # macOS only; keeps it off the other platforms' startup
    try:
        doc = plistlib.loads(out.encode("utf-8"))
    except Exception as e:
        debug.exc("directory lookup (dscl plist)", e)
        return []
    if not isinstance(doc, dict):
        return []
    values = []
    for attribute, source in DSCL_ATTRIBUTES:
        found = doc.get(attribute)
        if isinstance(found, list):
            values.extend((value, source) for value in found)
    return values


def _first_email(values):
    """The first email-shaped (value, source) pair as (email, source), or ("", None)."""
    for value, source in values:
        email = _email(value) if isinstance(value, str) else ""
        if email:
            return email, source
    return "", None


def _windows_identity():
    for source, read in ((SOURCE_WINDOWS_UPN, lambda: [_user_principal_name()]),
                         (SOURCE_ENTRA_IDENTITY_CACHE, _identity_cache_upns),
                         (SOURCE_ENTRA_WORKPLACE_JOIN, _workplace_join_emails)):
        try:
            email = _first_email((value, source) for value in read())[0]
        except Exception as e:
            debug.exc("directory lookup (" + source + ")", e)
            continue
        if email:
            return email, source
    return "", None


def _identity_cache_upns():
    import winreg
    return [_registry_string(winreg.HKEY_LOCAL_MACHINE, IDENTITY_CACHE % (reader, sid), "UserName")
            for sid in _current_user_sids() for reader in (sid, SYSTEM_SID)]


def _workplace_join_emails():
    import winreg
    return [_registry_string(winreg.HKEY_CURRENT_USER, WORKPLACE_JOIN_INFO + "\\" + thumbprint, "UserEmail")
            for thumbprint in _registry_subkeys(winreg.HKEY_CURRENT_USER, WORKPLACE_JOIN_INFO)]


def _current_user_sids():
    """SIDs whose ProfileList entry is this user's home: the registry keeps no SID for the process's user."""
    import winreg
    home = os.path.normcase(os.path.expanduser("~"))
    return [sid for sid in _registry_subkeys(winreg.HKEY_LOCAL_MACHINE, PROFILE_LIST)
            if os.path.normcase(os.path.expandvars(
                _registry_string(winreg.HKEY_LOCAL_MACHINE, PROFILE_LIST + "\\" + sid, "ProfileImagePath"))) == home]


def _open_key(hive, subkey):
    import winreg
    # The 64-bit view: a 32-bit Python would otherwise read the WOW6432Node copy.
    return winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)


def _registry_string(hive, subkey, name):
    import winreg
    try:
        with _open_key(hive, subkey) as key:
            value = winreg.QueryValueEx(key, name)[0]
    except OSError:
        return ""
    return value if isinstance(value, str) else ""


def _registry_subkeys(hive, subkey):
    import winreg
    try:
        with _open_key(hive, subkey) as key:
            return [winreg.EnumKey(key, i) for i in range(winreg.QueryInfoKey(key)[0])]
    except OSError:
        return []


def _user_principal_name():
    """The UPN, or "" (error 1332 for local and Entra-only accounts)."""
    import ctypes  # Windows only; keeps it off the other platforms' startup
    secur32 = ctypes.WinDLL("secur32", use_last_error=True)
    get_name = secur32.GetUserNameExW
    get_name.argtypes = [ctypes.c_int, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_ulong)]
    get_name.restype = ctypes.c_ubyte
    size = ctypes.c_ulong(_MAX_EMAIL_CHARS + 1)
    buf = ctypes.create_unicode_buffer(size.value)
    if not get_name(NAME_USER_PRINCIPAL, buf, ctypes.byref(size)):
        debug.log("directory lookup (GetUserNameExW) failed with error " + str(ctypes.get_last_error()))
        return ""
    return buf.value


def _with_timeout(fn, timeout, name):
    """fn() on a daemon thread, or ("", None) after timeout: an in-process call cannot be killed, so a lookup stuck on an
    unreachable domain controller is abandoned instead, and dies with the hook process."""
    result = [("", None)]

    def target():
        try:
            result[0] = fn()
        except Exception as e:
            debug.exc("directory lookup (" + name + ")", e)

    worker = threading.Thread(target=target, name="noma-directory-lookup")
    worker.daemon = True
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        debug.log("directory lookup (" + name + ") timed out after " + str(timeout) + "s")
        return "", None
    return result[0]


def _email(value):
    value = value.strip()
    if len(value) > _MAX_EMAIL_CHARS or not _EMAIL.match(value):
        return ""
    return value


def _run(cmd, timeout):
    """stdout of cmd, or "" on any failure."""
    try:
        completed = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=timeout)
    except Exception as e:
        debug.exc("directory lookup (" + os.path.basename(cmd[0]) + ")", e)
        return ""
    if completed.returncode != 0:
        debug.log("directory lookup (" + os.path.basename(cmd[0]) + ") exited " + str(completed.returncode))
        return ""
    return completed.stdout.decode("utf-8", "replace")
