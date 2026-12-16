"""Senders for the hooks POST: curl, the HTTP client the Noma MDM scripts use, and
urllib as the fallback.

curl trusts the OS certificate store (corporate TLS-inspection roots), which urllib's
bundled OpenSSL may not. A sender raises NotSent when the request never left the
machine - another client may then try it without sending the event twice - and
SendFailed when it may have reached the server. The payload never rides argv.
Stdlib only, no f-strings/annotations - runs on any python3.
"""

import os
import re
import subprocess
import sys
import urllib.parse

from . import debug

SYSTEM_CURL = "/usr/bin/curl"
PROCESS_GRACE_SECONDS = 2
# Init failure (e.g. an option an old curl lacks), resolve proxy/host, connect, TLS
# handshake, certificate and CA-file errors, proxy handshake.
CURL_NOT_SENT_EXIT_CODES = frozenset([2, 5, 6, 7, 35, 58, 60, 77, 97])
CURL_TIMEOUT_EXIT_CODE = 28
# subprocess.CREATE_NO_WINDOW, which Python before 3.7 lacks.
CREATE_NO_WINDOW = 0x08000000
# `-H @file` arrived in curl 7.55; older curl (EL7 ships 7.29) sends that argument as a literal
# header, so the key never leaves. `-K` reads `header = "..."` lines on every curl version.
HEADER_FILE_MIN_CURL = (7, 55)
VERSION_PROBE_SECONDS = 5
_INTERNET_SETTINGS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
_header_file_support = {}


class SendFailed(Exception):
    """The request failed and may have reached the server."""


class NotSent(SendFailed):
    """The request never left the machine."""


def native_sender():
    """The curl sender for this platform, or None when curl is missing. curl always runs by
    absolute path: /usr/bin/curl, else on macOS the first curl on an absolute PATH entry; on
    Windows the inbox curl.exe else the first curl.exe on an absolute PATH entry. A relative
    entry (".", empty) would resolve against the agent's workspace. Linux takes only
    /usr/bin/curl: the MDM checks that curl's version as root, which cannot see a user's PATH,
    and an older curl drops the key header."""
    sender = _curl_sender()
    if sender is None or (_proxy_lookup_needed() and not _reads_registry_proxy()):
        try:
            _urllib_request()  # here, inside transport's sender_lookup span, so the hook's timings count it
        except Exception as e:
            debug.exc("urllib.request import", e)
    return sender


def _curl_sender():
    plat = sys.platform  # via a local so static analysis doesn't prune branches
    if plat == "win32":
        binary = _windows_curl()
        return CurlSender(binary, windows=True) if binary else None
    if os.access(SYSTEM_CURL, os.X_OK):
        return CurlSender(SYSTEM_CURL, linux=plat.startswith("linux"))
    if plat.startswith("linux"):
        return None
    import shutil  # only a Mac without /usr/bin/curl gets here
    path = os.pathsep.join(_absolute_path_entries())
    binary = shutil.which("curl", path=path) if path else None
    return CurlSender(binary) if binary else None


def _absolute_path_entries():
    """PATH without its relative entries ("", "."), which would resolve against the agent's
    workspace."""
    entries = (entry.strip().strip('"') for entry in os.environ.get("PATH", "").split(os.pathsep))
    return [entry for entry in entries if entry and os.path.isabs(entry)]


def _windows_curl():
    """Never the current directory - it is the agent's workspace, so a curl.exe planted there
    would receive the key - which CreateProcess and shutil.which search before PATH."""
    system_root = os.environ.get("SystemRoot", "C:\\Windows")
    # Sysnative first: a 32-bit Python on 64-bit Windows sees System32 redirected to SysWOW64.
    for system_dir in ("Sysnative", "System32"):
        inbox = os.path.join(system_root, system_dir, "curl.exe")
        if os.path.isfile(inbox):
            return inbox
    for entry in _absolute_path_entries():
        if os.path.isfile(os.path.join(entry, "curl.exe")):
            return os.path.join(entry, "curl.exe")
    return None


class Sender(object):
    """A client for the hooks POST. send() returns (status, body) for a 2xx response and
    raises NotSent or SendFailed (urllib: any exception) otherwise."""

    name = ""

    def send(self, url, headers, body, timeout):
        raise NotImplementedError


class CurlSender(Sender):
    """POSTs through curl like the MDM discovery script: /usr/bin/curl first (the OS build and
    its default trust store), the payload on stdin, the headers from a pipe. curl.exe (Schannel +
    Windows store) has no /dev/fd, so there curl reads each header from its own environment
    (--variable/--expand-header, curl 8.3+): process-creation logging (EDR, Sysmon, event 4688)
    records argv, and the key must not land in it. An older curl.exe rejects the option with
    exit 2, a not-sent failure, so urllib takes over. On Linux a curl before 7.55 reads the
    headers as a curl config (-K) from the same pipe instead."""

    name = "curl"

    def __init__(self, binary, windows=False, linux=False):
        self.binary = binary
        self.windows = windows
        self.linux = linux

    def send(self, url, headers, body, timeout):
        # -q must lead: it skips .curlrc, whose `location` would follow a redirect with the key.
        cmd = [self.binary, "-q", "-sS", "-o", "-", "-w", "\\n%{http_code} %{time_connect}",
               "-X", "POST", url, "--max-time", "%g" % timeout] + _curl_proxy_args(url)
        if self.windows:
            # Schannel checks revocation by default and fails when the CA's revocation server is
            # unreachable (common behind TLS inspection); urllib and Invoke-WebRequest never check.
            env = dict(os.environ)
            header_args = []
            for index, (name, value) in enumerate(headers.items()):
                variable = "NOMA_CURL_HEADER_" + str(index)
                env[variable] = name + ": " + value
                header_args += ["--variable", "%" + variable, "--expand-header", "{{" + variable + "}}"]
            return self._run(cmd + header_args + ["--data-binary", "@-", "--ssl-no-revoke"],
                             body.encode("utf-8"), (), timeout, env)
        if self.linux and not _reads_header_file(self.binary):
            header_lines, header_flag, source_prefix = _header_config(headers), "-K", "/dev/fd/"
        else:
            header_lines = "".join(name + ": " + value + "\n" for name, value in headers.items())
            header_flag, source_prefix = "-H", "@/dev/fd/"
        header_read, header_write = os.pipe()
        try:
            os.write(header_write, header_lines.encode("utf-8"))
            os.close(header_write)
            header_write = None
            return self._run(cmd + [header_flag, source_prefix + str(header_read), "--data-binary", "@-"]
                             + _cacert_args(), body.encode("utf-8"), (header_read,), timeout)
        finally:
            os.close(header_read)
            if header_write is not None:
                os.close(header_write)

    def _run(self, cmd, stdin_bytes, pass_fds, timeout, env=None):
        extra = {"pass_fds": pass_fds} if pass_fds else {}
        if env is not None:
            extra["env"] = env
        if sys.platform == "win32":
            # A hook launched without a console (a GUI agent) would otherwise open one per event.
            extra["creationflags"] = CREATE_NO_WINDOW
        try:
            completed = subprocess.run(cmd, input=stdin_bytes, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, timeout=timeout + PROCESS_GRACE_SECONDS,
                                       **extra)
        except subprocess.TimeoutExpired:
            raise SendFailed("curl did not exit in time")
        except OSError as e:
            raise NotSent("curl could not start: " + str(e))
        errors = _curl_errors(completed.stderr)
        if errors:
            debug.log("curl stderr: " + errors)
        return _curl_result(completed)


def _curl_errors(stderr):
    """curl's own error lines, the only stderr -sS prints: verbose or trace output would carry
    the request headers - the key included - which must never reach the debug log."""
    lines = (stderr or b"").decode("utf-8", "replace").splitlines()
    return "\n".join(line.strip() for line in lines if line.startswith("curl: "))


def _reads_header_file(binary):
    """True when this curl takes -H @file. An unknown version reads False: -K works on every curl."""
    if binary not in _header_file_support:
        _header_file_support[binary] = _probe_header_file_support(binary)
    return _header_file_support[binary]


def _probe_header_file_support(binary):
    try:
        output = subprocess.run([binary, "-q", "--version"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=VERSION_PROBE_SECONDS).stdout
    except (OSError, subprocess.SubprocessError) as e:
        debug.exc("curl --version", e)
        return False
    match = re.match(br"curl (\d+)\.(\d+)", output or b"")
    if not match:
        debug.log("curl --version reported no version; sending headers through -K")
        return False
    if (int(match.group(1)), int(match.group(2))) >= HEADER_FILE_MIN_CURL:
        return True
    debug.log("curl " + match.group(0)[5:].decode("ascii") + " predates -H @file; sending headers through -K")
    return False


def _header_config(headers):
    """The headers as curl config lines. A line break would end the quoted value and start
    another option, so such a header is refused before anything is sent."""
    lines = []
    for name, value in headers.items():
        header = name + ": " + value
        if "\r" in header or "\n" in header:
            raise NotSent("header " + name + " holds a line break")
        lines.append('header = "' + header.replace("\\", "\\\\").replace('"', '\\"') + '"\n')
    return "".join(lines)


def _curl_proxy_args(url):
    """-x for the system proxy urllib would use (Windows registry / macOS settings), which
    curl ignores. curl reads the *_proxy env vars itself, credentials included; like
    urllib, any *_proxy setting means the system proxy is not consulted."""
    if not _proxy_lookup_needed():
        return []
    parts = urllib.parse.urlsplit(url)
    if _reads_registry_proxy():
        try:
            return _proxy_args(_windows_registry_proxy(parts.scheme, parts.hostname or ""))
        except Exception as e:
            debug.exc("registry proxy read", e)
    request = _urllib_request()
    if request.getproxies_environment():
        return []
    proxy = request.getproxies().get(parts.scheme, "")
    if not proxy or request.proxy_bypass(parts.hostname or ""):
        return []
    return _proxy_args(proxy)


def _proxy_args(proxy):
    if not proxy:
        return []
    # curl speaks plain HTTP to the proxy; Python reports a bare Windows "host:port" as
    # https:// for https, which curl would read as TLS to the proxy.
    proxy_parts = urllib.parse.urlsplit(proxy if "://" in proxy else "http://" + proxy)
    return ["-x", "http://" + proxy_parts.netloc.rpartition("@")[2]]


def _proxy_lookup_needed():
    """False only when urllib would find no proxy: no *_proxy env var, and none in the OS settings its
    getproxies() reads. A failed OS check counts as a proxy, so urllib decides."""
    if _proxy_env_set():
        return True
    try:
        return _system_proxy_set()
    except Exception as e:
        debug.exc("system proxy check", e)
        return True


def _proxy_env_set():
    return any(name[-6:].lower() == "_proxy" for name in os.environ)


def _reads_registry_proxy():
    """True when _windows_registry_proxy gives what urllib would: Windows, no *_proxy env var (urllib would
    use those instead), and Python 3.13+, whose every release has the bypass rules ported here (older patch
    releases resolve the host through DNS first)."""
    return os.name == "nt" and sys.version_info >= (3, 13) and not _proxy_env_set()


def _system_proxy_set():
    if sys.platform == "darwin":
        import _scproxy
        return bool(_scproxy._get_proxies())
    if os.name == "nt":
        return _windows_proxy_enabled()
    return False


def _windows_proxy_enabled():
    """ProxyEnable as urllib's getproxies_registry reads it; a missing key or value means no proxy."""
    import winreg
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INTERNET_SETTINGS)
    except FileNotFoundError:
        return False
    try:
        return bool(winreg.QueryValueEx(key, "ProxyEnable")[0])
    except FileNotFoundError:
        return False
    finally:
        winreg.CloseKey(key)


def _windows_registry_proxy(scheme, host):
    """The proxy urllib's getproxies_registry() gives for scheme, or "" when there is none or its
    proxy_bypass_registry() bypasses host: the same reads, without loading urllib.request (~170 ms, NOM-15936)."""
    import winreg
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INTERNET_SETTINGS)
    except OSError:
        return ""
    try:
        try:
            if not winreg.QueryValueEx(key, "ProxyEnable")[0]:
                return ""
            proxy = _registry_proxies(str(winreg.QueryValueEx(key, "ProxyServer")[0])).get(scheme, "")
        except (OSError, ValueError, TypeError):
            return ""
        try:
            override = str(winreg.QueryValueEx(key, "ProxyOverride")[0])
        except OSError:
            return proxy
        return "" if override and _registry_bypassed(host, override) else proxy
    finally:
        winreg.CloseKey(key)


def _registry_proxies(server):
    """urllib's getproxies_registry() parse of ProxyServer, unchanged since 3.6: a bad entry keeps the
    ones before it."""
    proxies = {}
    try:
        if "=" not in server and ";" not in server:
            server = "http={0};https={0};ftp={0}".format(server)
        for entry in server.split(";"):
            protocol, address = entry.split("=", 1)
            if not re.match("(?:[^/:]+)://", address):
                if protocol in ("http", "https", "ftp"):
                    address = "http://" + address
                elif protocol == "socks":
                    address = "socks://" + address
            proxies[protocol] = address
        if proxies.get("socks"):
            address = re.sub(r"^socks://", "socks4://", proxies["socks"])
            proxies["http"] = proxies.get("http") or address
            proxies["https"] = proxies.get("https") or address
    except (ValueError, TypeError):
        pass
    return proxies


def _registry_bypassed(host, override):
    """urllib's _proxy_bypass_winreg_override() (3.13+): ";"-separated globs, "<local>" for dotless hosts."""
    import fnmatch
    match = re.match(r"(.*):([0-9]*)\Z", host, re.DOTALL)
    if match:
        host = match.group(1)
    for pattern in override.split(";"):
        pattern = pattern.strip()
        if pattern == "<local>":
            if "." not in host:
                return True
        elif fnmatch.fnmatch(host, pattern):
            return True
    return False


def _urllib_request():
    """urllib.request on first use: it loads ssl, http.client and email, ~35 modules that a curl
    send without a proxy never needs (NOM-15648)."""
    import urllib.request
    return urllib.request


def _ca_file():
    """CUSTOM_CA_CERT, else CURL_CA_BUNDLE (system curl ignores the latter), dropped when
    unreadable - the precedence of the MDM script's NOMA_CA_ARGS."""
    ca_file = os.environ.get("CUSTOM_CA_CERT") or os.environ.get("CURL_CA_BUNDLE") or ""
    if ca_file and not os.access(ca_file, os.R_OK):
        debug.log("CA bundle " + ca_file + " is not readable; using default TLS trust")
        return ""
    return ca_file


def _cacert_args():
    ca_file = _ca_file()
    return ["--cacert", ca_file] if ca_file else []


def _curl_result(completed):
    response_body, _, trailer = completed.stdout.decode("utf-8", "replace").rpartition("\n")
    status_text, _, connect_text = trailer.partition(" ")
    code = completed.returncode
    if code == 0:
        status = int(status_text)
        if 200 <= status < 300:
            return status, response_body
        raise SendFailed("curl got HTTP " + str(status))
    if code in CURL_NOT_SENT_EXIT_CODES or (code == CURL_TIMEOUT_EXIT_CODE and _never_connected(connect_text)):
        raise NotSent("curl exit " + str(code))
    raise SendFailed("curl exit " + str(code))


def _never_connected(connect_text):
    try:
        return float(connect_text) == 0
    except ValueError:
        return False


def _urlopen(req, timeout):
    request = _urllib_request()

    class RefuseRedirects(request.HTTPRedirectHandler):
        """A 3xx becomes an HTTPError instead of a second request: urllib re-sends the request
        headers, the x-noma-key credential among them, to wherever the redirect points, another
        origin included. curl, without -L, never follows one either."""

        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    # Built per call, like urlopen's own opener, so proxy env vars set after import still apply.
    handlers = [RefuseRedirects]
    context = _ca_context() if sys.platform.startswith("linux") else None
    if context is not None:
        handlers.append(request.HTTPSHandler(context=context))
    return request.build_opener(*handlers).open(req, timeout=timeout)


def _ca_context():
    """Default trust plus the CA file, or None without a loadable one. Linux only: a host there
    without /usr/bin/curl sends through urllib alone. urllib also runs after curl --cacert
    failed, so it must still reach the endpoint wherever default trust would."""
    ca_file = _ca_file()
    if not ca_file:
        return None
    import ssl  # here, so a python3 built without ssl still sends through curl
    context = ssl.create_default_context()
    try:
        context.load_verify_locations(cafile=ca_file)
    except OSError as e:  # ssl.SSLError included: DER, a directory, an empty file
        debug.exc("CA bundle " + ca_file + " not loaded; using default TLS trust", e)
        return None
    return context


class UrllibSender(Sender):
    """POSTs through Python's urllib - the hooks' original transport."""

    name = "urllib"

    def send(self, url, headers, body, timeout):
        req = _urllib_request().Request(url, data=body.encode("utf-8"), headers=headers, method="POST")
        resp = _urlopen(req, timeout)
        try:
            response_body = resp.read().decode("utf-8", "replace")
        except Exception as e:
            debug.exc("response read " + url, e)
            response_body = ""
        finally:
            try:
                resp.close()
            except Exception as e:
                debug.exc("response close", e)
        return resp.getcode(), response_body
