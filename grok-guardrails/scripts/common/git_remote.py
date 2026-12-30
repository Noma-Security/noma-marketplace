"""The URL of the Git remote a working directory belongs to, which Noma stores on the session and its events.

Read from the repository's config file, never by running git: a hook pays for every process it starts.
A linked worktree resolves to its main checkout (engine.git_repository_root), whose config the worktree
shares. Stdlib only, no f-strings/annotations - runs on any python3.
"""

import os
import re
from urllib.parse import urlsplit, urlunsplit

from . import engine

# Remote sections sit near the top of a config; a longer file is read only this far.
MAX_CONFIG_BYTES = 256 * 1024
_SECTION_RE = re.compile(r'^\s*\[\s*remote\s+"((?:[^"\\]|\\.)*)"\s*\]', re.IGNORECASE)
_URL_RE = re.compile(r"^\s*url\s*=\s*(.*?)\s*$", re.IGNORECASE)


def _remote_urls(config_text):
    """(remote name, url) for each remote's first url, in file order."""
    urls, remote = [], None
    for line in config_text.splitlines():
        section = _SECTION_RE.match(line)
        if section:
            remote = section.group(1)
            continue
        if line.lstrip().startswith("["):
            remote = None
            continue
        match = _URL_RE.match(line) if remote is not None else None
        if match and remote not in dict(urls):
            urls.append((remote, match.group(1).strip('"')))
    return urls


def without_credentials(url):
    """A scheme URL without its userinfo, query and fragment, which can carry a token, and "" when it has no host.
    scp-style git@host:org/repo has no secret part and passes as is. Same rules as AI-DR's own sanitizer, applied
    here too so a token never leaves the machine."""
    if "://" not in url:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    host = parts.netloc.rpartition("@")[2]
    return urlunsplit((parts.scheme, host, parts.path, "", "")) if host else ""


def remote_url(cwd):
    """The URL of origin (else the first remote) of the repository cwd is in, without credentials, "" outside one or
    without a remote,
    None when a file locating or holding the repository's config exists but can't be read."""
    root = engine.git_repository_root(cwd) if isinstance(cwd, str) and cwd else None
    if not root:
        return ""
    git_entry = os.path.join(root, ".git")
    # A submodule's .git is a file pointing into its parent's .git/modules.
    git_dir = engine.gitdir_redirect(git_entry)
    if git_dir is None:
        if os.path.isfile(git_entry):
            return None
        git_dir = git_entry
    elif not os.path.isdir(git_dir):
        # Out of reach, such as a WSL worktree's Linux gitdir read from Windows: not proof of "no remote".
        return None
    # A linked worktree of a --separate-git-dir checkout keeps its config in the shared directory commondir names.
    commondir = os.path.join(git_dir, "commondir")
    if os.path.exists(commondir):
        shared_dir = engine.read_text_file(commondir, 4096)
        if not shared_dir or not shared_dir.strip():
            return None
        git_dir = os.path.normpath(os.path.join(git_dir, shared_dir.strip()))
    config = os.path.join(git_dir, "config")
    text = engine.read_text_file(config, MAX_CONFIG_BYTES)
    if text is None:
        return None if os.path.exists(config) else ""
    urls = _remote_urls(text)
    if not urls:
        return ""
    # ponytail: ignores url.<base>.insteadOf rewrites; resolve them if the stored URL must be the rewritten one.
    return without_credentials(dict(urls).get("origin") or urls[0][1])
