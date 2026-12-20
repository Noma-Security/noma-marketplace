#!/usr/bin/env python3
"""Content fingerprint of a skill folder.

Must equal the content fingerprint Noma's endpoint discovery puts on the skill
inventory (mdm_scripts discover.py: _skill_file_tree + _skill_folder_hash), so a
fingerprint copied from the inventory into a policy matches what this hook sends.
Every walk, link, open and size rule below mirrors that code; change both together
(tests/python/test_skill_fingerprint.py holds golden hashes computed by it).

Stdlib only, no f-strings/annotations - runs on any python3.
"""

import hashlib
import os
import stat
import time

IS_WINDOWS = os.name == "nt"
MAX_FILE_READ_BYTES = 1024 * 1024
WALK_MAX_DEPTH = 8
WALK_SKIP_DIRS = frozenset({
    "node_modules", ".git", "__pycache__",
    ".venv", "venv", ".mypy_cache", ".pytest_cache",
    "dist", "build",
})
WINDOWS_JUNCTION_REPARSE_TAG = 0xA0000003
SYMLINK_TARGET_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
SKILL_FILE_OPEN_FLAGS = SYMLINK_TARGET_OPEN_FLAGS | getattr(os, "O_NOFOLLOW", 0)
READ_CHUNK_BYTES = 65536


class DeadlineExceeded(Exception):
    """Resolving or hashing passed the caller's deadline; the folder being hashed gets no fingerprint."""


def check_deadline(deadline):
    if deadline is not None and time.monotonic() > deadline:
        raise DeadlineExceeded()


def is_link_or_junction(path):
    try:
        st = os.lstat(path)
    except (OSError, ValueError):
        return False
    return stat.S_ISLNK(st.st_mode) or getattr(st, "st_reparse_tag", 0) == WINDOWS_JUNCTION_REPARSE_TAG


def is_safe_symlinked(path, owner_uid, is_kind=stat.S_ISREG):
    """A link counts only when its target is the expected kind and owned by owner_uid (never on Windows)."""
    try:
        st = os.stat(path)
    except (OSError, ValueError):
        return False
    return is_kind(st.st_mode) and not IS_WINDOWS and st.st_uid == owner_uid


def _walk(root, follow_file_symlinks, owner_uid, deadline):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        check_deadline(deadline)
        dirnames[:] = [d for d in dirnames
                       if not is_link_or_junction(os.path.join(dirpath, d)) and d not in WALK_SKIP_DIRS]
        rel_dir = os.path.relpath(dirpath, root)
        if rel_dir != os.curdir and len(rel_dir.split(os.sep)) >= WALK_MAX_DEPTH:
            dirnames[:] = []
        for name in filenames:
            path = os.path.join(dirpath, name)
            if not is_link_or_junction(path):
                yield path
            elif follow_file_symlinks and is_safe_symlinked(path, owner_uid):
                yield path


def _stream_sha256(handle):
    digest = hashlib.sha256()
    try:
        for chunk in iter(lambda: handle.read(READ_CHUNK_BYTES), b""):
            digest.update(chunk)
    except Exception:
        return None
    return digest.hexdigest()


def _open_checked(path, flags, accept):
    try:
        fd = os.open(path, flags)
    except (OSError, ValueError):
        return None
    try:
        st = os.fstat(fd)
    except OSError:
        os.close(fd)
        return None
    if not (stat.S_ISREG(st.st_mode) and accept(st)):
        os.close(fd)
        return None
    return os.fdopen(fd, "rb"), st


def _file_entry(path, owner_uid):
    """(size, sha256 or None) for one walked file, or None when the file is left out."""
    if os.path.islink(path):
        opened = _open_checked(path, SYMLINK_TARGET_OPEN_FLAGS,
                               lambda st: not IS_WINDOWS and st.st_uid == owner_uid)
        if opened is None:
            return None
    else:
        try:
            st = os.lstat(path)
        except OSError:
            return None
        identity = (st.st_dev, st.st_ino)
        opened = _open_checked(path, SKILL_FILE_OPEN_FLAGS, lambda opened_st: (opened_st.st_dev, opened_st.st_ino) == identity)
        if opened is None:
            # Known gap: MDM discovery hashes as root and reads this file, so the fingerprints differ and never match.
            return st.st_size, None
    handle, st = opened
    with handle:
        digest = _stream_sha256(handle) if st.st_size <= MAX_FILE_READ_BYTES else None
    return st.st_size, digest


def folder_fingerprint(skill_dir, follow_file_symlinks=False, owner_uid=None, deadline=None):
    """Hex sha256 over the folder's sorted (path, file sha256, size) lines, or None when it can't be read.

    Raises DeadlineExceeded once time.monotonic() passes deadline (None: no limit)."""
    try:
        folder_st = os.lstat(skill_dir)
    except (OSError, ValueError):
        return None
    if follow_file_symlinks and owner_uid is None:
        owner_uid = folder_st.st_uid
    index = []
    for path in _walk(skill_dir, follow_file_symlinks, owner_uid, deadline):
        check_deadline(deadline)
        entry = _file_entry(path, owner_uid)
        if entry is not None:
            index.append((os.path.relpath(path, skill_dir).replace(os.sep, "/"), entry[0], entry[1]))
    index.sort(key=lambda item: item[0])
    digest = hashlib.sha256()
    for rel, size, file_hash in index:
        digest.update(("%s\0%s\0%s\n" % (rel, file_hash or "", size)).encode("utf-8", "surrogatepass"))
    return digest.hexdigest()
