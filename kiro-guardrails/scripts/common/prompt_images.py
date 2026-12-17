#!/usr/bin/env python3
"""The images a prompt attaches.

An agent sends a pasted or dropped image to the model with the prompt, while its prompt event names only the
stored copy (attachments[].file_path). This adds the image's bytes to the event so Noma scans what the model receives.

Stdlib only, no f-strings/annotations: runs on any python3.
"""

import os

from . import debug, engine

# The model API takes no larger image, and one cap for a prompt's images keeps the send inside the hook's timeout.
MAX_TOTAL_BYTES = 5 * 1024 * 1024
# The broker scans this many images at a time, so one round of scans fits inside the hook's attempt.
MAX_IMAGES = 4
# How PNG, JPEG and GIF files start (WebP is checked apart). A file that starts otherwise is not sent, whatever the
# event says.
SIGNATURES = ((b"\x89PNG\r\n\x1a\n", "image/png"), (b"\xff\xd8\xff", "image/jpeg"), (b"GIF87a", "image/gif"),
              (b"GIF89a", "image/gif"))


def _media_type(data):
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return next((media_type for start, media_type in SIGNATURES if data.startswith(start)), None)


def _read_image(path, max_bytes):
    import stat
    # O_NONBLOCK so a FIFO swapped in for the file can't block open(); the type check is on the open fd.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            return None
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes or _media_type(data) is None:
        return None
    return data


def add_image_data(attachments, to_local=None):
    """Set "data" (base64) on each image attachment whose file could be read, up to the caps, and return how many.
    "media_type" becomes the format the bytes are in, which the broker's image reader checks them against.
    Under WSL the event's paths are Linux paths and to_local maps one to the Windows path this process can read."""
    import base64
    if to_local is not None:
        from .wsl import is_distro_path
    added, total = 0, 0
    for attachment in attachments:
        if not isinstance(attachment, dict) or attachment.get("type") != "image":
            continue
        path = attachment.get("file_path")
        if not isinstance(path, str) or not path:
            continue
        if added >= MAX_IMAGES:
            debug.log("prompt images: more than " + str(MAX_IMAGES) + "; the rest are not sent")
            break
        local_path = to_local(path) if to_local is not None else path
        # A WSL distro file is local, though its \\wsl.localhost share path looks like a network path.
        in_distro = to_local is not None and is_distro_path(path)
        if not local_path or (not in_distro and engine.is_network_path(local_path)):
            debug.log("prompt image not sent: no local path, or a network path")
            continue
        try:
            data = _read_image(local_path, MAX_TOTAL_BYTES - total)
        except Exception as e:
            debug.exc("prompt image", e)
            continue
        if data is None:
            debug.log("prompt image not sent: not an image file, or over the size cap")
            continue
        total += len(data)
        attachment["data"] = base64.b64encode(data).decode("ascii")
        attachment["media_type"] = _media_type(data)
        added += 1
    return added
