"""Bounded reads of the session's events.jsonl, which agentStop hands the hook as transcriptPath."""

import os

from common import timing

TRANSCRIPT_TAIL_BYTES = 4 * 1024 * 1024


@timing.span("transcript_tail")
def transcript_tail(transcript_path, limit=None):
    """Whole JSONL records from the end of the file, at most limit bytes (TRANSCRIPT_TAIL_BYTES by default).
    One byte before the window is read to tell a record boundary from a cut record."""
    limit = TRANSCRIPT_TAIL_BYTES if limit is None else limit
    size = os.path.getsize(transcript_path)
    start = max(size - limit - 1, 0)
    with open(transcript_path, "rb") as f:
        f.seek(start)
        raw = f.read()
    if start > 0:
        raw = raw[1:] if raw[:1] == b"\n" else raw.split(b"\n", 1)[-1]
    return raw
