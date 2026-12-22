"""Bounded reads of the session's events.jsonl, which agentStop hands the hook as transcriptPath."""

import os

from common import timing

TRANSCRIPT_TAIL_BYTES = 4 * 1024 * 1024


@timing.span("transcript_tail")
def transcript_tail(transcript_path):
    """Whole JSONL records from the end of the file, at most TRANSCRIPT_TAIL_BYTES.
    One byte before the window is read to tell a record boundary from a cut record."""
    size = os.path.getsize(transcript_path)
    start = max(size - TRANSCRIPT_TAIL_BYTES - 1, 0)
    with open(transcript_path, "rb") as f:
        f.seek(start)
        raw = f.read()
    if start > 0:
        raw = raw[1:] if raw[:1] == b"\n" else raw.split(b"\n", 1)[-1]
    return raw
