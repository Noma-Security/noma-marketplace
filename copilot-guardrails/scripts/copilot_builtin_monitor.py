"""GitHub Copilot's Assisted Permissions denials, which no hook reports: the judge's verdict is only in
the session's events.jsonl. Read at agentStop and sent in that event's own request."""

import json
import time

from common import debug, engine, timing

import copilot_transcript

DENIALS_FIELD = "builtinMonitorDenials"
JUDGE_DECISION_SOURCES = ("assisted_approval", "unattended_fallback")
MAX_DENIALS = 50
TURN_END_WAIT_SECONDS = 1.5
TURN_END_POLL_SECONDS = 0.05
SUBAGENT_FIELDS = ("agentId", "agent_id")
TURN_END = b'"assistant.turn_end"'
AGENT_STOP_START = (b'"hook.start"', b'"agentStop"')
AGENT_STOP_HOOK = b'"hookType":"agentStop"'
TRANSCRIPT_DENIAL_HINTS = (b'"user.message"', TURN_END, b'"permission.', b'"tool.execution_start"')


def _is_agent_stop_start(line):
    return all(part in line for part in AGENT_STOP_START)


def _turn_records(raw, stop_timestamp=None):
    """The records after the window's last user.message, oldest first, and whether the turn is fully
    written. Copilot logs each hook's start before running it, so the turn is written once this
    agentStop's own hook.start (same timestamp) is in the file. A file without agentStop starts falls
    back to: its newest record is an assistant.turn_end, or it has no turn ends at all."""
    records = []
    own_stop_seen = False
    for line in reversed(raw.split(b"\n")):
        if not _is_agent_stop_start(line) and not any(hint in line for hint in TRANSCRIPT_DENIAL_HINTS):
            continue
        try:
            entry = json.loads(line.decode("utf-8", "replace"))
        except Exception:
            continue
        if not engine.is_object(entry) or not engine.is_object(entry.get("data")):
            continue
        if entry.get("type") == "hook.start":
            data = entry["data"]
            started = data.get("input") if engine.is_object(data.get("input")) else {}
            if data.get("hookType") == "agentStop" and stop_timestamp is not None \
                    and str(started.get("timestamp")) == str(stop_timestamp):
                own_stop_seen = True
            continue
        if entry.get("type") == "user.message":
            break
        records.append(entry)
    if stop_timestamp is not None and AGENT_STOP_HOOK in raw:
        complete = own_stop_seen
    else:
        complete = TURN_END not in raw or (bool(records) and records[0].get("type") == "assistant.turn_end")
    return records[::-1], complete


def find_judge_denials(records):
    """Calls the Assisted Permissions judge held for approval and that were then denied, as
    {toolName, toolArgs, reason} with the arguments of the call's own tool.execution_start."""
    starts, requests, denials = {}, {}, []
    unmatched = 0
    for entry in records:
        kind, data = entry.get("type"), entry["data"]
        if kind == "tool.execution_start" and isinstance(data.get("toolCallId"), str):
            starts[data["toolCallId"]] = data
        elif kind == "permission.requested" and isinstance(data.get("requestId"), str):
            requests[data["requestId"]] = data
        elif kind == "permission.completed":
            result = data.get("result")
            result_kind = result.get("kind") if engine.is_object(result) else None
            if not isinstance(result_kind, str) or result_kind.startswith("approved"):
                continue
            if data.get("decisionSource") not in JUDGE_DECISION_SOURCES:
                continue
            assessment = (requests.get(data.get("requestId")) or {}).get("assistedApprovalAssessment")
            if not engine.is_object(assessment) or assessment.get("status") != "completed" \
                    or assessment.get("recommendation") != "requireApproval":
                continue
            start = starts.get(data.get("toolCallId"))
            if start is None or not isinstance(start.get("toolName"), str) or "arguments" not in start:
                unmatched += 1
                continue
            denial = {"toolName": start["toolName"], "toolArgs": start["arguments"]}
            rationale = assessment.get("rationale")
            if isinstance(rationale, str) and rationale.strip():
                denial["reason"] = rationale.strip()
            denials.append(denial)
    if unmatched:
        debug.log("judge denials without their tool start in the window: " + str(unmatched))
    return denials[:MAX_DENIALS]


@timing.span("builtin_monitor")
def judge_denials(event, raw=None):
    """The judge denials of the turn this agentStop closes, read from its events.jsonl (raw: its tail, when
    already read; a turn it does not end yet is read again). agentStop fires for the main agent only; one that
    names a sub-agent is skipped, so a turn is never sent twice."""
    path = event.get("transcriptPath")
    if not isinstance(path, str) or path == "" or any(event.get(key) for key in SUBAGENT_FIELDS):
        return []
    deadline = time.monotonic() + TURN_END_WAIT_SECONDS
    while True:
        try:
            if raw is None:
                raw = copilot_transcript.transcript_tail(path)
            records, complete = _turn_records(raw, event.get("timestamp"))
            raw = None
        except Exception as e:
            debug.exc("transcript read " + str(path), e)
            return []
        if complete or time.monotonic() >= deadline:
            break
        time.sleep(TURN_END_POLL_SECONDS)
    if not complete:
        debug.log("turn end not in the transcript; reading it as it is")
    denials = find_judge_denials(records)
    cwd = event.get("cwd")
    if isinstance(cwd, str) and cwd:
        denials = [dict(denial, cwd=cwd) for denial in denials]
    timing.mark("builtin_monitor_denials", len(denials))
    return denials
