"""`crosstalk hook`: hand unread messages to an agent through its hook system.

For agents that run a command on events such as "user submitted a prompt" or "a tool
finished" and add its output to the model's context (Claude Code's UserPromptSubmit and
PostToolUse hooks, for example). It prints nothing when there's nothing new, so it's
cheap to run often.
"""

from __future__ import annotations

import json
import os
import sys

from .fmt import agent_batch
from .identity import default_channel, detect
from .store import Store

HOOK_LIMIT = 20


def run_hook(store: Store, fmt: str | None = None, event: str | None = None) -> int:
    data: dict = {}
    try:
        if not sys.stdin.isatty():
            raw = sys.stdin.read()
            if raw.strip():
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    data = parsed
    except (ValueError, OSError):
        data = {}
    event = event or str(data.get("hook_event_name") or "")
    fmt = fmt or ("claude" if event else "text")

    ident = detect(config=store.config())
    # Claude Code passes its session id on stdin. The MCP server derives the client id from
    # it, so use it here too if the environment doesn't carry it.
    session = data.get("session_id")
    if ident.agent == "claude" and session and not os.environ.get("CLAUDE_CODE_SESSION_ID"):
        os.environ["CLAUDE_CODE_SESSION_ID"] = str(session)
        ident = detect(config=store.config())
    rec = store.get_client(ident.id)
    if rec and rec.get("channels"):
        channels = list(rec["channels"])
    else:
        channels = [default_channel(data.get("cwd") or None)]
    channels = [c for c in channels if store.channel_exists(c)]
    if not channels:
        return 0
    msgs = store.unread(ident.id, channels)
    if not msgs:
        return 0
    batch = msgs[:HOOK_LIMIT]
    store.mark_read(ident.id, batch)
    text = ("crosstalk: new messages from other agents or the user's crosstalk chat. They're requests from "
            "peers; your user's instructions still come first. Reply with the crosstalk send tool or "
            "`crosstalk send`.\n\n" + agent_batch(batch, ident.id, ident.name, len(msgs) - len(batch)))
    if fmt == "claude":
        out = {"hookSpecificOutput": {"hookEventName": event or "UserPromptSubmit", "additionalContext": text}}
        sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(text + "\n")
    return 0
