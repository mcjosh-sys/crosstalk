"""Waking an agent's session when a message arrives for it.

Each MCP server wakes only its own agent, so no client ever runs a command another
client chose. Modes:

  muse            `muse session-message send --target $MUSE_SESSION_ID`; wakes an idle
                  Muse session or queues for its next turn
  claude-channel  a Claude Code channel notification; needs Claude started with
                  `--dangerously-load-development-channels server:crosstalk`
  command         any shell command in CROSSTALK_WAKE_CMD, given the text on stdin
  none            nothing is pushed; the agent reads when it wants to
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from typing import Callable

from .fmt import body_for_agent, event_text, wake_text
from .identity import Identity, find_agent_ancestor
from .store import is_addressed_to
from .util import CrosstalkError

WAKE_MODES = ("auto", "none", "muse", "claude-channel", "command")
DEFAULT_LOOP_LIMIT = 30


def log(*parts) -> None:
    print("crosstalk:", *parts, file=sys.stderr, flush=True)


def loop_limit() -> int:
    try:
        return int(os.environ.get("CROSSTALK_LOOP_LIMIT", DEFAULT_LOOP_LIMIT))
    except ValueError:
        return DEFAULT_LOOP_LIMIT


def wake_policy() -> str:
    """CROSSTALK_WAKE_ON: mentions (default), all or none."""
    value = os.environ.get("CROSSTALK_WAKE_ON", "mentions").strip().lower()
    return value if value in ("mentions", "all", "none") else "mentions"


def should_wake(m: dict, me_id: str, me_name: str, streak: int, *, policy: str | None = None,
                limit: int | None = None) -> bool:
    """Whether a new message is worth interrupting an agent for.

    By default: messages from a person that aren't addressed to someone else, and
    messages that address this agent. Of the events, only being given a role, or losing
    it, wakes the agent. After `limit` agent messages in a row without a person
    speaking, agent messages stop waking anyone.
    """
    policy = policy or wake_policy()
    limit = loop_limit() if limit is None else limit
    kind = m.get("type", "msg")
    if m.get("from") == me_id or kind not in ("msg", "role") or policy == "none":
        return False
    if m.get("role") == "agent" and streak > limit:
        return False
    if kind == "role":
        return is_addressed_to(m, me_id, me_name)
    if policy == "all":
        return True
    if m.get("role") == "user" and not m.get("to"):
        return True
    return is_addressed_to(m, me_id, me_name)


class Waker:
    kind = "none"

    def deliver(self, msgs: list, ident: Identity, more: int = 0) -> bool:
        return False

    def describe(self) -> str:
        return "Nothing is pushed to you."


class MuseWaker(Waker):
    kind = "muse"

    def __init__(self, session_id: str):
        self.session_id = session_id
        self.binary = os.environ.get("CROSSTALK_MUSE_BIN") or shutil.which("muse") or _first_existing(
            os.path.join(os.environ.get("PREFIX", "/usr"), "bin", "muse"), "/usr/bin/muse", "/usr/local/bin/muse"
        ) or "muse"

    def deliver(self, msgs: list, ident: Identity, more: int = 0) -> bool:
        text = wake_text(msgs, ident.id, ident.name, more=more, via="muse")
        cmd = [self.binary, "session-message", "send", "--target", self.session_id, "--json"]
        try:
            r = subprocess.run(cmd, input=text.encode("utf-8"), capture_output=True, timeout=60)
        except (OSError, subprocess.SubprocessError) as e:
            log("muse wake failed:", e)
            return False
        if r.returncode != 0:
            log("muse wake failed:", r.stderr.decode("utf-8", "replace").strip()[:500])
            return False
        try:
            status = json.loads(r.stdout.decode("utf-8", "replace")).get("status")
        except (ValueError, AttributeError):
            status = None
        if status not in (None, "accepted", "delivered", "queued"):
            log("muse wake not accepted:", status)
            return False
        return True

    def describe(self) -> str:
        return "Messages for you are pushed into this Muse session automatically."


class CommandWaker(Waker):
    kind = "command"

    def __init__(self, command: str):
        self.command = command

    def deliver(self, msgs: list, ident: Identity, more: int = 0) -> bool:
        text = wake_text(msgs, ident.id, ident.name, more=more)
        env = dict(os.environ)
        env.update({
            "CROSSTALK_CLIENT_ID": ident.id,
            "CROSSTALK_CHANNELS": ",".join(dict.fromkeys(m["channel"] for m in msgs)),
            "CROSSTALK_SENDERS": ",".join(dict.fromkeys(m["from"] for m in msgs)),
            "CROSSTALK_MESSAGE_IDS": ",".join(f"{m['channel']}#{m['id']}" for m in msgs),
        })
        try:
            r = subprocess.run(self.command, shell=True, input=text.encode("utf-8"), capture_output=True,
                               timeout=60, env=env)
        except (OSError, subprocess.SubprocessError) as e:
            log("wake command failed:", e)
            return False
        if r.returncode != 0:
            log(f"wake command exited {r.returncode}:", r.stderr.decode("utf-8", "replace").strip()[:500])
            return False
        return True

    def describe(self) -> str:
        return "Messages for you are pushed into this session automatically."


class ClaudeChannelWaker(Waker):
    kind = "claude-channel"

    def __init__(self, notify: Callable[[str, dict], None]):
        self.notify = notify

    def deliver(self, msgs: list, ident: Identity, more: int = 0) -> bool:
        for m in msgs:
            meta = {
                "channel": m["channel"],
                "msg_id": str(m["id"]),
                "sender": m["from"],
                "role": m.get("role", "agent"),
            }
            if m.get("to"):
                meta["to"] = ",".join(m["to"])
            if m.get("reply_to"):
                meta["reply_to"] = str(m["reply_to"])
            content = body_for_agent(m) if m.get("type", "msg") == "msg" else event_text(m)
            self.notify("notifications/claude/channel", {"content": content, "meta": meta})
        if more:
            self.notify("notifications/claude/channel", {
                "content": f"{more} more unread crosstalk messages; call read to get them.",
                "meta": {"channel": msgs[-1]["channel"], "sender": "crosstalk", "role": "system"},
            })
        return True

    def describe(self) -> str:
        return ('Messages for you arrive by themselves as <channel source="crosstalk" channel=... msg_id=... '
                'sender=...> tags; reply with send, using that channel and reply_to=msg_id.')


def _first_existing(*paths):
    for p in paths:
        if p and os.path.exists(p):
            return p
    return None


def claude_channel_enabled(ident: Identity | None = None) -> bool:
    """Whether this Claude Code session loaded crosstalk as a channel.

    CROSSTALK_CLAUDE_CHANNEL=1/0 decides outright. Otherwise look for the channel flags
    naming crosstalk on the Claude process's command line.
    """
    value = os.environ.get("CROSSTALK_CLAUDE_CHANNEL", "").strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    anc = (ident.ancestor if ident else None) or find_agent_ancestor()
    if not anc or anc.agent != "claude":
        return False
    argv = anc.argv
    for i, a in enumerate(argv):
        flag = a.split("=", 1)[0]
        if flag in ("--dangerously-load-development-channels", "--channels"):
            if "crosstalk" in " ".join(argv[i:]):
                return True
    return False


def resolve_waker(mode: str | None, ident: Identity, notify: Callable[[str, dict], None]) -> Waker:
    mode = (mode or os.environ.get("CROSSTALK_WAKE") or "auto").strip().lower()
    if mode not in WAKE_MODES:
        raise CrosstalkError(f"unknown wake mode {mode!r}; use one of {', '.join(WAKE_MODES)}")
    command = os.environ.get("CROSSTALK_WAKE_CMD", "").strip()
    if mode == "auto":
        if command:
            mode = "command"
        elif ident.agent == "muse" and os.environ.get("MUSE_SESSION_ID"):
            mode = "muse"
        elif ident.agent == "claude" and claude_channel_enabled(ident):
            mode = "claude-channel"
        else:
            mode = "none"
    if mode == "command":
        if not command:
            raise CrosstalkError("wake mode 'command' needs CROSSTALK_WAKE_CMD")
        return CommandWaker(command)
    if mode == "muse":
        session = os.environ.get("MUSE_SESSION_ID")
        if not session:
            log("wake mode 'muse' needs MUSE_SESSION_ID; nothing will be pushed")
            return Waker()
        return MuseWaker(session)
    if mode == "claude-channel":
        return ClaudeChannelWaker(notify)
    return Waker()
