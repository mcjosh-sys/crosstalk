"""The interactive chat (`crosstalk chat`) and the read-only live view (`crosstalk tail`)."""

from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path

from .fmt import client_line, paint, render, role_text, unicode_ok, use_color
from .identity import detect, hostname, project_dir
from .store import HEARTBEAT_SECONDS, Store, Tailer, holder_key, is_addressed_to, next_streak
from .term import TerminalTitle, chat_title
from .util import CrosstalkError, check_name, now_iso, slug, tilde
from .wake import loop_limit

HELP = """\
Type a message and press Enter to send it to the current channel.
  @id or @name in the text addresses (and wakes) that client, @role the agents with that
  role in the channel, and @all everyone.
Commands:
  /to ID[,ID...] TEXT    send TEXT addressed to those clients
  /reply N TEXT          answer message N in the current channel (addresses its sender)
  /attach PATH [TEXT]    send a file, with TEXT if given (quote a path that has spaces)
  /c CHANNEL             switch the current channel (joins it if needed)
  /join CHANNEL...       join channels and switch to the first
  /leave CHANNEL         stop following a channel
  /add AGENT...          add agents (ids or names) to the current channel
  /remove AGENT...       take agents out of the current channel
  /role [AGENT]          show the roles in the current channel, or one agent's
  /role AGENT ROLE [BRIEF]
                         give an agent (id or name) a role here, told to it; @ROLE reaches it
  /role AGENT --clear    take an agent's role away
  /channels              list channels
  /who [CHANNEL]         who's connected
  /history [N]           show the last N messages of the current channel
  /topic [TEXT]          show or set the channel topic
  /resume                let agents wake each other again after the loop guard paused them
  /quit                  leave (Ctrl-D works too)
Start a message with // to send text that begins with /.
"""


class Printer:
    """Prints lines above the input prompt without mangling what the user is typing."""

    def __init__(self):
        self.lock = threading.Lock()
        self.prompt = ""
        try:
            import readline  # noqa: F401  (POSIX only; enables line editing)
            self.readline = readline
        except ImportError:
            self.readline = None
        self.tty = sys.stdout.isatty()

    def line(self, text: str) -> None:
        with self.lock:
            if self.readline and self.tty and self.prompt:
                buf = self.readline.get_line_buffer()
                sys.stdout.write("\r\x1b[K" + text + "\n" + self.prompt + buf)
            else:
                sys.stdout.write(text + "\n")
            sys.stdout.flush()


def _split_path(rest: str) -> tuple:
    """A path (quoted if it has spaces) and the text after it."""
    rest = rest.strip()
    if rest[:1] in ("'", '"'):
        end = rest.find(rest[0], 1)
        if end == -1:
            raise CrosstalkError("the path's closing quote is missing")
        return rest[1:end], rest[end + 1:].strip()
    path, _, text = rest.partition(" ")
    return path, text.strip()


def _merge_recent(store: Store, channels: list, n: int) -> list:
    msgs = []
    for ch in channels:
        msgs.extend(store.history(ch, limit=n))
    msgs.sort(key=lambda m: (m.get("ts", ""), m.get("channel", ""), m.get("id", 0)))
    return msgs[-n:] if n else msgs


class Chat:
    def __init__(self, store: Store, channels: list, name: str | None = None, bell: bool = False):
        self.store = store
        self.ident = detect(name=name, config=store.config(), unique=True, role="user")
        self.channels = list(dict.fromkeys(channels))
        self.current = self.channels[0]
        self.color = use_color(sys.stdout)
        self.uni = unicode_ok(sys.stdout)
        self.out = Printer()
        self.stop = threading.Event()
        self.tailers: dict = {}
        self.streaks: dict = {}
        self.paused_noted: set = set()
        self.present: dict = {}
        # The terminal title names the session and counts messages from others that
        # arrived since you last pressed Enter, with "@" if one of them was for you.
        self.title = TerminalTitle(lock=self.out.lock)
        self.ring = bell
        self.count_lock = threading.Lock()
        self.unseen = 0
        self.mentioned = False

    # ---- registry -----------------------------------------------------------

    def _record(self, rec=None) -> dict:
        return {
            "id": self.ident.id,
            "name": self.ident.name,
            "role": "user",
            "agent": None,
            "via": "chat",
            "pid": os.getpid(),
            "host": hostname(),
            "platform": sys.platform,
            "project": tilde(str(project_dir())),
            "channels": list(self.channels),
            "default_channel": self.current,
            "wake": "none",
            "started": (rec or {}).get("started") or now_iso(),
            "last_seen": time.time(),
            "connected": not self.stop.is_set(),
        }

    def _save(self) -> None:
        self.store.update_client(self.ident.id, self._record)

    # ---- display ------------------------------------------------------------

    def show(self, m: dict) -> None:
        self.out.line(render(m, me=self.ident.id, color=self.color, show_channel=len(self.channels) > 1
                             or m.get("channel") != self.current, uni=self.uni))

    def note(self, text: str) -> None:
        self.out.line(paint(text, 2, self.color))

    def _prompt(self) -> str:
        return f"#{self.current}> "

    def _update_title(self) -> None:
        with self.count_lock:
            text = chat_title(self.current, self.unseen, self.mentioned)
        self.title.set(text)

    def _arrived(self, m: dict) -> None:
        if m.get("from") == self.ident.id or m.get("type", "msg") != "msg":
            return
        mention = is_addressed_to(m, self.ident.id, self.ident.name)
        with self.count_lock:
            self.unseen += 1
            self.mentioned = self.mentioned or mention
        if mention and self.ring:
            self.title.bell()
        self._update_title()

    def _seen(self) -> None:
        with self.count_lock:
            changed = self.unseen or self.mentioned
            self.unseen, self.mentioned = 0, False
        if changed:
            self._update_title()

    # ---- background ---------------------------------------------------------

    def _add_channel(self, ch: str) -> None:
        self.store.ensure_channel(ch, by=self.ident.id)
        if ch not in self.channels:
            self.channels.append(ch)
        if ch not in self.tailers:
            self.tailers[ch] = Tailer(self.store, ch)
            self.streaks[ch] = self.store.agent_streak(ch)

    def _poll(self) -> None:
        last_beat = last_presence = 0.0
        while not self.stop.wait(0.3):
            try:
                for ch, t in list(self.tailers.items()):
                    for m in t.poll():
                        self.streaks[ch] = next_streak(self.streaks.get(ch, 0), m)
                        self.show(m)
                        self._arrived(m)
                        if self.streaks[ch] > loop_limit() and ch not in self.paused_noted:
                            self.paused_noted.add(ch)
                            self.note(f"-- #{ch}: {loop_limit()} agent messages in a row without you; agents no "
                                      "longer wake each other there. Send a message or /resume to restart.")
                        elif self.streaks[ch] == 0:
                            self.paused_noted.discard(ch)
                now = time.time()
                if now - last_beat >= HEARTBEAT_SECONDS:
                    self._save()
                    last_beat = now
                if now - last_presence >= 2:
                    self._presence()
                    last_presence = now
            except Exception as e:  # keep the chat alive
                self.note(f"-- error: {e}")

    def _presence(self) -> None:
        now = {}
        for c in self.store.clients():
            if c["online"] and c["id"] != self.ident.id:
                for ch in c.get("channels") or []:
                    if ch in self.channels:
                        now[(c["id"], ch)] = c
        for key, c in now.items():
            if key not in self.present:
                label = c["id"] + (f" ({c['agent']})" if c.get("agent") and c.get("agent") != c.get("name") else "")
                self.note(f"-- {label} joined #{key[1]}")
        for key in self.present:
            if key not in now:
                self.note(f"-- {key[0]} left #{key[1]}")
        self.present = now

    # ---- commands -----------------------------------------------------------

    def _send(self, text: str, to=None, reply_to=None, files=None) -> None:
        try:
            self.store.post(self.current, self.ident.sender(), text, to=to, reply_to=reply_to, files=files)
        except CrosstalkError as e:
            self.note(f"-- {e}")

    def _channel(self, value: str) -> str:
        return check_name(slug(value.lstrip("#")) or value, "channel name")

    def handle(self, line: str) -> bool:
        s = line.strip()
        if not s:
            return True
        if s.startswith("//"):
            self._send(s[1:])
            return True
        if not s.startswith("/"):
            self._send(s)
            return True
        cmd, _, rest = s[1:].partition(" ")
        cmd, rest = cmd.lower(), rest.strip()
        try:
            return self._command(cmd, rest)
        except CrosstalkError as e:
            self.note(f"-- {e}")
            return True

    def _command(self, cmd: str, rest: str) -> bool:
        if cmd in ("q", "quit", "exit"):
            return False
        if cmd in ("h", "help", "?"):
            self.out.line(HELP.rstrip())
        elif cmd == "to":
            target, _, text = rest.partition(" ")
            if not target or not text.strip():
                raise CrosstalkError("usage: /to ID[,ID...] TEXT")
            self._send(text, to=target.split(","))
        elif cmd in ("r", "reply"):
            num, _, text = rest.partition(" ")
            if not num.isdigit() or not text.strip():
                raise CrosstalkError("usage: /reply N TEXT")
            orig = self.store.get_message(self.current, int(num))
            if not orig:
                raise CrosstalkError(f"no message {num} in #{self.current}")
            to = [orig["from"]] if orig["from"] != self.ident.id else None
            self._send(text, to=to, reply_to=int(num))
        elif cmd in ("attach", "file", "upload"):
            path, text = _split_path(rest)
            if not path:
                raise CrosstalkError("usage: /attach PATH [TEXT]")
            self._send(text, files=[Path(path).expanduser()])
        elif cmd in ("c", "switch", "go"):
            if not rest:
                raise CrosstalkError("usage: /c CHANNEL")
            ch = self._channel(rest)
            self._add_channel(ch)
            self.current = ch
            self._save()
            self._update_title()
            self.note(f"-- now talking in #{ch}")
        elif cmd == "join":
            names = [self._channel(x) for x in rest.replace(",", " ").split()]
            if not names:
                raise CrosstalkError("usage: /join CHANNEL...")
            for ch in names:
                self._add_channel(ch)
            self.current = names[0]
            self._save()
            self._update_title()
            for m in _merge_recent(self.store, names, 10):
                self.show(m)
            self.note(f"-- joined {', '.join('#' + c for c in names)}; talking in #{self.current}")
        elif cmd in ("leave", "part"):
            ch = self._channel(rest) if rest else self.current
            if ch in self.channels and len(self.channels) == 1:
                raise CrosstalkError("that's your only channel; /join another first or /quit")
            if ch in self.channels:
                self.channels.remove(ch)
                self.tailers.pop(ch, None)
                if self.current == ch:
                    self.current = self.channels[0]
                self._save()
                self._update_title()
            self.note(f"-- left #{ch}; talking in #{self.current}")
        elif cmd in ("add", "remove"):
            adding = cmd == "add"
            names = rest.replace(",", " ").split()
            if not names:
                raise CrosstalkError(f"usage: /{cmd} AGENT...")
            ch = self.current
            for rec in {r["id"]: r for r in (self.store.find_agent(n) for n in names)}.values():
                if adding:
                    if not self.store.add_member(ch, rec["id"], self.ident.sender()):
                        self.note(f"-- {rec['id']} is in #{ch} already")
                    elif not rec["online"]:
                        self.note(f"-- {rec['id']} is offline; it gets #{ch} if that session reconnects")
                elif not self.store.remove_member(ch, rec["id"], self.ident.sender()):
                    self.note(f"-- {rec['id']} isn't in #{ch}")
        elif cmd in ("channels", "ls", "list"):
            for ch in self.store.channel_names():
                meta = self.store.channel_meta(ch)
                mark = "*" if ch in self.channels else " "
                topic = f"  {meta.get('topic')}" if meta.get("topic") else ""
                roles = ", ".join(f"{key} ({entry['name']})" for key, entry in sorted(self.store.roles(ch).items()))
                roles = f"  roles: {roles}" if roles else ""
                self.out.line(f" {mark} #{ch}  {self.store.last_id(ch)} msgs{roles}{topic}")
        elif cmd == "who":
            ch = self._channel(rest) if rest else None
            recs = [c for c in self.store.clients() if c["online"] and (ch is None or ch in (c.get("channels") or []))]
            if not recs:
                self.note("-- nobody is connected")
            for c in sorted(recs, key=lambda c: c["id"]):
                self.out.line("  " + client_line(c, self.ident.id, self.store.client_roles(c)))
        elif cmd in ("history", "hist"):
            n = int(rest) if rest.isdigit() else 20
            for m in self.store.history(self.current, limit=n):
                self.show(m)
        elif cmd == "topic":
            if rest:
                self.store.set_topic(self.current, rest, self.ident.sender())
            else:
                topic = self.store.channel_meta(self.current).get("topic")
                self.note(f"-- #{self.current} topic: {topic}" if topic else f"-- #{self.current} has no topic")
        elif cmd == "role":
            self._role(rest)
        elif cmd == "resume":
            self.store.post(self.current, self.ident.sender(), "resumed automatic wake-ups", type="resume")
        else:
            raise CrosstalkError(f"unknown command /{cmd}; /help lists them")
        return True

    def _role(self, rest: str) -> None:
        ch = self.current
        parts = rest.split(None, 2)
        if not parts:
            roles = self.store.roles(ch)
            if not roles:
                self.note(f"-- nobody has a role in #{ch}; /role AGENT ROLE [BRIEF] gives one")
            for key, entry in sorted(roles.items()):
                self.out.line(f"  {key}: {role_text(entry)}")
            return
        key = holder_key(parts[0])
        if len(parts) == 1:
            entry = self.store.effective_role(ch, key)
            given = f" (given to {entry['agent']})" if entry and entry["agent"] != key else ""
            self.note(f"-- {key} in #{ch}: {role_text(entry)}{given}" if entry else f"-- {key} has no role in #{ch}")
        elif parts[1] == "--clear":
            if len(parts) > 2:
                raise CrosstalkError("usage: /role AGENT --clear")
            if not self.store.set_role(ch, key, None, None, self.ident.sender()):
                entry = self.store.effective_role(ch, key)
                if entry:
                    raise CrosstalkError(f"{key}'s role in #{ch} is given to {entry['agent']}; clear that one")
                self.note(f"-- {key} has no role in #{ch}")
        elif not self.store.set_role(ch, key, parts[1], parts[2] if len(parts) > 2 else "", self.ident.sender()):
            self.note(f"-- {key} is {self.store.roles(ch)[key]['name']} in #{ch} already")

    # ---- main loop ----------------------------------------------------------

    def run(self) -> int:
        for ch in list(self.channels):
            self._add_channel(ch)
        self._save()
        self._update_title()
        others = ", ".join("#" + c for c in self.channels[1:])
        self.note(f"crosstalk chat as {self.ident.id} in #{self.current}"
                  + (f" (also following {others})" if others else "") + ". /help for commands, Ctrl-D to leave.")
        topic = self.store.channel_meta(self.current).get("topic")
        if topic:
            self.note(f"topic: {topic}")
        for m in _merge_recent(self.store, self.channels, 15):
            self.show(m)
        self._presence()
        for c in sorted({c["id"]: c for c in self.present.values()}.values(), key=lambda c: c["id"]):
            self.note("   " + client_line(c, self.ident.id, self.store.client_roles(c)))
        poller = threading.Thread(target=self._poll, daemon=True)
        poller.start()
        try:
            while True:
                self.out.prompt = self._prompt()
                try:
                    line = input(self._prompt())
                except EOFError:
                    print()
                    break
                except KeyboardInterrupt:
                    print()
                    break
                self.out.prompt = ""  # no prompt on screen while a command runs
                self._seen()  # pressing Enter counts as having looked
                if not self.handle(line):
                    break
        finally:
            self.out.prompt = ""
            self.stop.set()
            self.title.restore()
            try:
                self._save()
            except Exception:
                pass
        return 0


def run_tail(store: Store, channels: list, *, follow_all: bool = False, recent: int = 10) -> int:
    color, uni = use_color(sys.stdout), unicode_ok(sys.stdout)
    names = store.channel_names() if follow_all else channels
    for ch in names:
        if not follow_all:
            store.ensure_channel(ch)
    show_channel = follow_all or len(names) > 1
    for m in _merge_recent(store, names, recent):
        print(render(m, color=color, show_channel=show_channel, uni=uni), flush=True)
    tailers = {ch: Tailer(store, ch) for ch in names}
    label = "all channels" if follow_all else ", ".join("#" + c for c in names)
    print(paint(f"-- following {label}; Ctrl-C to stop", 2, color), flush=True)
    title = TerminalTitle()
    title.set("crosstalk tail " + ("(all)" if follow_all else " ".join("#" + c for c in names)))
    last_scan = time.time()
    try:
        while True:
            time.sleep(0.3)
            if follow_all and time.time() - last_scan > 2:
                last_scan = time.time()
                for ch in store.channel_names():
                    if ch not in tailers:
                        tailers[ch] = Tailer(store, ch, after=0)
            for t in list(tailers.values()):
                for m in t.poll():
                    print(render(m, color=color, show_channel=show_channel, uni=uni), flush=True)
    except KeyboardInterrupt:
        return 0
    finally:
        title.restore()
