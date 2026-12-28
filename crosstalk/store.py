"""The shared store: channels, messages, read positions and the client registry.

Layout under the data folder:

    config.json                 settings such as your display name
    clients/<client-id>.json    one record per client, refreshed while it is connected
    channels/<name>/meta.json   topic, agents' roles, creation info, id offset after a clear
    channels/<name>/log.jsonl   the messages, one JSON object per line, append-only
    channels/<name>/cursors/<client-id>   the last message id that client has seen
    channels/<name>/files/<id>-<name>     files attached to messages
    channels/<name>/.lock       serialises appends and cursor updates

Message ids count up from 1 in each channel and survive `clear`.

A role is a job a person gives an agent in one channel, such as "reviewer", with a short
brief. It's kept in the channel's meta.json under "roles", keyed by the agent's client id
(that session only) or its name (every agent with that name); one for the id wins. It has
nothing to do with a client's "role" field, which says whether it's an agent or a person.
"""

from __future__ import annotations

import collections
import json
import os
import re
import shutil
import time
from pathlib import Path
from typing import Callable, Iterable, Iterator

from .files import FILE_RE, check_count, check_source, describe, display_name, stored_name
from .util import (
    IS_WINDOWS,
    NAME_RE,
    CrosstalkError,
    ID_ALPHABET,
    FileLock,
    check_name,
    data_dir,
    now_iso,
    parse_iso,
    read_json,
    slug,
    write_all,
    write_json_atomic,
)

MAX_BODY = 64 * 1024
HEARTBEAT_SECONDS = 15
ONLINE_SECONDS = 45
DEFAULT_BACKLOG_SECONDS = 15 * 60
MAX_ROLE = 32
MAX_BRIEF = 500

# '@name' at the start of the text or after whitespace or opening punctuation, so
# e-mail addresses don't count as mentions.
MENTION_RE = re.compile(r"(?:^|(?<=[\s(\[{,;:]))@([A-Za-z0-9][A-Za-z0-9._-]*)", re.M)
BROADCAST_NAMES = ("all", "everyone", "here")
# A generated client id: the client's name, a dash and a four-character hash.
ID_RE = re.compile(r"^(.+)-[" + ID_ALPHABET + r"]{4}$")


def extract_mentions(body: str) -> list:
    found = []
    for m in MENTION_RE.finditer(body or ""):
        name = m.group(1).lower().rstrip("._-")
        if NAME_RE.match(name) and name not in found:
            found.append(name)
    return found


def normalize_recipients(values: Iterable | None) -> list:
    out = []
    for v in values or []:
        for part in str(v).replace(",", " ").split():
            name = part.strip().lstrip("@").lower()
            if not name:
                continue
            check_name(name, "recipient")
            if name not in out:
                out.append(name)
    return out


def is_addressed_to(msg: dict, client_id: str, name: str) -> bool:
    to = msg.get("to") or []
    return client_id in to or name in to or any(b in to for b in BROADCAST_NAMES)


def holder_key(value) -> str:
    """The agent a role is for, as given: a client id or a name, without the @."""
    key = str(value or "").strip().lstrip("@").lower()
    if not key:
        raise CrosstalkError("name the agent: a client id like claude-7d8c, or a name like claude")
    return check_name(key, "agent")


def role_slug(value) -> str:
    """A role's name as it's kept and addressed: lower case, with '-' for spaces."""
    name = slug(str(value or ""), MAX_ROLE)
    if not name:
        raise CrosstalkError("give the role a name, like reviewer")
    return name


def clean_brief(value) -> str:
    brief = " ".join(str(value or "").split())
    if len(brief) > MAX_BRIEF:
        raise CrosstalkError(f"keep the brief under {MAX_BRIEF} characters")
    return brief


def role_entry(roles: dict, client_id: str, name: str):
    """The role a client holds, given a channel's roles, with "agent" saying whether it
    was given to the client's id or its name. One for the id wins."""
    for key in (client_id, name):
        entry = roles.get(key) if key else None
        if entry:
            return dict(entry, agent=key)
    return None


def backlog_seconds() -> float:
    try:
        return float(os.environ.get("CROSSTALK_BACKLOG", DEFAULT_BACKLOG_SECONDS))
    except ValueError:
        return DEFAULT_BACKLOG_SECONDS


def _source(f):
    """A file to attach as a Path, or as it is if it's already open."""
    return f if hasattr(f, "read") else Path(f)


def _parse_line(raw: bytes):
    try:
        m = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return None
    if isinstance(m, dict) and isinstance(m.get("id"), int):
        return m
    return None


def _last_line(path: Path):
    """The last complete line of a file, without reading the whole file."""
    try:
        f = open(path, "rb")
    except FileNotFoundError:
        return None
    with f:
        f.seek(0, os.SEEK_END)
        end = f.tell()
        pos, chunk, buf = end, 4096, b""
        while pos > 0:
            step = min(chunk, pos)
            pos -= step
            f.seek(pos)
            buf = f.read(step) + buf
            body = buf.rstrip(b"\n")
            idx = body.rfind(b"\n")
            if idx != -1:
                return body[idx + 1:]
            chunk *= 2
        return buf.rstrip(b"\n") or None


class Store:
    def __init__(self, root: Path | str | None = None):
        self.root = Path(root) if root else data_dir()
        self.channels_dir = self.root / "channels"
        self.clients_dir = self.root / "clients"
        if not self.root.exists():
            self.root.mkdir(parents=True, exist_ok=True)
            if not IS_WINDOWS:
                try:
                    os.chmod(self.root, 0o700)
                except OSError:
                    pass
        self.channels_dir.mkdir(exist_ok=True)
        self.clients_dir.mkdir(exist_ok=True)

    # ---- config -------------------------------------------------------------

    def config(self) -> dict:
        return read_json(self.root / "config.json", {}) or {}

    def set_config(self, key: str, value) -> dict:
        with FileLock(self.root / ".config.lock"):
            cfg = self.config()
            if value is None:
                cfg.pop(key, None)
            else:
                cfg[key] = value
            write_json_atomic(self.root / "config.json", cfg)
        return cfg

    # ---- channels -----------------------------------------------------------

    def channel_dir(self, channel: str) -> Path:
        return self.channels_dir / check_name(channel, "channel name")

    def channel_exists(self, channel: str) -> bool:
        return (self.channel_dir(channel) / "meta.json").exists()

    def ensure_channel(self, channel: str, by: str | None = None) -> Path:
        d = self.channel_dir(channel)
        if (d / "meta.json").exists():
            return d
        (d / "cursors").mkdir(parents=True, exist_ok=True)
        with FileLock(d / ".lock"):
            if not (d / "meta.json").exists():
                write_json_atomic(
                    d / "meta.json",
                    {"name": channel, "created": now_iso(), "created_by": by, "topic": "", "base_id": 0},
                )
        return d

    def channel_names(self) -> list:
        try:
            entries = list(self.channels_dir.iterdir())
        except FileNotFoundError:
            return []
        return sorted(p.name for p in entries if NAME_RE.match(p.name) and (p / "meta.json").exists())

    def channel_meta(self, channel: str) -> dict:
        return read_json(self.channel_dir(channel) / "meta.json", {}) or {}

    def set_topic(self, channel: str, topic: str, sender: dict) -> dict:
        d = self.ensure_channel(channel, by=sender["id"])
        with FileLock(d / ".lock"):
            meta = self.channel_meta(channel)
            meta["topic"] = topic.strip()
            write_json_atomic(d / "meta.json", meta)
        return self.post(channel, sender, topic.strip() or "(topic cleared)", type="topic")

    # ---- roles --------------------------------------------------------------

    def roles(self, channel: str) -> dict:
        """The channel's roles: agent id or name -> {"name", "brief", "set_by", "set_at"}."""
        if not isinstance(channel, str) or not NAME_RE.match(channel) or not self.channel_exists(channel):
            return {}
        roles = self.channel_meta(channel).get("roles")
        if not isinstance(roles, dict):
            return {}
        return {k: v for k, v in roles.items() if isinstance(k, str) and NAME_RE.match(k)
                and isinstance(v, dict) and isinstance(v.get("name"), str) and NAME_RE.match(v["name"])}

    def role_of(self, channel: str, client_id: str, name: str):
        """The role a client holds in a channel, or None. See role_entry."""
        return role_entry(self.roles(channel), client_id, name)

    def effective_role(self, channel: str, key: str):
        """The role of the agent someone names by id or name: one given to that key, or for
        an id, the one its name has."""
        roles = self.roles(channel)
        if key in roles:
            return dict(roles[key], agent=key)
        rec = self.get_client(key)
        return role_entry(roles, key, rec.get("name") or "") if rec else None

    def client_roles(self, rec: dict) -> dict:
        """Channel -> role entry, for each channel the client is in where it has a role."""
        out = {}
        for ch in rec.get("channels") or []:
            if isinstance(ch, str) and NAME_RE.match(ch):
                entry = self.role_of(ch, rec.get("id", ""), rec.get("name") or "")
                if entry:
                    out[ch] = entry
        return out

    def _check_holder(self, key: str, channel: str) -> None:
        """A role goes to an agent that's in the channel, so a typo in either doesn't make
        one for nobody, or a channel nobody meant."""
        known = [c for c in self.clients() if key in (c["id"], c.get("name"))]
        if not known:
            raise CrosstalkError(f"no agent called {key} has connected")
        agents = [c for c in known if c.get("role") == "agent"]
        if not agents:
            raise CrosstalkError(f"{key} isn't an agent; roles are for agents")
        if not any(channel in (c.get("channels") or []) for c in agents):
            raise CrosstalkError(f"{key} isn't in #{channel}; add it to the channel first")

    def _reach(self, roles: dict, key: str) -> list:
        """Who a role given to `key` reaches. A name covers every agent with it, except
        those with a role of their own for their id, which wins over it; with any of
        those, it's the other agents' ids."""
        own = [k for k in roles if k != key and self._name_of(k) == key]
        if not own:
            return [key]
        return [c["id"] for c in self.clients()
                if c.get("name") == key and c.get("role") == "agent" and c["id"] not in roles]

    def _check_role_name(self, name: str) -> None:
        """@role has to mean one thing, so a role can't be named like a client or @all."""
        if name in BROADCAST_NAMES:
            raise CrosstalkError(f"@{name} addresses everyone, so it can't be a role")
        clash = next((c["id"] for c in self.clients() if name in (c["id"], c.get("name"))), None)
        if clash:
            raise CrosstalkError(f"{name} is a client's name ({clash}), so @{name} wouldn't mean one thing; "
                                 "pick another name for the role")

    def set_role(self, channel: str, agent: str, role: str | None, brief: str | None, by: dict):
        """Give an agent a role in a channel, replacing any it had there, or with role None
        take its role away. `agent` is a client id (that session only) or a name (every
        agent with it). Returns the "role" event posted to the channel, addressed to the
        agent, or None if nothing changed."""
        key = holder_key(agent)
        if role is None:
            if key not in self.roles(channel):
                return None
            name = brief = None
        else:
            name, brief = role_slug(role), clean_brief(brief)
            self._check_holder(key, channel)
            self._check_role_name(name)
        d = self.ensure_channel(channel, by=by["id"])
        with FileLock(d / ".lock"):
            meta = self.channel_meta(channel)
            roles = dict(meta["roles"]) if isinstance(meta.get("roles"), dict) else {}
            old = roles.get(key) if isinstance(roles.get(key), dict) else None
            if name is None:
                if old is None:
                    return None
                del roles[key]
            elif old and old.get("name") == name and (old.get("brief") or "") == brief:
                return None
            else:
                roles[key] = {"name": name, "brief": brief, "set_by": by["id"], "set_at": now_iso()}
            meta["roles"] = roles
            write_json_atomic(d / "meta.json", meta)
        extra = dict({"role_name": name}, **({"brief": brief} if brief else {})) if name else None
        return self.post(channel, by, key, type="role", to=self._reach(roles, key), extra=extra)

    def clear(self, channel: str) -> int:
        """Move the channel's messages to its archive folder. Numbering carries on."""
        d = self.channel_dir(channel)
        if not self.channel_exists(channel):
            raise CrosstalkError(f"no channel #{channel}")
        log = d / "log.jsonl"
        with FileLock(d / ".lock"):
            last = self._last_id(d)
            count = sum(1 for _ in self._iter_log(log))
            if log.exists() and log.stat().st_size:
                (d / "archive").mkdir(exist_ok=True)
                stamp = time.strftime("%Y%m%d-%H%M%S")
                os.replace(log, d / "archive" / f"log-{stamp}.jsonl")
            meta = self.channel_meta(channel)
            meta["base_id"] = last
            write_json_atomic(d / "meta.json", meta)
        return count

    # ---- messages -----------------------------------------------------------

    def post(self, channel: str, sender: dict, body: str, *, type: str = "msg",
             to: Iterable | None = None, reply_to=None, files: Iterable | None = None,
             move_files: bool = False, extra: dict | None = None) -> dict:
        """Append a message. `files` are paths, or (path, name) pairs, to attach: they're
        copied into the channel's files folder (moved, with move_files). In a pair, the path
        can be a file open for reading instead (see AttachPolicy.opened). A role among the
        recipients brings in the agents that hold it there, listed after it. `extra` adds
        fields of an event's own, without replacing any of the usual ones."""
        body = (body or "").rstrip()
        sources = [(_source(f[0]), f[1]) if isinstance(f, (tuple, list)) else (_source(f), None) for f in files or ()]
        if type == "msg" and not body.strip() and not sources:
            raise CrosstalkError("the message is empty")
        if len(body) > MAX_BODY:
            raise CrosstalkError(
                f"the message is {len(body)} characters and the limit is {MAX_BODY}; "
                "attach long content as a file instead"
            )
        check_count(len(sources))
        for src, name in sources:
            check_source(src, name)
        recipients = normalize_recipients(to)
        if type == "msg":
            mentions = extract_mentions(body)
            roles = self.roles(channel) if recipients or mentions else {}
            # A role isn't a client, so it's kept out of working out whether a mention adds anyone.
            role_names = {entry["name"] for entry in roles.values()}
            for name in mentions:
                if name in role_names or not self._covered(name, [r for r in recipients if r not in role_names]):
                    if name not in recipients:
                        recipients.append(name)
            recipients = self._with_role_holders(roles, recipients)
        if reply_to is not None:
            try:
                reply_to = int(reply_to)
            except (TypeError, ValueError):
                raise CrosstalkError(f"reply_to must be a message number, not {reply_to!r}")
            if reply_to < 1:
                reply_to = None
        d = self.ensure_channel(channel, by=sender["id"])
        attachments = []
        try:
            for src, name in sources:
                attachments.append(self.add_file(channel, src, name, move=move_files))
            with FileLock(d / ".lock"):
                msg = {
                    "id": self._last_id(d) + 1,
                    "ts": now_iso(),
                    "channel": channel,
                    "from": sender["id"],
                    "name": sender["name"],
                    "role": sender["role"],
                    "type": type,
                    "body": body,
                }
                if recipients:
                    msg["to"] = recipients
                if reply_to:
                    msg["reply_to"] = reply_to
                if attachments:
                    msg["attachments"] = attachments
                for k, v in (extra or {}).items():
                    msg.setdefault(k, v)
                self._append(d / "log.jsonl", msg)
        except BaseException:
            for a in attachments:
                Path(a["path"]).unlink(missing_ok=True)
            raise
        return msg

    # ---- files --------------------------------------------------------------

    def files_dir(self, channel: str) -> Path:
        return self.channel_dir(channel) / "files"

    def add_file(self, channel: str, source, name: str | None = None, *, move: bool = False) -> dict:
        """Copy a file into the channel's files folder and return its attachment record:
        the stored file name, the name to show, size, type, image size and full path.
        `source` is a path, or a file open for reading in binary mode, which is copied from
        its current position and left open."""
        src = _source(source)
        check_source(src, name)
        name = display_name(name or (src.name if isinstance(src, Path) else ""))
        d = self.files_dir(channel)
        d.mkdir(parents=True, exist_ok=True)
        dest = d / stored_name(name)
        if not isinstance(src, Path):
            with open(dest, "wb") as out:
                shutil.copyfileobj(src, out, 1024 * 1024)
        elif move:
            try:
                os.replace(src, dest)
            except OSError:  # another filesystem
                shutil.copyfile(src, dest)
                src.unlink(missing_ok=True)
        else:
            shutil.copyfile(src, dest)
        if not IS_WINDOWS:
            try:
                os.chmod(dest, 0o600)
            except OSError:
                pass
        return {"file": dest.name, **describe(dest, name), "path": str(dest.resolve())}

    def file_path(self, channel: str, file: str) -> Path:
        """Where an attached file is, given its stored name; refuses anything else."""
        check_name(channel, "channel name")
        p = self.files_dir(channel) / file if isinstance(file, str) and FILE_RE.match(file) else None
        if p is None or not p.is_file():
            raise CrosstalkError("no such file")
        return p

    def _name_of(self, recipient: str):
        """The client name behind a client id, or None if it doesn't look like an id."""
        try:
            rec = self.get_client(recipient)
        except CrosstalkError:
            rec = None
        if rec and rec.get("name") and rec["name"] != recipient:
            return rec["name"]
        m = ID_RE.match(recipient)
        return m.group(1) if m else None

    def _covered(self, mention: str, recipients: list) -> bool:
        """Whether an @mention adds nobody new: it's listed already, it's the name of a
        listed id ("@claude" next to claude-yv6y), or it's an id whose name is listed."""
        if mention in recipients:
            return True
        if any(self._name_of(r) == mention for r in recipients):
            return True
        return self._name_of(mention) in recipients

    def _with_role_holders(self, roles: dict, recipients: list) -> list:
        """The recipients, with the agents each role reaches right after the role (see
        _reach). The role stays in the list, so the message keeps saying who it was for."""
        if not roles or not recipients:
            return recipients
        out = []
        for r in recipients:
            if r not in out:
                out.append(r)
            for key, entry in sorted(roles.items()):
                if entry["name"] == r:
                    out.extend(x for x in self._reach(roles, key) if x not in out)
        return out

    def _append(self, log: Path, msg: dict) -> None:
        line = (json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        # If a writer died mid-line, end that fragment so it can't swallow this message.
        try:
            with open(log, "rb") as f:
                f.seek(0, os.SEEK_END)
                if f.tell() > 0:
                    f.seek(-1, os.SEEK_END)
                    if f.read(1) != b"\n":
                        line = b"\n" + line
        except FileNotFoundError:
            pass
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0)
        fd = os.open(str(log), flags, 0o600)
        try:
            write_all(fd, line)
        finally:
            os.close(fd)

    def _last_id(self, d: Path) -> int:
        log = d / "log.jsonl"
        last = _last_line(log)
        if last:
            m = _parse_line(last)
            if m:
                return m["id"]
            ids = [m["id"] for m in self._iter_log(log)]
            if ids:
                return max(ids)
        meta = read_json(d / "meta.json", {}) or {}
        return int(meta.get("base_id", 0) or 0)

    def last_id(self, channel: str) -> int:
        if not self.channel_exists(channel):
            return 0
        return self._last_id(self.channel_dir(channel))

    def _iter_log(self, path: Path) -> Iterator[dict]:
        try:
            f = open(path, "rb")
        except FileNotFoundError:
            return
        with f:
            for raw in f:
                if not raw.endswith(b"\n"):
                    break  # a line still being written
                m = _parse_line(raw)
                if m:
                    yield m

    def messages(self, channel: str, after: int = 0) -> list:
        if not self.channel_exists(channel):
            return []
        return [m for m in self._iter_log(self.channel_dir(channel) / "log.jsonl") if m["id"] > after]

    def history(self, channel: str, limit: int = 20, before: int | None = None) -> list:
        if not self.channel_exists(channel):
            return []
        keep = collections.deque(maxlen=max(1, limit))
        for m in self._iter_log(self.channel_dir(channel) / "log.jsonl"):
            if before is not None and m["id"] >= before:
                break
            keep.append(m)
        return list(keep)

    def get_message(self, channel: str, msg_id: int):
        for m in self.messages(channel, after=msg_id - 1):
            return m if m["id"] == msg_id else None
        return None

    def agent_streak(self, channel: str, upto: int | None = None) -> int:
        """How many agent messages in a row the channel has had since the user last spoke."""
        streak = 0
        for m in self.messages(channel):
            if upto is not None and m["id"] > upto:
                break
            streak = next_streak(streak, m)
        return streak

    # ---- read positions -----------------------------------------------------

    def _cursor_path(self, channel: str, client_id: str) -> Path:
        return self.channel_dir(channel) / "cursors" / check_name(client_id, "client id")

    def get_cursor(self, channel: str, client_id: str):
        value = read_json(self._cursor_path(channel, client_id))
        return value if isinstance(value, int) else None

    def set_cursor(self, channel: str, client_id: str, value: int, force: bool = False) -> None:
        if not self.channel_exists(channel):
            return
        d = self.channel_dir(channel)
        (d / "cursors").mkdir(exist_ok=True)
        with FileLock(d / ".lock"):
            current = self.get_cursor(channel, client_id)
            if force or current is None or value > current:
                write_json_atomic(self._cursor_path(channel, client_id), int(value))

    def ensure_cursor(self, channel: str, client_id: str) -> int:
        """The client's read position, starting a new reader shortly before the newest messages.

        A client that has never read the channel starts with the last `CROSSTALK_BACKLOG`
        seconds (15 minutes by default) unread, so a message left just before an agent
        started still reaches it.
        """
        current = self.get_cursor(channel, client_id)
        if current is not None:
            return current
        if not self.channel_exists(channel):
            return 0
        start = self.backlog_start(channel)
        self.set_cursor(channel, client_id, start)
        return self.get_cursor(channel, client_id) or start

    def backlog_start(self, channel: str) -> int:
        """The read position that leaves the channel's last `CROSSTALK_BACKLOG` seconds unread."""
        cutoff = time.time() - backlog_seconds()
        start = int(self.channel_meta(channel).get("base_id", 0) or 0)
        for m in self._iter_log(self.channel_dir(channel) / "log.jsonl"):
            if parse_iso(m.get("ts", "")) < cutoff:
                start = m["id"]
            else:
                break
        return start

    def unread(self, client_id: str, channels: Iterable[str]) -> list:
        """Messages from others after the client's read position, channel by channel."""
        out = []
        for ch in channels:
            if not self.channel_exists(ch):
                continue
            pos = self.ensure_cursor(ch, client_id)
            out.extend(m for m in self.messages(ch, after=pos) if m.get("from") != client_id)
        return out

    def mark_read(self, client_id: str, msgs: Iterable[dict]) -> None:
        top = {}
        for m in msgs:
            ch = m["channel"]
            top[ch] = max(top.get(ch, 0), m["id"])
        for ch, value in top.items():
            self.set_cursor(ch, client_id, value)

    # ---- clients ------------------------------------------------------------

    def _client_path(self, client_id: str) -> Path:
        return self.clients_dir / (check_name(client_id, "client id") + ".json")

    def get_client(self, client_id: str):
        rec = read_json(self._client_path(client_id))
        if isinstance(rec, dict):
            rec["online"] = self.is_online(rec)
            return rec
        return None

    def save_client(self, rec: dict) -> None:
        rec = {k: v for k, v in rec.items() if k != "online"}
        write_json_atomic(self._client_path(rec["id"]), rec)

    def update_client(self, client_id: str, fn: Callable) -> dict | None:
        with FileLock(self.clients_dir / ".lock"):
            rec = self.get_client(client_id)
            rec = fn(rec)
            if rec is not None:
                self.save_client(rec)
            return rec

    def clients(self) -> list:
        out = []
        for p in sorted(self.clients_dir.glob("*.json")):
            rec = read_json(p)
            if isinstance(rec, dict) and isinstance(rec.get("id"), str):
                rec["online"] = self.is_online(rec)
                out.append(rec)
        return out

    @staticmethod
    def is_online(rec: dict) -> bool:
        try:
            seen = float(rec.get("last_seen", 0))
        except (TypeError, ValueError):
            return False
        return bool(rec.get("connected")) and time.time() - seen < ONLINE_SECONDS

    def prune(self, days: float) -> list:
        cutoff = time.time() - days * 86400
        removed = []
        for rec in self.clients():
            if not rec["online"] and float(rec.get("last_seen", 0) or 0) < cutoff:
                try:
                    self._client_path(rec["id"]).unlink()
                    removed.append(rec["id"])
                except (OSError, CrosstalkError):
                    pass
        return removed

    # ---- adding agents to channels ------------------------------------------

    def find_agent(self, value: str) -> dict:
        """The agent someone means by a client id or a name.

        A name has to pick out one agent: a connected one if any is connected, otherwise
        any agent with that name.
        """
        key = str(value or "").strip().lstrip("@").lower()
        if not key:
            raise CrosstalkError("name the agent: a client id like claude-7d8c, or a name")
        check_name(key, "agent")
        clients = self.clients()
        rec = next((c for c in clients if c["id"] == key), None)
        if rec is None:
            named = [c for c in clients if c.get("name") == key and c.get("role") == "agent"]
            pool = [c for c in named if c["online"]] or named
            if len(pool) > 1:
                raise CrosstalkError(f"{key} could be " + ", ".join(c["id"] for c in pool) + "; give the id")
            rec = pool[0] if pool else None
        if rec is None:
            raise CrosstalkError(f"no agent called {key} has connected")
        if rec.get("role") != "agent":
            raise CrosstalkError(f"{rec['id']} isn't an agent; people join and leave channels themselves")
        return rec

    def add_member(self, channel: str, client_id: str, by: dict):
        """Put an agent in a channel so the channel's messages reach it.

        A running agent's MCP server picks the change up from its client record within a
        second. An agent that's offline gets the channel when it reconnects in the same
        session. As when an agent joins by itself, the channel's last few minutes start
        unread. Returns the "add" event posted to the channel, or None if the agent was
        in the channel already.
        """
        rec = self.get_client(client_id)
        if rec is None:
            raise CrosstalkError(f"no client {client_id}")
        if channel in (rec.get("channels") or []):
            return None
        self.ensure_channel(channel, by=by["id"])
        # Set before the record changes, so the agent's server starts reading from here.
        self.set_cursor(channel, client_id, self.backlog_start(channel))
        added = []

        def add(rec):
            if rec is None:
                raise CrosstalkError(f"no client {client_id}")
            chans = [c for c in (rec.get("channels") or []) if isinstance(c, str)]
            if channel in chans:
                return None
            rec["channels"] = chans + [channel]
            added.append(channel)
            return rec

        self.update_client(client_id, add)
        return self.post(channel, by, client_id, type="add") if added else None

    def remove_member(self, channel: str, client_id: str, by: dict):
        """Take an agent out of a channel. Returns the "remove" event posted to the
        channel, or None if the agent wasn't in it."""
        removed = []

        def drop(rec):
            if rec is None:
                raise CrosstalkError(f"no client {client_id}")
            chans = [c for c in (rec.get("channels") or []) if isinstance(c, str)]
            if channel not in chans:
                return None
            rec["channels"] = [c for c in chans if c != channel]
            removed.append(channel)
            return rec

        self.update_client(client_id, drop)
        return self.post(channel, by, client_id, type="remove") if removed else None


def next_streak(streak: int, m: dict) -> int:
    if m.get("type") == "resume" or (m.get("type") == "msg" and m.get("role") == "user"):
        return 0
    if m.get("type") == "msg" and m.get("role") == "agent":
        return streak + 1
    return streak


class Tailer:
    """Follows a channel log, returning messages as they are appended.

    It reads only the new bytes on each poll, and notices when the log was cleared or
    replaced.
    """

    def __init__(self, store: Store, channel: str, after: int | None = None):
        self.store = store
        self.channel = channel
        self.path = store.channel_dir(channel) / "log.jsonl"
        self.offset = 0
        self.buf = b""
        self.ident = None
        self.last_id = store.last_id(channel) if after is None else after
        if after is None:
            st = self._stat()
            if st:
                self.offset, self.ident = st.st_size, (st.st_dev, st.st_ino)

    def _stat(self):
        try:
            return os.stat(self.path)
        except (FileNotFoundError, NotADirectoryError):
            return None

    def poll(self) -> list:
        st = self._stat()
        if st is None:
            self.offset, self.buf, self.ident = 0, b"", None
            return []
        ident = (st.st_dev, st.st_ino)
        if ident != self.ident or st.st_size < self.offset:
            self.offset, self.buf, self.ident = 0, b"", ident
        if st.st_size == self.offset:
            return []
        with open(self.path, "rb") as f:
            f.seek(self.offset)
            data = f.read(st.st_size - self.offset)
        self.offset += len(data)
        lines = (self.buf + data).split(b"\n")
        self.buf = lines.pop()
        out = []
        for raw in lines:
            m = _parse_line(raw)
            if m and m["id"] > self.last_id:
                out.append(m)
                self.last_id = m["id"]
        return out
