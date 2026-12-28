"""`crosstalk web`: a small local web page for reading and replying from a browser.

It uses only the standard library. By default it listens on every network interface
(0.0.0.0), so other devices on the network can open it too; `--host 127.0.0.1` keeps it
to this device. The page asks for a password, set with `crosstalk web --set-password`
and kept as a salted hash in the store; signing in gives the browser a session cookie
that every request needs. The store keeps only a hash of each cookie, so signing out
ends a session for good. New messages stream to the page over server-sent events. With
`--tls-cert`, the page is served over HTTPS instead of plain HTTP (see TLS).

The page is its own client (via "web") with its own read positions. It counts as
online while a browser has it open. In the terminal it runs in, the title counts the
messages the page hasn't shown as read yet, like `crosstalk chat` does.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import html
import json
import mimetypes
import os
import re
import secrets
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time
import unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit

from . import __version__
from .files import MAX_FILES, TEXT_EXTS, describe, display_name, extension, human_size, image_info, kind, max_file_bytes
from .identity import detect, hostname, project_dir
from .store import HEARTBEAT_SECONDS, Store, Tailer, holder_key, is_addressed_to, next_streak
from .term import WEB_TITLE, TerminalTitle, counted
from .util import CrosstalkError, FileLock, check_name, now_iso, read_json, slug, tilde, write_json_atomic
from .wake import loop_limit

DEFAULT_PORT = 7600
MAX_REQUEST = 256 * 1024
POLL_SECONDS = 0.5
CHANNEL_SCAN_SECONDS = 2.0
STATE_SECONDS = 10.0
TITLE_SECONDS = 1.0
HISTORY_LIMIT = 50
SEARCH_LIMIT = 50
SNIPPET = 240  # characters of context around a search match
MAX_TOPIC = 300
PEOPLE_DAYS = 3  # offline members of the page's channels stay listed this long
UPLOAD_SECONDS = 6 * 3600  # an uploaded file waits this long for the message it's attached to
MAX_PENDING = 40  # uploaded files waiting for their message
FILE_CSP = "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; sandbox"
MIN_PASSWORD = 8
MAX_LOGIN_REQUEST = 4096
SESSION_SECONDS = 30 * 24 * 3600  # a sign-in lasts this long, renewed while the page is used
MAX_SESSIONS = 50  # sign-ins kept at once; past that, the ones that run out soonest end
MAX_CONNECTIONS = 128  # connections served at once; more are turned away until some end
MAX_CONNECTIONS_PER_ADDRESS = 32  # of those, from one address, so one device can't take them all
MAX_STREAMS = 32  # open pages (event streams) at once; each reads the channels twice a second
STREAM_DEAD_SECONDS = 30  # an open page whose browser acknowledges nothing for this long is taken for gone
UNREADABLE = "web.json can't be read; fix it or run crosstalk web --set-password"
LOGIN_ATTEMPTS = 5  # wrong passwords allowed from one address...
LOGIN_WINDOW = 300  # ...in this many seconds
SCRYPT_MAXMEM = 64 * 1024 * 1024


def is_loopback(host: str) -> bool:
    """Whether host is this device's own name or address: localhost, 127.x.x.x or ::1. Not a
    name that only starts like one, such as 127.0.0.1.example.com, which anyone can point
    at 127.0.0.1 (DNS rebinding)."""
    if host.lower() == "localhost":
        return True
    address = _address(host)
    return address is not None and address.is_loopback


def drop_when_unanswered(sock, seconds: int) -> bool:
    """Have the system drop a connection once what's sent on it goes unacknowledged for this
    long, as when a phone drops off Wi-Fi without closing it. Otherwise that's only noticed
    when TCP gives up retrying, which takes about 15 minutes on Linux. Returns whether this
    system lets it."""
    if sys.platform == "darwin":
        option, value = 0x80, seconds  # TCP_RXT_CONNDROPTIME, which the socket module doesn't name
    elif sys.platform == "win32":
        option, value = 5, seconds  # TCP_MAXRT, likewise
    elif hasattr(socket, "TCP_USER_TIMEOUT"):  # Linux and Android, in milliseconds
        option, value = socket.TCP_USER_TIMEOUT, seconds * 1000
    else:
        return False
    try:
        sock.setsockopt(socket.IPPROTO_TCP, option, value)
    except OSError:
        return False
    return True


def lan_address() -> str | None:
    """This device's address on the network it uses to reach others, if it has one."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))  # sends nothing; just picks the outgoing interface
            addr = s.getsockname()[0]
    except OSError:
        return None
    return None if addr.startswith("127.") or addr == "0.0.0.0" else addr


# ---- password and sessions ---------------------------------------------------

def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _token_key(token: str) -> str:
    """How web.json names a session: a hash of its cookie value, so the file alone can't sign anyone in."""
    return _b64(hashlib.sha256(token.encode("utf-8", "replace")).digest())


def _live_sessions(sessions, now: int) -> dict:
    """The sessions that haven't run out, at most MAX_SESSIONS of them; past that, the
    ones that run out soonest go."""
    if not isinstance(sessions, dict):
        return {}
    live = {k: v for k, v in sessions.items()
            if isinstance(v, dict) and isinstance(v.get("expires"), (int, float)) and v["expires"] > now}
    if len(live) > MAX_SESSIONS:
        keep = set(sorted(live, key=lambda k: live[k]["expires"], reverse=True)[:MAX_SESSIONS])
        live = {k: v for k, v in live.items() if k in keep}
    return live


def _derive(password: str, rec: dict, salt: bytes, size: int) -> bytes:
    pw = unicodedata.normalize("NFC", password).encode("utf-8")
    if rec.get("scheme") == "scrypt":
        return hashlib.scrypt(pw, salt=salt, n=int(rec["n"]), r=int(rec["r"]), p=int(rec["p"]),
                              maxmem=SCRYPT_MAXMEM, dklen=size)
    if rec.get("scheme") == "pbkdf2-sha256":
        return hashlib.pbkdf2_hmac("sha256", pw, salt, int(rec["iterations"]), size)
    raise ValueError("unknown password scheme")


def hash_password(password: str) -> dict:
    # scrypt needs OpenSSL 1.1; PBKDF2 is there for Pythons built without it.
    if hasattr(hashlib, "scrypt"):
        rec = {"scheme": "scrypt", "n": 2 ** 15, "r": 8, "p": 1}
    else:
        rec = {"scheme": "pbkdf2-sha256", "iterations": 600_000}
    salt = secrets.token_bytes(16)
    rec.update(salt=_b64(salt), hash=_b64(_derive(password, rec, salt, 32)))
    return rec


def check_password(password: str, rec) -> bool:
    try:
        want = _unb64(rec["hash"])
        got = _derive(password, rec, _unb64(rec["salt"]), len(want))
    except (AttributeError, KeyError, TypeError, ValueError):
        return False
    return hmac.compare_digest(got, want)


def web_file(store: Store) -> Path:
    return store.root / "web.json"


def set_password(store: Store, password: str) -> None:
    """Save the page's password. Every session ends with the old one, so browsers signed
    in before have to sign in again."""
    WebAuth(web_file(store)).set_password(password)


def sign_out_all(store: Store) -> int:
    """End every browser's session and keep the password. Returns how many there were."""
    return WebAuth(web_file(store)).end_all_sessions()


def ask_password(first: bool = False) -> str:
    """A new password: typed twice at a terminal, or the first line of stdin."""
    if not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\r\n")
    import getpass

    if first:
        print("crosstalk web: choose a password for the web page. You'll type it in the browser.",
              flush=True)
    try:
        while True:
            password = getpass.getpass("New password: ")
            if len(unicodedata.normalize("NFC", password)) < MIN_PASSWORD:
                print(f"Use at least {MIN_PASSWORD} characters.", flush=True)
            elif getpass.getpass("Again: ") != password:
                print("Those didn't match. Try again.", flush=True)
            else:
                return password
    except EOFError:
        raise CrosstalkError("no password given")


class WebAuth:
    """The page's password and sessions, from web.json in the store.

    A session cookie is a random token. web.json keeps only a hash of it, with when the
    session started and when it runs out, so sessions survive restarts and signing out
    ends one for good. Every change reads the file afresh and writes it back under
    .web.lock, so `crosstalk web --set-password` and `--sign-out-all` work while a server
    runs. Checks use a copy that's read again whenever the file changes.
    """

    def __init__(self, path: Path):
        self.path = path
        self.lock_path = path.with_name(".web.lock")
        self.lock = threading.Lock()
        self._stamp = None
        self._data: dict = {}
        self._unreadable = False
        self._failures: dict = {}  # address -> times of recent wrong passwords

    def _stat(self):
        try:
            st = self.path.stat()
        except OSError:
            return None
        return (st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)

    def _snapshot(self) -> tuple:
        """web.json's contents ({} if it isn't there or can't be read) and whether it's there
        but can't be read, both from the same reading of it."""
        stamp = self._stat()
        with self.lock:
            if stamp != self._stamp:
                data = read_json(self.path, None) if stamp else {}
                self._unreadable = not isinstance(data, dict) and self.path.exists()
                self._data = data if isinstance(data, dict) else {}
                self._stamp = stamp
            return self._data, self._unreadable

    def _current(self) -> dict:
        return self._snapshot()[0]

    @property
    def unreadable(self) -> bool:
        """Whether web.json is there but can't be read. Nobody is let in meanwhile, but
        nothing has ended either: the sessions in it come back once it's mended."""
        return self._snapshot()[1]

    def _update(self, change, *, replace_unreadable: bool = False):
        """Change web.json: read it afresh under its lock, let change(data, sessions, now)
        edit it, and write it back if anything changed. sessions holds the ones that
        haven't run out, and change edits that dict in place. Returns what change returned.

        If web.json is there but can't be read, this raises CrosstalkError instead of
        starting from nothing, so signing out can't report success while the sessions stay
        in the file. replace_unreadable starts afresh anyway, for a new password."""
        with FileLock(self.lock_path):
            data = read_json(self.path, None)
            if not isinstance(data, dict):
                if self.path.exists() and not replace_unreadable:
                    raise CrosstalkError(UNREADABLE)
                data = {}
            before = copy.deepcopy(data)
            data.pop("secret", None)  # signed the cookies before sessions were stored
            now = int(time.time())
            sessions = _live_sessions(data.get("sessions"), now)
            result = change(data, sessions, now)
            if isinstance(data.get("password"), dict):
                data["sessions"] = _live_sessions(sessions, now)
            else:
                data.pop("sessions", None)  # nobody can be signed in without a password
            if data != before:
                write_json_atomic(self.path, data)
                # Still under the file lock, so no other write can come in between.
                with self.lock:
                    self._data, self._stamp, self._unreadable = data, self._stat(), False
        return result

    @property
    def ready(self) -> bool:
        """Whether a password is set."""
        return isinstance(self._current().get("password"), dict)

    def set_password(self, password: str) -> None:
        """Save a new password and end every session."""
        if len(unicodedata.normalize("NFC", password)) < MIN_PASSWORD:
            raise CrosstalkError(f"the password needs at least {MIN_PASSWORD} characters")
        rec = hash_password(password)  # slow, so before taking the lock

        def save(data, sessions, now):
            data["password"] = rec
            sessions.clear()
        self._update(save, replace_unreadable=True)  # so a new password also mends a broken web.json

    def new_session(self, seconds: int = SESSION_SECONDS, *, checked: dict | None = None,
                    replaces: str | tuple = "", secure: bool = False) -> str | None:
        """Start a session that lasts this long and return its cookie value.

        checked is the password record a sign-in was checked against: the session starts
        only if that's still the password, so a sign-in can't outlast a password changed
        meanwhile. If it isn't, this returns None. replaces is the cookie value the sign-in
        came with, or several: their sessions end in the same write, so a browser that signs
        in again leaves no older session behind for a copied cookie to use. secure marks a session
        made over HTTPS, the only kind that works over HTTPS (see session)."""
        token = secrets.token_urlsafe(32)

        def add(data, sessions, now):
            rec = data.get("password")
            if checked is not None and rec != checked:
                return False
            if not isinstance(rec, dict):
                raise CrosstalkError("no password is set")
            for old in (replaces,) if isinstance(replaces, str) else replaces:
                if old:
                    sessions.pop(_token_key(old), None)
            rec = {"created": now, "expires": now + seconds}
            if secure:
                rec["secure"] = True
            sessions[_token_key(token)] = rec
            return True
        return token if self._update(add) else None

    def session_expiry(self, token: str, *, secure: bool = False) -> float:
        """When the session a cookie value belongs to runs out, or 0 if it has none now."""
        return self.session(token, secure=secure)[0]

    def session(self, token: str, *, secure: bool = False) -> tuple:
        """(session_expiry(token), unreadable), from the same reading of web.json. Asked one
        after the other, a file mended in between would make a session that's there look
        ended.

        With secure, as over HTTPS, only a session made over HTTPS counts. One made over
        plain HTTP could have been read off the network on its way, so it doesn't carry over
        when the page moves to HTTPS: each browser signs in again."""
        data, unreadable = self._snapshot()
        sessions = data.get("sessions")
        if not token or not isinstance(data.get("password"), dict) or not isinstance(sessions, dict):
            return 0, unreadable
        rec = sessions.get(_token_key(token))
        if secure and not (isinstance(rec, dict) and rec.get("secure") is True):
            rec = None
        expires = rec.get("expires") if isinstance(rec, dict) else None
        return (expires if isinstance(expires, (int, float)) and expires > time.time() else 0), unreadable

    def renew(self, token: str, seconds: int = SESSION_SECONDS) -> float:
        """Push a session's end out to this long from now. Returns when it now runs out, or
        0 if it has ended."""
        key = _token_key(token or "")

        def extend(data, sessions, now):
            if not token or key not in sessions or not isinstance(data.get("password"), dict):
                return 0
            sessions[key] = dict(sessions[key], expires=now + seconds)
            return now + seconds
        return self._update(extend)

    def end_session(self, *tokens: str) -> bool:
        """End a session, or several. Returns whether any was there."""
        keys = [_token_key(t) for t in tokens if t]

        def end(data, sessions, now):
            return any([sessions.pop(k, None) is not None for k in keys])  # a list, so every one goes
        return self._update(end)

    def page_key(self) -> str:
        """The random part of the page's address, made the first time and kept in web.json,
        so the address stays the same across restarts (see make_handler)."""
        def valid(key) -> bool:
            return isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9_-]{16,64}", key) is not None

        key = self._current().get("page")
        if valid(key):
            return key

        def make(data, sessions, now):
            if not valid(data.get("page")):
                data["page"] = secrets.token_urlsafe(16)
            return data["page"]
        return self._update(make)

    def end_all_sessions(self) -> int:
        """End every session, keeping the password. Returns how many there were."""
        def end(data, sessions, now):
            count = len(sessions)
            sessions.clear()
            return count
        return self._update(end)

    def login(self, addr: str, password: str, replaces: str | tuple = "", *, secure: bool = False) -> tuple:
        """Check a password sent from addr. Returns a new session cookie value or None,
        and how many seconds addr must wait after too many wrong passwords. replaces is the
        cookie value the request came with (or several), whose session a sign-in ends; secure
        is whether it came over HTTPS. Raises OSError or CrosstalkError if the password is right but
        web.json can't be saved or read."""
        now = time.monotonic()
        with self.lock:
            for a in [a for a, ts in self._failures.items() if now - ts[-1] >= LOGIN_WINDOW]:
                del self._failures[a]
            recent = [t for t in self._failures.get(addr, ()) if now - t < LOGIN_WINDOW]
            if len(recent) >= LOGIN_ATTEMPTS:
                self._failures[addr] = recent
                return None, int(LOGIN_WINDOW - (now - recent[0])) + 1
            # Count it as wrong until it checks out, so parallel guesses can't get more tries.
            self._failures[addr] = recent + [now]
        rec = self._current().get("password")
        if isinstance(rec, dict) and check_password(password, rec):
            try:
                token = self.new_session(checked=rec, replaces=replaces, secure=secure)
            except (OSError, CrosstalkError):
                with self.lock:  # the password was right, so it doesn't count against addr
                    self._failures.pop(addr, None)
                raise
            if token is None:
                return None, 0  # the password changed while this one was being checked
            with self.lock:
                self._failures.pop(addr, None)
            return token, 0
        return None, 0


class WebApp:
    """State shared by the request handlers: the identity, the channels it follows and
    how many browsers have it open."""

    def __init__(self, store: Store, channels: list, *, name: str | None = None, auth: WebAuth,
                 bell: bool = False):
        self.store = store
        self.auth = auth
        self.ident = detect(name=name, config=store.config(), role="user", variant="web")
        self.follow_all = not channels
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.started = now_iso()
        self.streams = 0
        self.version = 0  # bumped when the channel list changes
        self.joined_at: dict = {}  # channel -> last id when it was added while running
        if channels:
            self.channels = list(dict.fromkeys(channels))
            for ch in self.channels:
                store.ensure_channel(ch, by=self.ident.id)
        else:
            self.channels = store.channel_names()
        self.known = set(store.channel_names())
        for ch in self.channels:
            store.ensure_cursor(ch, self.ident.id)
        self.base = f"/{auth.page_key()}/"  # where the page is: see make_handler
        self.page = Path(__file__).with_name("web.html").read_text("utf-8")
        self.login_page = Path(__file__).with_name("login.html").read_text("utf-8")
        # The terminal title names the session and counts unread messages from others,
        # with "@" if one is for you. Reading them in the page clears the count.
        self.title = TerminalTitle()
        self.ring = bell
        self.title_dirty = threading.Event()
        self._last_scan = time.monotonic()
        # Files the page uploaded for a message it hasn't sent yet: token -> path, name, time.
        self.uploads: dict = {}
        self.uploads_dir = store.root / "uploads"
        self.prune_uploads()

    # ---- presence -----------------------------------------------------------

    def _record(self, rec=None) -> dict:
        with self.lock:
            chans = list(self.channels)
            connected = self.streams > 0 and not self.stop.is_set()
        return {
            "id": self.ident.id,
            "name": self.ident.name,
            "role": "user",
            "agent": None,
            "via": "web",
            "pid": os.getpid(),
            "host": hostname(),
            "platform": sys.platform,
            "project": tilde(str(project_dir())),
            "channels": chans,
            "default_channel": chans[0] if chans else None,
            "wake": "none",
            "started": self.started,
            "last_seen": time.time(),
            "connected": connected,
        }

    def save(self) -> None:
        try:
            self.store.update_client(self.ident.id, self._record)
        except Exception as e:  # presence is best effort
            print(f"crosstalk web: couldn't update presence: {e}", file=sys.stderr)

    def stream_opened(self) -> bool:
        """Count a new event stream, unless MAX_STREAMS are open already."""
        with self.lock:
            if self.streams >= MAX_STREAMS:
                return False
            self.streams += 1
        self.save()
        return True

    def stream_closed(self) -> None:
        with self.lock:
            self.streams -= 1
        self.save()

    def heartbeat(self) -> None:
        beats = 0
        while not self.stop.wait(HEARTBEAT_SECONDS):
            self.scan_channels(force=True)
            self.save()
            beats += 1
            if beats % 40 == 0:  # every 10 minutes
                self.prune_uploads()

    # ---- uploads ------------------------------------------------------------

    def stage_upload(self, stream, length: int, name: str) -> dict:
        """Save an uploaded file until the message it's for is sent."""
        with self.lock:
            if len(self.uploads) >= MAX_PENDING:
                raise CrosstalkError("too many files are waiting to be sent; send or remove some first")
        name = display_name(name)
        token = secrets.token_hex(16)
        self.uploads_dir.mkdir(mode=0o700, exist_ok=True)
        path = self.uploads_dir / token
        left = length
        try:
            with open(path, "wb") as f:
                while left > 0:
                    chunk = stream.read(min(256 * 1024, left))
                    if not chunk:
                        break
                    f.write(chunk)
                    left -= len(chunk)
            if left:
                raise CrosstalkError("the upload was cut short")
            rec = describe(path, name)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        with self.lock:
            self.uploads[token] = {"path": path, "name": name, "time": time.time()}
        return dict(rec, upload=token, kind=kind(rec))

    def staged(self, tokens) -> list:
        """The (path, name) of uploaded files, for attaching them to a message."""
        if not isinstance(tokens, list) or not all(isinstance(t, str) for t in tokens):
            raise CrosstalkError("files must be a list of uploads")
        if len(tokens) > MAX_FILES:
            raise CrosstalkError(f"a message takes up to {MAX_FILES} files")
        out = []
        with self.lock:
            for t in dict.fromkeys(tokens):
                up = self.uploads.get(t)
                if not up or not up["path"].exists():
                    raise CrosstalkError("a file is no longer waiting on the server; attach it again")
                out.append((up["path"], up["name"]))
        return out

    def discard_uploads(self, tokens, delete: bool = True) -> None:
        with self.lock:
            for t in tokens if isinstance(tokens, list) else []:
                up = self.uploads.pop(t, None) if isinstance(t, str) else None
                if up and delete:
                    up["path"].unlink(missing_ok=True)

    def prune_uploads(self) -> None:
        """Drop uploads nobody sent. Files left by a server that stopped go too, once old."""
        cutoff = time.time() - UPLOAD_SECONDS
        with self.lock:
            self.discard_uploads([t for t, u in self.uploads.items() if u["time"] < cutoff])
            mine = {u["path"].name for u in self.uploads.values()}
        try:
            leftovers = list(self.uploads_dir.iterdir())
        except OSError:
            return
        for p in leftovers:
            try:
                if p.name not in mine and p.stat().st_mtime < cutoff:
                    p.unlink()
            except OSError:
                pass

    # ---- channels -----------------------------------------------------------

    def current(self) -> list:
        with self.lock:
            return list(self.channels)

    def scan_channels(self, force: bool = False) -> None:
        """When following every channel, pick up channels created since the start."""
        if not self.follow_all:
            return
        now = time.monotonic()
        with self.lock:
            if not force and now - self._last_scan < CHANNEL_SCAN_SECONDS:
                return
            self._last_scan = now
        fresh = [ch for ch in self.store.channel_names() if ch not in self.known]
        if not fresh:
            return
        with self.lock:
            for ch in fresh:
                self.known.add(ch)
                if ch not in self.channels:
                    self.channels.append(ch)
            self.version += 1
        for ch in fresh:
            self.store.ensure_cursor(ch, self.ident.id)
        self.save()

    def join(self, ch: str) -> None:
        self.store.ensure_channel(ch, by=self.ident.id)
        self.store.ensure_cursor(ch, self.ident.id)
        with self.lock:
            self.known.add(ch)
            if ch not in self.channels:
                self.channels.append(ch)
                self.joined_at[ch] = self.store.last_id(ch)
                self.version += 1
        self.title_dirty.set()
        self.save()

    def leave(self, ch: str) -> None:
        with self.lock:
            if ch in self.channels:
                self.channels.remove(ch)
                self.version += 1
        self.title_dirty.set()
        self.save()

    def changed(self) -> None:
        """Open pages get a fresh state now rather than at the next refresh."""
        with self.lock:
            self.version += 1

    def set_topic(self, ch: str, topic: str) -> None:
        topic = " ".join(str(topic or "").split())
        if len(topic) > MAX_TOPIC:
            raise CrosstalkError(f"keep the topic under {MAX_TOPIC} characters")
        self.store.set_topic(ch, topic, self.ident.sender())
        self.changed()

    def resume(self, ch: str) -> None:
        self.store.post(ch, self.ident.sender(), "resumed automatic wake-ups", type="resume")
        self.changed()

    def search(self, query: str, channel: str | None = None, limit: int = SEARCH_LIMIT) -> list:
        """Messages whose text or sender contains the query, newest first, each with a
        snippet around the first match instead of its whole text."""
        q = " ".join(str(query or "").split()).lower()
        if len(q) < 2:
            return []
        hits = []
        for ch in ([channel] if channel else self.current()):
            for m in self.store.messages(ch):
                if m.get("type", "msg") != "msg":
                    continue
                body = m.get("body") or ""
                at = body.lower().find(q)
                names = " ".join(str(a.get("name", "")) for a in m.get("attachments") or [] if isinstance(a, dict))
                if at == -1 and q not in m.get("from", "").lower() and q not in names.lower():
                    continue
                start = max(0, at - SNIPPET // 3) if at > 0 else 0
                snippet = body[start:start + SNIPPET]
                hit = {k: v for k, v in self.message(m).items() if k != "body"}
                hit["snippet"] = ("…" if start else "") + snippet + ("…" if start + SNIPPET < len(body) else "")
                hits.append(hit)
        hits.sort(key=lambda m: (m.get("ts", ""), m["id"]), reverse=True)
        return hits[:limit]

    def set_member(self, ch: str, agent: str, add: bool) -> tuple:
        """Add an agent to a channel or take it out. Returns the agent's id and whether
        anything changed."""
        rec = self.store.find_agent(agent)
        if add:
            event = self.store.add_member(ch, rec["id"], self.ident.sender())
        else:
            event = self.store.remove_member(ch, rec["id"], self.ident.sender())
        self.changed()
        return rec["id"], event is not None

    def set_role(self, ch: str, agent, role, brief) -> tuple:
        """Give an agent (an id or a name) a role in a channel, or take it away when the
        role is empty. Returns the agent as given and whether anything changed."""
        key = holder_key(agent)
        if not isinstance(role, str):
            raise CrosstalkError("role must be text, or empty to take the role away")
        if brief is not None and not isinstance(brief, str):
            raise CrosstalkError("brief must be text")
        role, brief = role.strip(), brief or ""
        event = self.store.set_role(ch, key, role or None, brief, self.ident.sender())
        if not role and event is None:
            entry = self.store.effective_role(ch, key)
            if entry:
                raise CrosstalkError(f"{key}'s role in #{ch} is given to {entry['agent']}; clear that one")
        self.changed()
        return key, event is not None

    # ---- terminal title -----------------------------------------------------

    def unseen(self) -> tuple:
        """How many messages from others the page hasn't shown as read, and whether one
        of them is addressed to you."""
        me = self.ident.id
        msgs = [m for m in self.store.unread(me, self.current()) if m.get("type", "msg") == "msg"]
        return len(msgs), any(is_addressed_to(m, me, self.ident.name) for m in msgs)

    def update_title(self) -> None:
        self.title.set(counted(WEB_TITLE, *self.unseen()))

    def watch_title(self) -> None:
        """Keep the title's count current and, with --bell, ring when a message for you
        arrives (Termux vibrates, tmux flags the window)."""
        tailers = {ch: Tailer(self.store, ch) for ch in self.current() if self.store.channel_exists(ch)}
        self.update_title()
        while not self.stop.wait(TITLE_SECONDS):
            try:
                changed = self.title_dirty.is_set()
                self.title_dirty.clear()
                self.scan_channels()
                chans = self.current()
                for ch in chans:
                    if ch not in tailers and self.store.channel_exists(ch):
                        tailers[ch] = Tailer(self.store, ch, after=self.joined_at.get(ch, 0))
                for ch in list(tailers):
                    if ch not in chans:
                        del tailers[ch]
                ring = False
                for t in tailers.values():
                    for m in t.poll():
                        changed = True
                        if (m.get("from") != self.ident.id and m.get("type", "msg") == "msg"
                                and is_addressed_to(m, self.ident.id, self.ident.name)):
                            ring = True
                if changed and not self.stop.is_set():
                    self.update_title()
                if ring and self.ring:
                    self.title.bell()
            except Exception as e:  # the title is a nicety; keep serving
                print(f"crosstalk web: couldn't update the terminal title: {e!r}", file=sys.stderr)

    # ---- views --------------------------------------------------------------

    def message(self, m: dict) -> dict:
        out = dict(m)
        out["mine"] = m.get("from") == self.ident.id
        out["for_me"] = not out["mine"] and is_addressed_to(m, self.ident.id, self.ident.name)
        if m.get("attachments"):
            out["attachments"] = [
                dict(a, kind=kind(a), url=f"{self.base}api/files/{quote(m['channel'])}/{quote(a['file'])}")
                for a in m["attachments"] if isinstance(a, dict) and isinstance(a.get("file"), str)
            ]
        return out

    def _tally(self, ch: str) -> tuple:
        """One pass over a channel: unread messages from others, how many of them are for
        you, and the run of agent messages the loop guard counts."""
        me = self.ident.id
        pos = self.store.ensure_cursor(ch, me)
        unread = mentions = streak = 0
        for m in self.store.messages(ch):
            streak = next_streak(streak, m)
            if m["id"] > pos and m.get("from") != me and m.get("type", "msg") == "msg":
                unread += 1
                mentions += is_addressed_to(m, me, self.ident.name)
        return unread, mentions, streak

    def state(self) -> dict:
        me = self.ident.id
        clients = self.store.clients()
        online = [c for c in clients if c["online"]]
        limit = loop_limit()
        followed = self.current()
        chans = []
        for ch in followed:
            exists = self.store.channel_exists(ch)
            unread, mentions, streak = self._tally(ch) if exists else (0, 0, 0)
            meta = self.store.channel_meta(ch) if exists else {}
            roles = self.store.roles(ch) if exists else {}
            chans.append({
                "name": ch,
                "topic": meta.get("topic") or "",
                # Each for an agent's id or its name; one for the id wins (see store.role_entry).
                "roles": [{"agent": key, "name": r["name"], "brief": r.get("brief") or ""}
                          for key, r in sorted(roles.items())],
                "last_id": self.store.last_id(ch),
                "read": self.store.get_cursor(ch, me) or 0,
                "unread": unread,
                "mentions": mentions,
                "online": [c["id"] for c in online if ch in (c.get("channels") or []) and c["id"] != me],
                # Agents in a row without a person speaking; past the limit they stop waking each other.
                "paused": streak > limit,
            })
        people = []
        recent = time.time() - PEOPLE_DAYS * 86400
        for c in clients:
            chans_of = [x for x in (c.get("channels") or []) if isinstance(x, str)]
            try:
                seen = float(c.get("last_seen") or 0)
            except (TypeError, ValueError):
                seen = 0.0
            if not (c["online"] or c["id"] == me or (seen >= recent and set(chans_of) & set(followed))):
                continue
            people.append({
                "id": c["id"],
                "name": c.get("name") or c["id"],
                "role": c.get("role") or "",
                "agent": c.get("agent") or "",
                "via": c.get("via") or "",
                "wake": c.get("wake") or "none",
                "online": c["online"] or c["id"] == me,
                "last_seen": seen,
                "channels": chans_of,
                "project": c.get("project") or "",
                "me": c["id"] == me,
            })
        people.sort(key=lambda c: (not c["me"], c["role"] != "agent", c["id"]))
        return {
            "me": {"id": me, "name": self.ident.name},
            "follow_all": self.follow_all,
            "channels": chans,
            "clients": people,
            "limits": {"file": max_file_bytes(), "files": MAX_FILES},
            "version": __version__,
        }


def make_handler(app: WebApp, *, loopback: bool, secure: bool = False):
    """The page's request handler.

    The page and its API are under a random path, app.base (/<key>/), and so is the session
    cookie. Cookies aren't kept apart by port, so a cookie for / would also go to every other
    server the browser opens on the same host name: a dev server on localhost:3000, say, which
    could be a container or a sandboxed agent's that can't otherwise reach crosstalk, and could
    then read and post as you. Under the random path, it goes only to this page.

    / has the sign-in form. A browser that opened the page before remembers where it is (in
    storage only pages on this origin can read) and goes on there; signing in at / sends a
    new one there. Nothing at / gives the path away without the password.
    """
    base = app.base

    class Handler(BaseHTTPRequestHandler):
        server_version = "crosstalk/" + __version__
        sys_version = ""
        timeout = 60  # seconds a stalled browser can hold a connection

        def log_message(self, fmt, *args):  # quiet unless debugging
            if os.environ.get("CROSSTALK_DEBUG"):
                sys.stderr.write("crosstalk web: " + (fmt % args) + "\n")

        # ---- checks ---------------------------------------------------------

        def _host_ok(self) -> bool:
            # With a loopback address, refuse other host names, so a web page that
            # points its own domain at 127.0.0.1 (DNS rebinding) gets nowhere.
            if not loopback:
                return True
            host = urlsplit("//" + (self.headers.get("Host") or "")).hostname or ""
            return is_loopback(host)

        def _session_cookie(self, name: str = "") -> str:
            # Read by hand: http.cookies drops every cookie in the header when it finds one it doesn't like (a
            # space in a value, say), and cookies aren't kept apart by port, so this page gets those of any other
            # server on the same host, such as a dev server on localhost.
            name = name or self.cookie_name
            for part in "; ".join(self.headers.get_all("Cookie") or ()).split(";"):
                key, sep, value = part.partition("=")
                if sep and key.strip() == name:
                    value = value.strip()
                    return value[1:-1] if len(value) >= 2 and value[0] == value[-1] == '"' else value
            return ""

        def _cookies(self) -> tuple:
            """The session cookie, and over HTTPS also the one the browser may still have from
            using the page over plain HTTP. Signing in or out ends both, so the old one can't
            come back if the page goes back to plain HTTP."""
            if not secure:
                return (self._session_cookie(),)
            return self._session_cookie(), self._session_cookie(self.plain_cookie_name)

        def _signed_in(self) -> bool:
            """Whether this request has a session; if not, it's refused. While web.json can't be read, nobody is
            let in but nothing has ended either, so the refusal says that instead of 401, which open pages take
            for a sign-out; they keep trying to reconnect, and carry on once the file is mended."""
            expires, unreadable = app.auth.session(self._session_cookie(), secure=secure)
            if expires:
                return True
            if unreadable:
                self._fail(503, UNREADABLE)
            else:
                self._fail(401, "sign in first")
            return False

        @property
        def plain_cookie_name(self) -> str:
            return f"crosstalk_session_{self.server.server_address[1]}"

        @property
        def cookie_name(self) -> str:
            # Named after the port, so pages on other ports don't share it. Over HTTPS the cookie is Secure and has
            # a name of its own: under the same name, the browser would turn down the plain HTTP one, so if the page
            # went back to plain HTTP, signing in would fail without a word. __Secure- means only an HTTPS page can
            # set it. (__Host- would also keep it to this host name, but needs Path=/.)
            return f"{'__Secure-' if secure else ''}{self.plain_cookie_name}"

        def _cookie(self, value: str, max_age: int = SESSION_SECONDS) -> str:
            return (f"{self.cookie_name}={value}; Path={base}; Max-Age={max_age}; HttpOnly; SameSite=Strict"
                    + ("; Secure" if secure else ""))

        def _old_cookies(self) -> list:
            """Set-Cookie headers that delete the cookies of before the random path, for / and so for every
            server on this host name, if the browser sent any; their sessions end too."""
            port = self.server.server_address[1]
            names = {f"crosstalk_{port}": "", f"__Host-crosstalk_{port}": "; Secure"}
            found = {name: self._session_cookie(name) for name in names}
            found = {name: value for name, value in found.items() if value}
            if not found:
                return []
            try:
                app.auth.end_session(*found.values())
            except (OSError, CrosstalkError):
                pass  # their cookies go all the same
            return [f"{name}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict{names[name]}" for name in found]

        def _set_cookies(self, value: str, max_age: int = SESSION_SECONDS) -> list:
            """Set-Cookie headers for the session cookie, and over HTTPS one that clears the plain
            HTTP cookie if the browser sent it."""
            headers = [self._cookie(value, max_age)]
            if secure and self._session_cookie(self.plain_cookie_name):
                headers.append(f"{self.plain_cookie_name}=; Path={base}; Max-Age=0; HttpOnly; SameSite=Strict")
            return headers

        def _same_origin(self) -> bool:
            site = self.headers.get("Sec-Fetch-Site")
            if site and site not in ("same-origin", "none"):
                return False
            origin = self.headers.get("Origin")
            if origin is None or (origin == "null" and site == "same-origin"):
                return True
            return urlsplit(origin).netloc == (self.headers.get("Host") or "")

        # ---- responses ------------------------------------------------------

        def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
            self.send_response(code)
            headers = {"Content-Type": ctype, "Content-Length": str(len(body)), "Cache-Control": "no-store",
                       "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"}
            headers.update(extra or {})
            old = self._old_cookies()
            if old:
                ours = headers.get("Set-Cookie") or []
                headers["Set-Cookie"] = ([ours] if isinstance(ours, str) else list(ours)) + old
            for k, v in headers.items():
                for one in v if isinstance(v, list) else (v,):
                    self.send_header(k, one)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj, extra: dict | None = None) -> None:
            self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8",
                       extra)

        def _fail(self, code: int, message: str) -> None:
            self._json(code, {"error": message})

        def _page(self, extra: dict | None = None) -> None:
            nonce = secrets.token_urlsafe(16)
            page = app.page.replace("{{NONCE}}", nonce)
            csp = ("default-src 'none'; "
                   f"script-src 'nonce-{nonce}'; "
                   "style-src 'unsafe-inline'; "
                   "img-src 'self' data: blob:; "
                   "connect-src 'self'; "
                   "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
            self._send(200, page.encode("utf-8"), "text/html; charset=utf-8",
                       {"Content-Security-Policy": csp, "X-Frame-Options": "DENY", **(extra or {})})

        def _login_page(self, code: int = 200, error: str = "", extra: dict | None = None) -> None:
            """The sign-in form. Under the page's path, it signs in there and tells the browser where the page
            is; anywhere else (/, say), it signs in at /, and sends a browser that knows where the page is on."""
            note = f'<p class="err" role="alert">{html.escape(error)}</p>' if error else ""
            here = base if self._under_page else ""
            nonce = secrets.token_urlsafe(16)
            page = (app.login_page.replace("{{ERROR}}", note).replace("{{NONCE}}", nonce)
                    .replace("{{ACTION}}", f"{here or '/'}login").replace("{{HERE}}", json.dumps(here)))
            csp = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; img-src data:; "
                   "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
            # With no-referrer, browsers send "Origin: null" on the form's POST; same-origin
            # keeps the real origin there for the cross-site check.
            self._send(code, page.encode("utf-8"), "text/html; charset=utf-8",
                       {"Content-Security-Policy": csp, "X-Frame-Options": "DENY",
                        "Referrer-Policy": "same-origin", **(extra or {})})

        # ---- routes ---------------------------------------------------------

        _under_page = False  # whether the request is for something under the page's path

        def _route(self) -> str:
            """The request's path, as from the page's own: /api/state for /<key>/api/state. Paths outside the
            page come back as they are, with _under_page False."""
            path = urlsplit(self.path).path
            self._under_page = path.startswith(base)
            return "/" + path[len(base):] if self._under_page else path

        def do_GET(self):
            if not self._host_ok():
                return self._fail(403, "unexpected Host header")
            url = urlsplit(self.path)
            query = parse_qs(url.query)
            path = self._route()
            if not self._under_page:
                if url.path == base[:-1]:  # without the slash, the page's own links would miss
                    query_part = f"?{url.query}" if url.query else ""
                    return self._send(308, b"", "text/plain", {"Location": base + query_part})
                if url.path == "/login":
                    return self._send(303, b"", "text/plain", {"Location": "/"})
                if url.path.startswith("/api/"):
                    return self._fail(401, "sign in first")  # a page from before the random path: it signs in again
                # The sign-in form; anywhere but /, as from a page that's gone, it's a 404.
                return self._login_page(200 if url.path == "/" else 404)
            if path == "/":
                return self._root()
            if path == "/login":
                return self._send(303, b"", "text/plain", {"Location": base})
            if not path.startswith("/api/"):
                return self._fail(404, "not found")
            if not self._signed_in():
                return
            try:
                if path == "/api/state":
                    return self._json(200, app.state())
                if path == "/api/messages":
                    return self._messages(query)
                if path == "/api/search":
                    return self._search(query)
                if path == "/api/events":
                    return self._events()
                if path.startswith("/api/files/"):
                    return self._file(path, query)
            except CrosstalkError as e:
                return self._fail(400, str(e))
            return self._fail(404, "not found")

        def do_POST(self):
            if not self._host_ok():
                return self._fail(403, "unexpected Host header")
            path = self._route()
            if path == "/login":  # at / or under the page's path
                return self._login()
            if not self._under_page:
                return self._fail(401 if path.startswith("/api/") else 404, "sign in first")
            if not self._signed_in():
                return
            if not self._same_origin():
                return self._fail(403, "cross-site request")
            if path == "/api/upload":
                return self._upload()
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if ctype != "application/json":
                return self._fail(415, "send JSON")
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0 or length > MAX_REQUEST:
                return self._fail(413, "request too large")
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            except (ValueError, UnicodeDecodeError):
                return self._fail(400, "bad JSON")
            if not isinstance(data, dict):
                return self._fail(400, "bad JSON")
            route = {"/api/send": self._post_send, "/api/read": self._post_read,
                     "/api/join": self._post_join, "/api/leave": self._post_leave,
                     "/api/add": self._post_add, "/api/remove": self._post_remove,
                     "/api/role": self._post_role,
                     "/api/topic": self._post_topic, "/api/resume": self._post_resume,
                     "/api/discard": self._post_discard,
                     "/api/logout": self._post_logout}.get(path)
            if route is None:
                return self._fail(404, "not found")
            try:
                return route(data)
            except CrosstalkError as e:
                return self._fail(400, str(e))

        def _root(self) -> None:
            """The page, or the sign-in form for a browser that isn't signed in."""
            token = self._session_cookie()
            expires, unreadable = app.auth.session(token, secure=secure)
            if not expires:
                if unreadable:
                    return self._login_page(503, UNREADABLE + ".")
                return self._login_page()
            if expires - time.time() >= SESSION_SECONDS / 2:
                return self._page()
            # Used regularly, a sign-in doesn't run out. The same session goes on, so no
            # older copy of the cookie can outlast signing out.
            try:
                expires = app.auth.renew(token)
            except (OSError, CrosstalkError) as e:
                print(f"crosstalk web: couldn't renew a sign-in: {e}", file=sys.stderr)
                return self._page()
            if not expires:
                return self._login_page()  # signed out in the meantime
            return self._page({"Set-Cookie": self._cookie(token, int(expires - time.time()))})

        def _login(self) -> None:
            """The sign-in form's POST: a password, form-encoded."""
            if not self._same_origin():
                return self._fail(403, "cross-site request")
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if ctype != "application/x-www-form-urlencoded":
                return self._fail(415, "send the sign-in form")
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0 or length > MAX_LOGIN_REQUEST:
                return self._fail(413, "request too large")
            try:
                form = parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True)
            except UnicodeDecodeError:
                return self._fail(400, "bad form")
            if app.auth.unreadable:
                return self._login_page(503, UNREADABLE + ".")
            if not app.auth.ready:
                return self._login_page(503, "No password is set. Run crosstalk web --set-password.")
            password = (form.get("password") or [""])[0]
            try:
                # Signing in ends the session of the cookie this browser still had, if any.
                session, wait = app.auth.login(self.client_address[0], password, self._cookies(), secure=secure)
            except CrosstalkError as e:
                print(f"crosstalk web: couldn't save a sign-in: {e}", file=sys.stderr)
                return self._login_page(503, f"Couldn't save the sign-in: {e}.")
            except OSError as e:
                print(f"crosstalk web: couldn't save a sign-in: {e}", file=sys.stderr)
                return self._login_page(503, f"Couldn't save the sign-in: {e.strerror or e}.")
            if wait:
                minutes = (wait + 59) // 60
                return self._login_page(429, f"Too many wrong passwords. Try again in {minutes} "
                                             f"minute{'s' if minutes != 1 else ''}.", {"Retry-After": str(wait)})
            if session is None:
                return self._login_page(401, "Wrong password.")
            self._send(303, b"", "text/plain", {"Location": base, "Set-Cookie": self._set_cookies(session)})

        # ---- handlers -------------------------------------------------------

        @staticmethod
        def _channel(value) -> str:
            v = str(value or "").strip().lstrip("#").lower()
            if not v:
                raise CrosstalkError("pass a channel")
            return check_name(slug(v) or v, "channel name")

        def _messages(self, query) -> None:
            ch = self._channel((query.get("channel") or [""])[0])
            try:
                limit = max(1, min(int((query.get("limit") or [HISTORY_LIMIT])[0]), 200))
                before = int((query.get("before") or ["0"])[0]) or None
            except ValueError:
                raise CrosstalkError("limit and before must be numbers")
            msgs = app.store.history(ch, limit=limit, before=before)
            self._json(200, {
                "channel": ch,
                "messages": [app.message(m) for m in msgs],
                "more": len(msgs) == limit and msgs[0]["id"] > 1,
            })

        def _search(self, query) -> None:
            q = (query.get("q") or [""])[0]
            ch = self._channel(query["channel"][0]) if (query.get("channel") or [""])[0] else None
            self._json(200, {"query": q, "results": app.search(q, ch)})

        def _post_send(self, data: dict) -> None:
            ch = self._channel(data.get("channel"))
            tokens = data.get("files") or []
            files = app.staged(tokens)
            body = data.get("body")
            if body is None and files:
                body = ""
            if not isinstance(body, str):
                raise CrosstalkError("the message is empty")
            to = data.get("to") or None
            if isinstance(to, str):
                to = [to]
            reply_to = data.get("reply_to") or None
            if reply_to is not None and not to:
                try:
                    orig = app.store.get_message(ch, int(reply_to))
                except (TypeError, ValueError):
                    raise CrosstalkError("reply_to must be a message number")
                if orig and orig.get("from") != app.ident.id:
                    to = [orig["from"]]
            if ch not in app.current():
                app.join(ch)
            msg = app.store.post(ch, app.ident.sender(), body, to=to, reply_to=reply_to, files=files,
                                 move_files=True)
            app.discard_uploads(tokens, delete=False)
            self._json(200, {"message": app.message(msg)})

        def _post_discard(self, data: dict) -> None:
            app.discard_uploads(data.get("uploads"))
            self._json(200, {"discarded": True})

        def _upload(self) -> None:
            """A file for a message, as the raw request body; ?name= gives its name."""
            name = (parse_qs(urlsplit(self.path).query).get("name") or [""])[0]
            try:
                length = int(self.headers.get("Content-Length") or -1)
            except ValueError:
                length = -1
            if length < 0:
                return self._fail(411, "send the file's length")
            limit = max_file_bytes()
            if length > limit:
                self.close_connection = True
                return self._fail(413, f"{display_name(name)} is {human_size(length)} and the limit is "
                                       f"{human_size(limit)}")
            try:
                up = app.stage_upload(self.rfile, length, name)
            except CrosstalkError as e:
                self.close_connection = True
                return self._fail(400, str(e))
            self._json(200, up)

        def _file(self, path: str, query) -> None:
            """An attached file. Images and text show in the browser; anything else downloads.
            Each response is sandboxed, so a file can't run script on the page's origin."""
            parts = path.split("/")
            if len(parts) != 5:
                return self._fail(404, "no such file")
            ch, file = unquote(parts[3]), unquote(parts[4])
            try:
                path = app.store.file_path(ch, file)
            except CrosstalkError:
                return self._fail(404, "no such file")
            stored = file.split("-", 1)[1]
            info = image_info(path)
            if info:
                ctype, inline = info[0], True
            elif extension(stored) in TEXT_EXTS:
                ctype, inline = "text/plain; charset=utf-8", True
            else:
                ctype, inline = mimetypes.guess_type(stored)[0] or "application/octet-stream", False
            if "download" in query:
                inline = False
            name = display_name((query.get("name") or [stored])[0])
            disposition = (f"{'inline' if inline else 'attachment'}; filename=\"{stored}\"; "
                           f"filename*=UTF-8''{quote(name, safe='')}")
            try:
                f = open(path, "rb")
            except OSError:
                return self._fail(404, "no such file")
            with f:
                size = os.fstat(f.fileno()).st_size
                self.send_response(200)
                for k, v in {"Content-Type": ctype, "Content-Length": str(size), "Content-Disposition": disposition,
                             "Cache-Control": "private, max-age=604800, immutable",
                             "Content-Security-Policy": FILE_CSP, "X-Content-Type-Options": "nosniff",
                             "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"}.items():
                    self.send_header(k, v)
                self.end_headers()
                try:
                    shutil.copyfileobj(f, self.wfile, 256 * 1024)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        def _post_read(self, data: dict) -> None:
            ch = self._channel(data.get("channel"))
            try:
                upto = int(data.get("upto") or 0)
            except (TypeError, ValueError):
                raise CrosstalkError("upto must be a message number")
            upto = min(upto, app.store.last_id(ch))
            if upto > 0:
                app.store.set_cursor(ch, app.ident.id, upto)
                app.title_dirty.set()
            self._json(200, {"channel": ch, "read": app.store.get_cursor(ch, app.ident.id) or 0})

        def _post_join(self, data: dict) -> None:
            app.join(self._channel(data.get("channel")))
            self._json(200, app.state())

        def _post_leave(self, data: dict) -> None:
            app.leave(self._channel(data.get("channel")))
            self._json(200, app.state())

        def _post_add(self, data: dict) -> None:
            agent, changed = app.set_member(self._channel(data.get("channel")), data.get("agent"), add=True)
            self._json(200, dict(app.state(), agent=agent, changed=changed))

        def _post_remove(self, data: dict) -> None:
            agent, changed = app.set_member(self._channel(data.get("channel")), data.get("agent"), add=False)
            self._json(200, dict(app.state(), agent=agent, changed=changed))

        def _post_role(self, data: dict) -> None:
            agent, changed = app.set_role(self._channel(data.get("channel")), data.get("agent"),
                                          data.get("role"), data.get("brief"))
            self._json(200, dict(app.state(), agent=agent, changed=changed))

        def _post_topic(self, data: dict) -> None:
            app.set_topic(self._channel(data.get("channel")), data.get("topic") or "")
            self._json(200, app.state())

        def _post_resume(self, data: dict) -> None:
            app.resume(self._channel(data.get("channel")))
            self._json(200, app.state())

        def _post_logout(self, data: dict) -> None:
            """End this browser's session, or with "everywhere", every session."""
            everywhere = data.get("everywhere") is True
            try:
                if everywhere:
                    app.auth.end_all_sessions()
                else:
                    app.auth.end_session(*self._cookies())
            except CrosstalkError as e:
                # web.json is there but can't be read, so nothing was ended.
                print(f"crosstalk web: couldn't sign out: {e}", file=sys.stderr)
                return self._fail(503, str(e))
            except OSError as e:
                # Nothing was ended, so the browser keeps its cookie.
                print(f"crosstalk web: couldn't sign out: {e}", file=sys.stderr)
                return self._fail(503, f"web.json couldn't be saved ({e.strerror or e})")
            self._json(200, {"signed_out": True, "everywhere": everywhere},
                       {"Set-Cookie": self._set_cookies("", max_age=0)})

        # ---- live updates ---------------------------------------------------

        def _event(self, name: str, data) -> None:
            payload = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
            self.wfile.write(f"event: {name}\ndata: {payload}\n\n".encode("utf-8"))
            self.wfile.flush()

        def _events(self) -> None:
            if not app.stream_opened():
                # The page tries again a little later.
                return self._fail(503, f"{MAX_STREAMS} pages are open already; close one")
            # A state event goes out every STATE_SECONDS, so a browser that's gone stops acknowledging them, and
            # the stream ends soon after, instead of holding its place (and showing the page as online) for
            # many minutes.
            drop_when_unanswered(self.connection, STREAM_DEAD_SECONDS)
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Accel-Buffering", "no")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.close_connection = True
                session = self._session_cookie()
                # Tail every channel from its current end; the page loads the history
                # it needs after "hello", so nothing falls in between.
                tailers = {ch: Tailer(app.store, ch) for ch in app.current() if app.store.channel_exists(ch)}
                seen_version = app.version
                self.wfile.write(b"retry: 3000\n\n")
                self._event("hello", app.state())
                last_state = time.monotonic()
                while not app.stop.wait(POLL_SECONDS):
                    if not app.auth.session_expiry(session, secure=secure):
                        break  # signed out, or ran out; the page finds out on reconnecting
                    app.scan_channels()
                    chans = app.current()
                    for ch in chans:
                        if ch not in tailers and app.store.channel_exists(ch):
                            # Added while running: from where it stood when joined, or
                            # from the start for a channel that's new.
                            tailers[ch] = Tailer(app.store, ch, after=app.joined_at.get(ch, 0))
                    for ch in list(tailers):
                        if ch not in chans:
                            del tailers[ch]
                    for t in tailers.values():
                        for m in t.poll():
                            self._event("msg", app.message(m))
                    now = time.monotonic()
                    if app.version != seen_version or now - last_state >= STATE_SECONDS:
                        seen_version = app.version
                        last_state = now
                        self._event("state", app.state())
            except OSError:
                pass  # the browser went away
            except Exception as e:
                print(f"crosstalk web: event stream error: {e!r}", file=sys.stderr)
            finally:
                app.stream_closed()

    return Handler


# ---- HTTPS -------------------------------------------------------------------

TLS_RECHECK_SECONDS = 10  # how often the certificate's files are looked at again, for a renewed one
HANDSHAKE_SECONDS = 10  # how long a new connection has to start its TLS handshake


def _debug(message: str) -> None:
    if os.environ.get("CROSSTALK_DEBUG"):
        print(f"crosstalk web: {message}", file=sys.stderr, flush=True)


def _no_passphrase(*_):
    # Without this, OpenSSL would ask for a key's passphrase on the terminal and wait.
    raise CrosstalkError("the key is protected by a passphrase; crosstalk needs it without one")


class TLS:
    """The certificate the page is served over HTTPS with, from PEM files: the certificate
    (followed by any intermediate ones) and its private key, which can be in the same file.

    A renewed certificate, as from certbot or `tailscale cert`, is picked up without a
    restart: the files are looked at again every TLS_RECHECK_SECONDS, and once they load,
    new connections get the new certificate. Until then they keep the one before, and
    files that changed but don't load are tried again at each look, so mending them (with
    chmod, say, which doesn't change what's looked at) is enough.
    """

    def __init__(self, cert: str, key: str | None = None):
        self.cert = os.path.abspath(os.path.expanduser(cert))
        self.key = os.path.abspath(os.path.expanduser(key)) if key else None
        self.lock = threading.Lock()
        self._stamp = self._files()
        self.context, self.fingerprint, self.names = self._load()
        self._checked = time.monotonic()
        self._failed = None  # the files as they were when they last failed to load, so that's said once

    def _files(self) -> tuple:
        """What the files are now, to tell when they've changed."""
        stamp = []
        for path in (self.cert, self.key):
            try:
                st = os.stat(path) if path else None
            except OSError:
                st = None
            stamp.append((st.st_ino, st.st_mtime_ns, st.st_size) if st else None)
        return tuple(stamp)

    def _load(self) -> tuple:
        """A server context with the certificate and key, the certificate's fingerprint, and
        the names it's for."""
        import ssl
        try:
            text = Path(self.cert).read_text(encoding="ascii", errors="replace")
            key_text = Path(self.key).read_text(encoding="ascii", errors="replace") if self.key else text
        except OSError as e:
            raise CrosstalkError(f"can't read {tilde(e.filename or self.cert)}: {e.strerror or e}") from None
        if "-----BEGIN CERTIFICATE-----" not in text:
            raise CrosstalkError(f"{tilde(self.cert)} has no certificate in it (PEM, -----BEGIN CERTIFICATE-----)")
        if "PRIVATE KEY-----" not in key_text:
            where = tilde(self.key) if self.key else f"{tilde(self.cert)}, and no --tls-key was given"
            raise CrosstalkError(f"there's no private key in {where}")
        if "ENCRYPTED" in key_text:
            raise CrosstalkError(f"the key in {tilde(self.key or self.cert)} is protected by a passphrase; "
                                 "crosstalk needs it without one")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            context.load_cert_chain(self.cert, self.key, password=_no_passphrase)
        except ssl.SSLError as e:
            # A key of another type than the certificate's (ECDSA and RSA, say) is never compared with it, so
            # OpenSSL finds no certificate for it.
            if e.reason in ("KEY_VALUES_MISMATCH", "KEY_TYPE_MISMATCH", "NO_CERTIFICATE_ASSIGNED"):
                raise CrosstalkError(f"the key in {tilde(self.key or self.cert)} isn't the certificate's") from None
            # OpenSSL's reason, often just "PEM lib", doesn't say which it couldn't read. Certificates alone,
            # without the key, tell them apart.
            try:
                ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(self.cert)
            except (ssl.SSLError, OSError):
                what = "certificate" if self.key else "certificate or key"
                raise CrosstalkError(f"can't use the {what} in {tilde(self.cert)}: {e.reason or e}") from None
            raise CrosstalkError(f"can't use the key in {tilde(self.key or self.cert)}: {e.reason or e}") from None
        except OSError as e:
            raise CrosstalkError(f"can't read {tilde(e.filename or self.cert)}: {e.strerror or e}") from None
        context.set_alpn_protocols(["http/1.1"])
        try:
            der = _first_cert(text)
        except ValueError:  # OpenSSL read it whole after this did, as it was being written
            raise CrosstalkError(f"{tilde(self.cert)} changed while it was being read") from None
        return context, cert_fingerprint(der), cert_names(der)

    def current(self):
        """The context for a new connection: with the renewed certificate, if the files have
        changed and load."""
        with self.lock:
            now = time.monotonic()
            if now - self._checked < TLS_RECHECK_SECONDS:
                return self.context
            self._checked = now
            stamp = self._files()
            if stamp != self._stamp:
                try:
                    loaded = self._load()
                    if self._files() != stamp:  # being written: the context and fingerprint could differ
                        raise CrosstalkError("the files changed while they were being read")
                    self.context, self.fingerprint, self.names = loaded
                except CrosstalkError as e:  # half written, say, or not readable yet: tried again next time
                    if stamp != self._failed:
                        self._failed = stamp
                        print(f"crosstalk web: kept the certificate it had: {e}", file=sys.stderr, flush=True)
                else:
                    self._stamp, self._failed = stamp, None
                    print(f"crosstalk web: now using the renewed certificate, SHA-256 {self.fingerprint}",
                          flush=True)
            return self.context

    def covers(self, host: str) -> bool:
        """Whether the certificate is for this host name or address, as a browser checks it:
        an address only by the certificate's addresses, a name only by its names."""
        host = host.strip("[]").rstrip(".").lower()
        if _address(host):
            return any(_address(name) == _address(host) for name in self.names)
        for name in self.names:
            if name == host or (name.startswith("*.") and "." in host and host.split(".", 1)[1] == name[2:]):
                return True
        return False

    def url_host(self, listening: str) -> str:
        """The name to show the page by, listening on every interface (listening is 0.0.0.0
        or ::): localhost if the certificate covers it; else a name of its own, as from
        `tailscale cert`; else a loopback address it covers; else localhost all the same."""
        if self.covers("localhost"):
            return "localhost"
        for name in self.names:
            if not name.startswith("*.") and not _address(name):
                return name
        for address in ("127.0.0.1",) if listening == "0.0.0.0" else ("::1", "127.0.0.1"):
            if self.covers(address):
                return address
        return "localhost"


def _address(text: str):
    """text as an IP address, or None if it isn't one."""
    import ipaddress
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _first_cert(pem: str) -> bytes:
    """The first certificate in PEM text, which is the server's own, as DER."""
    import ssl
    start = pem.index("-----BEGIN CERTIFICATE-----")
    end = pem.index("-----END CERTIFICATE-----", start) + len("-----END CERTIFICATE-----")
    return ssl.PEM_cert_to_DER_cert(pem[start:end])


def cert_fingerprint(der: bytes) -> str:
    """A certificate's SHA-256 fingerprint, as browsers show it."""
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def _der_items(data: bytes):
    """The (tag, contents) of each DER element in data, one after another."""
    i = 0
    while i < len(data):
        tag, size = data[i], data[i + 1]
        i += 2
        if size & 0x80:
            n = size & 0x7F
            size = int.from_bytes(data[i:i + n], "big")
            i += n
        if i + size > len(data):
            raise ValueError("cut short")
        yield tag, data[i:i + size]
        i += size


def cert_names(der: bytes) -> list:
    """The host names and addresses a certificate is for (its subjectAltName), lowercase.
    Browsers go by these alone, not the subject's common name, and take an address only from
    the certificate's addresses, so an address written as a name is left out. [] if it has
    none, or they can't be read."""
    import ipaddress
    names = []
    try:
        cert = next(_der_items(der))[1]
        tbs = next(_der_items(cert))[1]
        for tag, value in _der_items(tbs):
            if tag != 0xA3:  # [3]: the extensions
                continue
            for _, ext in _der_items(next(_der_items(value))[1]):
                parts = list(_der_items(ext))
                if parts[0] != (0x06, b"\x55\x1d\x11"):  # 2.5.29.17, subjectAltName
                    continue
                for kind, name in _der_items(next(_der_items(parts[-1][1]))[1]):
                    if kind == 0x82 and not _address(name.decode("ascii")):  # dNSName
                        names.append(name.decode("ascii").lower())
                    elif kind == 0x87:  # iPAddress
                        names.append(str(ipaddress.ip_address(name)))
    except (StopIteration, IndexError, ValueError):
        return []
    return names


_HOST_HEADER = re.compile(r"(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::\d{1,5})?")
_PATH = re.compile(r"/[!-~]*")


def _redirect_to_https(sock, loopback: bool) -> None:
    """Answer a plain HTTP request made to the HTTPS port, as when someone types http://,
    by sending the browser to the same page over HTTPS. Temporary, so a browser doesn't
    remember it if the page is served over HTTP again later."""
    data = b""
    # Up to the blank line after the headers. Lines end in CRLF, or in LF alone, which http.server takes too.
    while b"\n\n" not in data and b"\n\r\n" not in data and len(data) < 16384:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    lines = re.split(r"\r?\n", data.decode("latin-1"))
    request = lines[0].split(" ")
    path = request[1] if len(request) == 3 and _PATH.fullmatch(request[1]) else "/"
    host = ""
    for line in lines[1:]:
        if not line:
            break
        if line.lower().startswith("host:"):
            host = line.split(":", 1)[1].strip()
            break
    try:
        name = urlsplit("//" + host).hostname if _HOST_HEADER.fullmatch(host) else None
    except ValueError:
        name = None
    # As for any request: with a loopback address, only loopback names (see _host_ok).
    if name and (not loopback or is_loopback(name)):
        url = f"https://{host}{path}"
        head = f"HTTP/1.1 307 Temporary Redirect\r\nLocation: {url}\r\n"
        body = f"This page is served over HTTPS: {url}\n"
    else:
        head = "HTTP/1.1 400 Bad Request\r\n"
        body = "This page is served over HTTPS.\n"
    sock.sendall((f"{head}Content-Type: text/plain; charset=utf-8\r\nContent-Length: {len(body)}\r\n"
                  f"Cache-Control: no-store\r\nConnection: close\r\n\r\n{body}").encode("latin-1"))


_BUSY_TEXT = b"Too many connections; try again soon.\n"
_BUSY = (b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\n"
         b"Content-Length: %d\r\nRetry-After: 5\r\nConnection: close\r\n\r\n%s" % (len(_BUSY_TEXT), _BUSY_TEXT))


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64  # connections waiting to be accepted; socketserver's 5 drops a browser's bursts
    tls: TLS | None = None  # set to serve the page over HTTPS
    loopback = False

    def __init__(self, *args, **kwargs):
        self._open: dict = {}  # address -> connections from it being served
        self._open_lock = threading.Lock()
        self._turned_away: dict = {}  # address -> when that was last said
        super().__init__(*args, **kwargs)

    # Each connection gets a thread of its own, so without a limit, anyone who can reach the port could open
    # enough of them to run the machine out of threads or files, without the password. Connections over the
    # limit are turned away here, in the thread that accepts them, before they get a thread.

    def process_request(self, request, client_address):
        address = client_address[0]
        with self._open_lock:
            ok = (sum(self._open.values()) < MAX_CONNECTIONS
                  and self._open.get(address, 0) < MAX_CONNECTIONS_PER_ADDRESS)
            if ok:
                self._open[address] = self._open.get(address, 0) + 1
        if not ok:
            return self._turn_away(request, address)
        try:
            super().process_request(request, client_address)
        except BaseException:  # its thread didn't start
            self._ended(address)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._ended(client_address[0])

    def _ended(self, address: str) -> None:
        with self._open_lock:
            left = self._open.get(address, 0) - 1
            if left > 0:
                self._open[address] = left
            else:
                self._open.pop(address, None)

    def _turn_away(self, sock, address: str) -> None:
        now = time.monotonic()
        if now - self._turned_away.get(address, now - 60) >= 60:  # said once a minute at most
            self._turned_away = {a: t for a, t in self._turned_away.items() if now - t < 60}
            self._turned_away[address] = now
            print(f"crosstalk web: turned away connections from {address}: too many at once", file=sys.stderr,
                  flush=True)
        # Over plain HTTP, a 503 says why; it's short enough to go without waiting. Over HTTPS, saying anything
        # would take a handshake, so the connection is just closed.
        if self.tls is None:
            try:
                sock.setblocking(False)
                sock.send(_BUSY)
            except OSError:
                pass
        self.shutdown_request(sock)

    def finish_request(self, request, client_address):
        if self.tls is None:
            return super().finish_request(request, client_address)
        conn = self._handshake(request, client_address)
        if conn is None:
            return
        try:
            super().finish_request(conn, client_address)
        finally:
            self.shutdown_request(conn)

    def _handshake(self, sock, client_address):
        """The connection over TLS, or None if it doesn't make one. It runs in the connection's
        own thread, so a client that connects and says nothing holds up only itself."""
        sock.settimeout(HANDSHAKE_SECONDS)
        try:
            first = sock.recv(1, socket.MSG_PEEK)
            if not first:
                return None
            if first != b"\x16":  # every TLS connection starts with a handshake record; this is plain HTTP
                _redirect_to_https(sock, self.loopback)
                return None
            return self.tls.current().wrap_socket(sock, server_side=True)
        except OSError as e:  # ssl.SSLError included, as from a browser that turned the certificate down
            _debug(f"no TLS connection from {client_address[0]}: {e!r}")
            return None

    def handle_error(self, request, client_address):
        # A connection that broke off, or a TLS one that went wrong, isn't worth a traceback.
        exc = sys.exc_info()[1]
        ssl = sys.modules.get("ssl")
        if isinstance(exc, (ConnectionError, socket.timeout, TimeoutError)) or (
                ssl is not None and isinstance(exc, ssl.SSLError)):
            _debug(f"connection from {client_address[0]} ended: {exc!r}")
            return
        super().handle_error(request, client_address)

    def server_bind(self):
        # HTTPServer's own server_bind also looks up the full name of the address it listens on, which nothing
        # here uses. Where the machine's name doesn't resolve, as on GitHub's macOS runners, that lookup takes 35
        # seconds or more, and the page can't be opened until it's done.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


class _Server6(_Server):
    address_family = socket.AF_INET6


def open_url(url: str) -> None:
    opener = shutil.which("termux-open-url")
    try:
        if opener:
            subprocess.Popen([opener, url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            import webbrowser
            webbrowser.open(url)
    except OSError as e:
        print(f"crosstalk web: couldn't open a browser: {e}", file=sys.stderr)


def serve_web(store: Store, channels: list, *, host: str = "0.0.0.0", port: int = DEFAULT_PORT,
              name: str | None = None, open_browser: bool = False, bell: bool = False, tls: TLS | None = None) -> int:
    auth = WebAuth(web_file(store))
    if auth.unreadable:
        # Not a first run: asking for a new password would replace the file, password and sessions included.
        raise CrosstalkError(UNREADABLE)
    if not auth.ready:
        if not sys.stdin.isatty():
            raise CrosstalkError("the web page needs a password first: run crosstalk web --set-password")
        set_password(store, ask_password(first=True))
    app = WebApp(store, channels, name=name, auth=auth, bell=bell)
    loopback = is_loopback(host)
    cls = _Server6 if ":" in host else _Server
    try:
        httpd = cls((host, port), make_handler(app, loopback=loopback, secure=tls is not None))
    except OSError as e:
        hint = " Is `crosstalk web` already running? Pick another with --port." if port else ""
        raise CrosstalkError(f"can't listen on {host}:{port}: {e.strerror or e}.{hint}")
    httpd.tls, httpd.loopback = tls, loopback
    bound = httpd.server_address[1]
    scheme = "https" if tls else "http"
    shown = "localhost" if host in ("0.0.0.0", "::") else host
    if tls and host in ("0.0.0.0", "::"):
        shown = tls.url_host(host)  # one the page opens by without a warning about the name
    url = f"{scheme}://{f'[{shown}]' if ':' in shown else shown}:{bound}{app.base}"
    what = "every channel" if app.follow_all else ", ".join("#" + c for c in app.channels)
    print(f"crosstalk web: {url}", flush=True)
    print(f"  as {app.ident.id}, following {what}. Ctrl-C to stop.", flush=True)
    if tls:
        print(f"  The certificate is for {', '.join(tls.names) or 'no host names (it has no subjectAltName)'}.",
              flush=True)
        # For a certificate a browser doesn't know, such as one made with openssl: what its warning should show.
        print(f"  Certificate SHA-256 fingerprint: {tls.fingerprint}", flush=True)
    if not loopback:
        lan = lan_address() if host == "0.0.0.0" else None
        if lan:
            print(f"  From other devices: {scheme}://{lan}:{bound}{app.base}", flush=True)
        if tls:
            print("  Listening beyond this device: anyone on the network who has the password can read and "
                  "send. --host 127.0.0.1 keeps it to this device.", flush=True)
        else:
            print("  Listening beyond this device: anyone on the network who has the password can read and "
                  "send, and the traffic isn't encrypted, the password included. --tls-cert serves it over "
                  "HTTPS; --host 127.0.0.1 keeps it to this device.", flush=True)
    app.save()
    threading.Thread(target=app.heartbeat, daemon=True).start()
    watcher = None
    if app.title.enabled or (bell and app.title.tty):
        watcher = threading.Thread(target=app.watch_title, daemon=True)
        watcher.start()
    if open_browser:
        open_url(url)

    def _exit(*_):
        raise SystemExit(0)

    # Ctrl-C arrives as KeyboardInterrupt. Ctrl-Break in a Windows console arrives as SIGBREAK, which
    # would otherwise end the process at once and leave the page showing as online.
    for sig in ("SIGTERM", "SIGHUP", "SIGBREAK"):
        if hasattr(signal, sig):
            try:
                signal.signal(getattr(signal, sig), _exit)
            except (ValueError, OSError):
                pass
    try:
        httpd.serve_forever(poll_interval=0.5)
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        app.stop.set()
        httpd.server_close()
        app.save()
        if watcher:
            watcher.join(3)  # so it can't set the title again after it's restored
        app.title.restore()
    return 0
