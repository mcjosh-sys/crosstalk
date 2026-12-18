"""`crosstalk web`: a small local web page for reading and replying from a browser.

It uses only the standard library. By default it listens on 127.0.0.1, so only this
device can reach it, and every request needs a token. The link it prints carries the
token once; the page then keeps it in a cookie. New messages stream to the page over
server-sent events.

The page is its own client (via "web") with its own read positions. It counts as
online while a browser has it open. In the terminal it runs in, the title counts the
messages the page hasn't shown as read yet, like `crosstalk chat` does.
"""

from __future__ import annotations

import hmac
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import __version__
from .identity import detect, hostname, project_dir
from .store import HEARTBEAT_SECONDS, Store, Tailer, is_addressed_to
from .term import WEB_TITLE, TerminalTitle, counted
from .util import CrosstalkError, check_name, now_iso, read_json, slug, tilde, write_json_atomic

DEFAULT_PORT = 7600
MAX_REQUEST = 256 * 1024
POLL_SECONDS = 0.5
CHANNEL_SCAN_SECONDS = 2.0
STATE_SECONDS = 10.0
TITLE_SECONDS = 1.0
HISTORY_LIMIT = 50
LOOPBACK_NAMES = ("localhost", "127.0.0.1", "::1")


def load_token(store: Store, new: bool = False) -> str:
    """The access token, kept in the store so links and bookmarks survive restarts."""
    path = store.root / "web.json"
    data = read_json(path, {}) or {}
    token = data.get("token") if isinstance(data, dict) else None
    if new or not isinstance(token, str) or len(token) < 16:
        token = secrets.token_urlsafe(24)
        write_json_atomic(path, {"token": token})
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return token


def is_loopback(host: str) -> bool:
    return host in LOOPBACK_NAMES or host.startswith("127.")


class WebApp:
    """State shared by the request handlers: the identity, the channels it follows and
    how many browsers have it open."""

    def __init__(self, store: Store, channels: list, *, name: str | None = None, token: str,
                 bell: bool = False):
        self.store = store
        self.token = token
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
        self.page = Path(__file__).with_name("web.html").read_text("utf-8")
        # The terminal title names the session and counts unread messages from others,
        # with "@" if one is for you. Reading them in the page clears the count.
        self.title = TerminalTitle()
        self.ring = bell
        self.title_dirty = threading.Event()
        self._last_scan = time.monotonic()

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

    def stream_opened(self) -> None:
        with self.lock:
            self.streams += 1
        self.save()

    def stream_closed(self) -> None:
        with self.lock:
            self.streams -= 1
        self.save()

    def heartbeat(self) -> None:
        while not self.stop.wait(HEARTBEAT_SECONDS):
            self.scan_channels(force=True)
            self.save()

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
        return out

    def state(self) -> dict:
        me = self.ident.id
        clients = self.store.clients()
        online = [c for c in clients if c["online"]]
        chans = []
        for ch in self.current():
            exists = self.store.channel_exists(ch)
            unread = [m for m in self.store.unread(me, [ch]) if m.get("type", "msg") == "msg"] if exists else []
            meta = self.store.channel_meta(ch) if exists else {}
            chans.append({
                "name": ch,
                "topic": meta.get("topic") or "",
                "last_id": self.store.last_id(ch),
                "read": self.store.get_cursor(ch, me) or 0,
                "unread": len(unread),
                "mentions": sum(1 for m in unread if is_addressed_to(m, me, self.ident.name)),
                "online": [c["id"] for c in online if ch in (c.get("channels") or []) and c["id"] != me],
            })
        people = []
        for c in clients:
            if not (c["online"] or c["id"] == me):
                continue
            people.append({
                "id": c["id"],
                "name": c.get("name") or c["id"],
                "role": c.get("role") or "",
                "agent": c.get("agent") or "",
                "via": c.get("via") or "",
                "wake": c.get("wake") or "none",
                "online": c["online"] or c["id"] == me,
                "channels": [x for x in (c.get("channels") or []) if isinstance(x, str)],
                "project": c.get("project") or "",
                "me": c["id"] == me,
            })
        people.sort(key=lambda c: (not c["me"], c["role"] != "agent", c["id"]))
        return {
            "me": {"id": me, "name": self.ident.name},
            "follow_all": self.follow_all,
            "channels": chans,
            "clients": people,
            "version": __version__,
        }


def make_handler(app: WebApp, *, loopback: bool):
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

        def _authed(self) -> bool:
            want = app.token.encode()
            auth = self.headers.get("Authorization") or ""
            if auth.startswith("Bearer ") and hmac.compare_digest(auth[7:].strip().encode(), want):
                return True
            try:
                jar = SimpleCookie(self.headers.get("Cookie") or "")
            except CookieError:
                return False
            morsel = jar.get(self.cookie_name)
            return bool(morsel) and hmac.compare_digest(morsel.value.encode("utf-8", "replace"), want)

        @property
        def cookie_name(self) -> str:
            return f"crosstalk_{self.server.server_address[1]}"

        def _same_origin(self) -> bool:
            site = self.headers.get("Sec-Fetch-Site")
            if site and site not in ("same-origin", "none"):
                return False
            origin = self.headers.get("Origin")
            if origin is None:
                return True
            return urlsplit(origin).netloc == (self.headers.get("Host") or "")

        # ---- responses ------------------------------------------------------

        def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj) -> None:
            self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

        def _fail(self, code: int, message: str) -> None:
            self._json(code, {"error": message})

        def _page(self) -> None:
            nonce = secrets.token_urlsafe(16)
            html = app.page.replace("{{NONCE}}", nonce)
            csp = ("default-src 'none'; "
                   f"script-src 'nonce-{nonce}'; "
                   "style-src 'unsafe-inline'; "
                   "img-src data:; "
                   "connect-src 'self'; "
                   "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
            self._send(200, html.encode("utf-8"), "text/html; charset=utf-8",
                       {"Content-Security-Policy": csp, "X-Frame-Options": "DENY"})

        def _locked_out(self) -> None:
            body = ("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>"
                    "<title>crosstalk</title><body style='font:16px system-ui;padding:24px'>"
                    "<p>Open the link that <code>crosstalk web</code> printed. It carries the access token.</p>")
            self._send(401, body.encode("utf-8"), "text/html; charset=utf-8")

        # ---- routes ---------------------------------------------------------

        def do_GET(self):
            if not self._host_ok():
                return self._fail(403, "unexpected Host header")
            url = urlsplit(self.path)
            query = parse_qs(url.query)
            if url.path == "/":
                token = (query.get("t") or [""])[0]
                if token and hmac.compare_digest(token.encode("utf-8", "replace"), app.token.encode()):
                    cookie = (f"{self.cookie_name}={app.token}; Path=/; Max-Age=31536000; "
                              "HttpOnly; SameSite=Strict")
                    return self._send(303, b"", "text/plain", {"Location": "/", "Set-Cookie": cookie})
                if not self._authed():
                    return self._locked_out()
                return self._page()
            if not url.path.startswith("/api/"):
                return self._fail(404, "not found")
            if not self._authed():
                return self._fail(401, "missing or wrong token")
            try:
                if url.path == "/api/state":
                    return self._json(200, app.state())
                if url.path == "/api/messages":
                    return self._messages(query)
                if url.path == "/api/events":
                    return self._events()
            except CrosstalkError as e:
                return self._fail(400, str(e))
            return self._fail(404, "not found")

        def do_POST(self):
            if not self._host_ok():
                return self._fail(403, "unexpected Host header")
            if not self._authed():
                return self._fail(401, "missing or wrong token")
            if not self._same_origin():
                return self._fail(403, "cross-site request")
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
                     "/api/join": self._post_join, "/api/leave": self._post_leave}.get(urlsplit(self.path).path)
            if route is None:
                return self._fail(404, "not found")
            try:
                return route(data)
            except CrosstalkError as e:
                return self._fail(400, str(e))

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

        def _post_send(self, data: dict) -> None:
            ch = self._channel(data.get("channel"))
            body = data.get("body")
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
            msg = app.store.post(ch, app.ident.sender(), body, to=to, reply_to=reply_to)
            self._json(200, {"message": app.message(msg)})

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

        # ---- live updates ---------------------------------------------------

        def _event(self, name: str, data) -> None:
            payload = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
            self.wfile.write(f"event: {name}\ndata: {payload}\n\n".encode("utf-8"))
            self.wfile.flush()

        def _events(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.close_connection = True
            app.stream_opened()
            try:
                # Tail every channel from its current end; the page loads the history
                # it needs after "hello", so nothing falls in between.
                tailers = {ch: Tailer(app.store, ch) for ch in app.current() if app.store.channel_exists(ch)}
                seen_version = app.version
                self.wfile.write(b"retry: 3000\n\n")
                self._event("hello", app.state())
                last_state = time.monotonic()
                while not app.stop.wait(POLL_SECONDS):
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


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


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


def serve_web(store: Store, channels: list, *, host: str = "127.0.0.1", port: int = DEFAULT_PORT,
              name: str | None = None, new_token: bool = False, open_browser: bool = False,
              bell: bool = False) -> int:
    token = load_token(store, new=new_token)
    app = WebApp(store, channels, name=name, token=token, bell=bell)
    loopback = is_loopback(host)
    cls = _Server6 if ":" in host else _Server
    try:
        httpd = cls((host, port), make_handler(app, loopback=loopback))
    except OSError as e:
        hint = " Is `crosstalk web` already running? Pick another with --port." if port else ""
        raise CrosstalkError(f"can't listen on {host}:{port}: {e.strerror or e}.{hint}")
    bound = httpd.server_address[1]
    shown = "localhost" if host in ("0.0.0.0", "::") else (f"[{host}]" if ":" in host else host)
    url = f"http://{shown}:{bound}/?t={token}"
    what = "every channel" if app.follow_all else ", ".join("#" + c for c in app.channels)
    print(f"crosstalk web: {url}", flush=True)
    print(f"  as {app.ident.id}, following {what}. Ctrl-C to stop.", flush=True)
    if not loopback:
        print("  Listening beyond this device: anyone on the network with the link can read and send, "
              "and the traffic isn't encrypted.", flush=True)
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

    for sig in ("SIGTERM", "SIGHUP"):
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
