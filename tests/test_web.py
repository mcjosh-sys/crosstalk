import base64
import contextlib
import hashlib
import hmac
import http.client
import io
import json
import os
import queue
import re
import secrets
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode, urlsplit

from helpers import ROOT, TempHome, clean_env, png_bytes, tls_files

from crosstalk import web
from crosstalk.store import Store
from crosstalk.util import CrosstalkError, tilde, write_json_atomic
from crosstalk.web import MAX_SESSIONS, SESSION_SECONDS, WebAuth

PASSWORD = "correct horse"


def set_password(home, password):
    return subprocess.run([sys.executable, "-m", "crosstalk", "web", "--set-password"], input=password + "\n",
                          capture_output=True, text=True, env=clean_env(CROSSTALK_HOME=home), cwd=ROOT, timeout=60)


def run_out(path, token):
    """Make a stored session one that has run out. It stays in web.json, as such a session
    does until something writes the file and prunes it."""
    data = json.loads(path.read_text())
    data["sessions"][web._token_key(token)]["expires"] = int(time.time()) - 1
    write_json_atomic(path, data)  # a new file, so every cached copy is read again


class WebServer:
    """Runs `crosstalk web --port 0`, signs in (unless sign_in is False) and talks to it over HTTP."""

    def __init__(self, home, *args, local=True, sign_in=True, env=None):
        self.home = home
        if local:
            args = ("--host", "127.0.0.1", *args)
        if not Path(home, "web.json").exists():
            r = set_password(home, PASSWORD)
            assert r.returncode == 0, r.stderr
        # On Windows, close() stops it with Ctrl-Break. That goes to a whole process group, so the
        # server gets one of its own; otherwise the tests would get it too.
        group = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if sys.platform == "win32" else {}
        self.proc = subprocess.Popen([sys.executable, "-m", "crosstalk", "web", "--port", "0", "--name", "sam", *args],
                                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True, env=clean_env(CROSSTALK_HOME=home, **(env or {})), cwd=ROOT,
                                     **group)
        self.lines = lines = queue.Queue()
        threading.Thread(target=lambda: [lines.put(x) for x in self.proc.stdout], daemon=True).start()
        try:
            first = lines.get(timeout=20)
            m = re.search(r"(https?://\S+)", first)
            assert m, first
            self.url = m.group(1)
            self.https = self.url.startswith("https:")
            parts = urlsplit(self.url)
            self.host, self.port, self.base = parts.hostname, parts.port, parts.path
            self.ident = re.search(r"as (\S+),", lines.get(timeout=5)).group(1)
            self.plain_cookie_name = f"crosstalk_session_{self.port}"
            self.cookie_name = f"{'__Secure-' if self.https else ''}{self.plain_cookie_name}"
            self.session = self.login(PASSWORD) if sign_in else None
        except Exception as e:
            # Stop it, so it isn't left running, and show what it said.
            self.proc.kill()
            self.proc.wait(10)
            err = self.proc.stderr.read()
            self.close()
            raise AssertionError(f"crosstalk web didn't start; it wrote {err!r} to stderr") from e

    def login(self, password, headers=None):
        """Sign in with the form; returns the session cookie's value, or None."""
        r, _ = self.request("POST", "/login", form={"password": password}, headers=headers, auth=False)
        cookie = r.getheader("Set-Cookie") or ""
        if r.status != 303 or not cookie.startswith(self.cookie_name + "="):
            return None
        return cookie.split(";")[0].split("=", 1)[1]

    def request(self, method, path, body=None, headers=None, auth=True, form=None, root=False):
        """A request for path under the page's own (its random part, /<key>/), or with root,
        for path as it is."""
        if not root and path.startswith("/"):
            path = self.base + path[1:]
        h = {"Host": f"{self.host}:{self.port}"}
        if auth:
            h["Cookie"] = f"{self.cookie_name}={self.session}"
        if body is not None:
            body = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        if form is not None:
            body = urlencode(form).encode()
            h["Content-Type"] = "application/x-www-form-urlencoded"
        h.update(headers or {})
        conn = self.connection(timeout=10)
        conn.request(method, path, body=body, headers=h)
        r = conn.getresponse()
        data = r.read()
        conn.close()
        return r, data

    def json(self, method, path, body=None, **kw):
        r, data = self.request(method, path, body, **kw)
        return r.status, json.loads(data or b"{}")

    def status_with(self, session, path="/api/state"):
        """The status of a GET made with another session cookie."""
        r, _ = self.request("GET", path, auth=False, headers={"Cookie": f"{self.cookie_name}={session}"})
        return r.status

    def connection(self, timeout=10):
        """An HTTP connection to the server, over TLS if it serves HTTPS. Its certificate is the
        tests' own, so it isn't checked here; the HTTPS tests check it."""
        if not self.https:
            return http.client.HTTPConnection(self.host, self.port, timeout=timeout)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        return http.client.HTTPSConnection(self.host, self.port, timeout=timeout, context=context)

    def events(self):
        conn = self.connection(timeout=15)
        conn.request("GET", self.base + "api/events", headers={"Host": f"{self.host}:{self.port}",
                                                     "Cookie": f"{self.cookie_name}={self.session}"})
        r = conn.getresponse()
        assert r.status == 200, r.status
        return conn, r

    @staticmethod
    def next_event(resp, name, timeout=10):
        deadline = time.time() + timeout
        event = None
        while time.time() < deadline:
            line = resp.fp.readline().decode()
            if not line:
                break
            line = line.rstrip("\n")
            if line.startswith("event: "):
                event = line[7:]
            elif line.startswith("data: ") and event == name:
                return json.loads(line[6:])
        raise AssertionError(f"no {name} event")

    @staticmethod
    def stream_ends(resp, timeout=10):
        """Read an event stream until the server closes it. Fails if it's still open after
        timeout seconds, so a stream that never ends can't hang the tests."""
        deadline = time.time() + timeout
        try:
            while time.time() < deadline:
                if not resp.fp.readline():
                    return
        except socket.timeout:
            pass
        raise AssertionError("the event stream didn't end")

    def close(self):
        """Ask the server to stop, so it can clean up, and kill it if it doesn't. On Windows,
        terminate() kills it outright, so it gets Ctrl-Break there; elsewhere, SIGTERM."""
        try:
            if self.proc.poll() is None:
                self.proc.send_signal(signal.CTRL_BREAK_EVENT if sys.platform == "win32" else signal.SIGTERM)
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass  # killed below
        finally:  # also when it couldn't be asked to stop, so it isn't left running
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait()
            if not self.proc.stderr.closed:
                self.stderr = self.proc.stderr.read()  # what it said, for tests to look at
            self.proc.stdout.close()
            self.proc.stderr.close()


class WebTests(TempHome):
    def start(self, *args, **kw):
        w = WebServer(self.home, *args, **kw)
        self.addCleanup(w.close)
        return w

    def test_password_sign_in_and_page(self):
        self.cli("send", "-c", "proj", "hello", CROSSTALK_ID="bot-aaaa", CROSSTALK_ROLE="agent")
        w = self.start()
        self.assertEqual(urlsplit(w.url).query, "")  # nothing secret in the link
        r, body = w.request("GET", "/", auth=False)
        self.assertEqual(r.status, 200)
        self.assertIn(b'type="password"', body)
        self.assertIn("form-action 'self'", r.getheader("Content-Security-Policy"))
        # Otherwise browsers send "Origin: null" with the form, and the POST is refused.
        self.assertEqual(r.getheader("Referrer-Policy"), "same-origin")
        r, _ = w.request("GET", "/api/state", auth=False)
        self.assertEqual(r.status, 401)
        r, body = w.request("POST", "/login", form={"password": "wrong one"}, auth=False)
        self.assertEqual(r.status, 401)
        self.assertIsNone(r.getheader("Set-Cookie"))
        self.assertIn(b"Wrong password", body)
        r, _ = w.request("POST", "/login", form={"password": PASSWORD}, auth=False)
        self.assertEqual(r.status, 303)
        self.assertEqual(r.getheader("Location"), w.base)
        cookie = r.getheader("Set-Cookie")
        self.assertIn(f"; Path={w.base};", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        r, body = w.request("GET", "/", auth=False, headers={"Cookie": cookie.split(";")[0]})
        self.assertEqual(r.status, 200)
        self.assertIsNone(r.getheader("Set-Cookie"))  # a fresh sign-in isn't renewed yet
        nonce = re.search(r"'nonce-([^']+)'", r.getheader("Content-Security-Policy")).group(1)
        self.assertIn(f'<script nonce="{nonce}">'.encode(), body)
        # A tampered cookie doesn't work.
        r, _ = w.request("GET", "/api/state", auth=False,
                         headers={"Cookie": f"{w.cookie_name}={w.session[:-2]}xx"})
        self.assertEqual(r.status, 401)
        # Only a hash of the password is stored.
        with open(f"{self.home}/web.json") as f:
            saved = f.read()
        self.assertNotIn(PASSWORD, saved)
        self.assertIn(json.loads(saved)["password"]["scheme"], ("scrypt", "pbkdf2-sha256"))

    def test_the_page_is_under_a_path_of_its_own(self):
        # So its cookie goes to it alone, not to every other server on the same host name.
        w = self.start()
        key = w.base.strip("/")
        self.assertRegex(w.base, r"^/[\w-]{22}/$")
        self.assertEqual(w.url, f"http://127.0.0.1:{w.port}{w.base}")
        # Outside it, nothing gives the path away without the password: / has the sign-in form, which signs in at
        # /login; a browser that has been to the page goes on there by itself.
        r, body = w.request("GET", "/", auth=False, root=True)
        self.assertEqual(r.status, 200)
        self.assertIn(b'<form method="post" action="/login">', body)
        self.assertIn(b'var here = ""', body)
        nonce = re.search(r"'nonce-([^']+)'", r.getheader("Content-Security-Policy")).group(1)
        self.assertIn(f'<script nonce="{nonce}">'.encode(), body)
        for method, path, form in (("GET", "/", None), ("GET", "/login", None), ("GET", "/elsewhere/", None),
                                   ("GET", "/api/state", None), ("POST", "/api/send", None),
                                   ("POST", "/login", {"password": "wrong one"})):
            r, body = w.request(method, path, form=form, root=True)  # with the cookie, which isn't for there
            self.assertNotIn(key, body.decode() + str(r.getheaders()), path)
        r, _ = w.request("GET", "/api/state", root=True)
        self.assertEqual(r.status, 401)  # a page from before this signs in again
        r, body = w.request("GET", "/elsewhere/", root=True)
        self.assertEqual(r.status, 404)
        self.assertIn(b'type="password"', body)  # and it forgets where the page was, if it was there
        # Signing in at / goes to the page, with a cookie for it alone.
        r, _ = w.request("POST", "/login", form={"password": PASSWORD}, auth=False, root=True)
        self.assertEqual((r.status, r.getheader("Location")), (303, w.base))
        self.assertIn(f"; Path={w.base};", r.getheader("Set-Cookie"))
        # Under it, the sign-in form signs in there and tells the browser where the page is.
        r, body = w.request("GET", "/", auth=False)
        self.assertIn(f'<form method="post" action="{w.base}login">'.encode(), body)
        self.assertIn(f'var here = "{w.base}"'.encode(), body)
        r, _ = w.request("GET", w.base[:-1] + "?x=1", root=True)
        self.assertEqual((r.status, r.getheader("Location")), (308, w.base + "?x=1"))
        # The cookies of before go, for every server on the host, and so do their sessions.
        old = WebAuth(Path(self.home, "web.json")).new_session()
        both = {"Cookie": f"{w.cookie_name}={w.session}; crosstalk_{w.port}={old}"}
        r, _ = w.request("GET", "/api/state", headers=both)
        self.assertEqual(r.status, 200)
        self.assertEqual(r.msg.get_all("Set-Cookie"),
                         [f"crosstalk_{w.port}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"])
        self.assertEqual(w.status_with(old), 401)
        # The address stays the same from one start to the next.
        w.close()
        again = self.start()
        self.assertEqual(again.base, w.base)

    def test_sessions_run_out_and_renew(self):
        w = self.start()
        path = Path(self.home, "web.json")
        auth = WebAuth(path)
        # A session that ran out is refused while it's still in web.json. Only a write prunes
        # it, and on a quiet server that can take weeks.
        ran_out = auth.new_session(seconds=60)
        run_out(path, ran_out)
        self.assertEqual(w.status_with(ran_out), 401)
        r, body = w.request("GET", "/", auth=False, headers={"Cookie": f"{w.cookie_name}={ran_out}"})
        self.assertIn(b'type="password"', body)
        self.assertIsNone(r.getheader("Set-Cookie"))  # opening the page doesn't renew it
        self.assertIn(web._token_key(ran_out), json.loads(path.read_text())["sessions"])
        # Opening the page late in a sign-in's life renews the same session.
        late = auth.new_session(seconds=60)
        self.assertLess(auth.session_expiry(late), time.time() + 120)
        r, _ = w.request("GET", "/", auth=False, headers={"Cookie": f"{w.cookie_name}={late}"})
        self.assertEqual(r.status, 200)
        cookie = r.getheader("Set-Cookie")
        self.assertTrue(cookie.startswith(f"{w.cookie_name}={late};"), cookie)
        max_age = int(re.search(r"Max-Age=(\d+)", cookie).group(1))
        self.assertAlmostEqual(max_age, SESSION_SECONDS, delta=60)
        self.assertGreater(auth.session_expiry(late), time.time() + SESSION_SECONDS - 60)
        r, _ = w.request("GET", "/api/state", auth=False, headers={"Cookie": f"{w.cookie_name}={late}"})
        self.assertEqual(r.status, 200)

    def test_too_many_wrong_passwords(self):
        w = self.start()
        for _ in range(5):
            self.assertIsNone(w.login("not it at all"))
        r, body = w.request("POST", "/login", form={"password": PASSWORD}, auth=False)
        self.assertEqual(r.status, 429)
        self.assertGreater(int(r.getheader("Retry-After")), 0)
        self.assertIn(b"Too many wrong passwords", body)
        # Signed-in browsers carry on.
        self.assertEqual(w.json("GET", "/api/state")[0], 200)

    def test_changing_the_password_signs_everyone_out(self):
        w = self.start()
        self.assertEqual(w.json("GET", "/api/state")[0], 200)
        conn, resp = w.events()
        try:
            w.next_event(resp, "hello")
            r = set_password(self.home, "a new password")
            self.assertEqual(r.returncode, 0, r.stderr)
            w.stream_ends(resp)  # an open event stream ends too
        finally:
            conn.close()
        self.assertEqual(w.json("GET", "/api/state")[0], 401)
        self.assertIsNone(w.login(PASSWORD))
        self.assertIsNotNone(w.login("a new password"))

    def test_sign_out(self):
        w = self.start()
        other = w.login(PASSWORD)
        conn, resp = w.events()
        try:
            w.next_event(resp, "hello")
            r, _ = w.request("POST", "/api/logout", {})
            self.assertEqual(r.status, 200)
            self.assertIn("Max-Age=0", r.getheader("Set-Cookie"))
            w.stream_ends(resp)  # the open event stream ends too
        finally:
            conn.close()
        # The cookie stops working, even where a copy of it was kept.
        self.assertEqual(w.json("GET", "/api/state")[0], 401)
        r, body = w.request("GET", "/")
        self.assertIn(b'type="password"', body)
        # Other browsers stay signed in.
        self.assertEqual(w.status_with(other), 200)

    def test_signing_in_again_ends_the_old_session(self):
        # A browser can show the sign-in form while it still has a cookie, say in a second
        # tab. Signing in there replaces that cookie's session, so nothing is left behind.
        w = self.start()
        first = w.session
        w.session = w.login(PASSWORD, headers={"Cookie": f"{w.cookie_name}={first}"})
        self.assertNotIn(first, (None, w.session))
        self.assertEqual(w.status_with(first), 401)
        self.assertEqual(len(json.loads(Path(self.home, "web.json").read_text())["sessions"]), 1)
        r, _ = w.request("POST", "/api/logout", {})
        self.assertEqual(r.status, 200)
        self.assertEqual([w.status_with(s) for s in (first, w.session)], [401, 401])

    def test_sign_out_everywhere(self):
        w = self.start()
        sessions = [w.session, w.login(PASSWORD)]
        status, out = w.json("POST", "/api/logout", {"everywhere": True})
        self.assertEqual((status, out["everywhere"]), (200, True))
        self.assertEqual([w.status_with(s) for s in sessions], [401, 401])
        # The password stays the same.
        self.assertIsNotNone(w.login(PASSWORD))

    def test_sign_out_all_command(self):
        w = self.start()
        sessions = [w.session, w.login(PASSWORD)]
        conn, resp = w.events()
        try:
            w.next_event(resp, "hello")
            r = self.cli("web", "--sign-out-all")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("signed out every browser (2 sign-ins)", r.stdout)
            w.stream_ends(resp)  # the running server notices, and the open event stream ends
        finally:
            conn.close()
        self.assertEqual([w.status_with(s) for s in sessions], [401, 401])
        self.assertEqual(w.status_with(w.login(PASSWORD)), 200)
        r = self.cli("web", "--sign-out-all")
        self.assertIn("1 sign-in)", r.stdout)
        r = self.cli("web", "--sign-out-all")
        self.assertIn("no browser was signed in", r.stdout)

    def test_signing_in_and_out_when_web_json_cant_be_saved(self):
        w = self.start()
        # A folder where the lock file goes stands in for a full disk or a read-only store.
        lock = Path(self.home, ".web.lock")
        lock.unlink()
        lock.mkdir()
        for _ in range(web.LOGIN_ATTEMPTS):
            r, body = w.request("POST", "/login", form={"password": PASSWORD}, auth=False)
            self.assertEqual(r.status, 503)
            self.assertIsNone(r.getheader("Set-Cookie"))
            self.assertIn(b"Couldn&#x27;t save the sign-in", body)
        for everywhere in (False, True):
            r, data = w.request("POST", "/api/logout", {"everywhere": everywhere})
            self.assertEqual(r.status, 503)
            self.assertIn("web.json couldn't be saved", json.loads(data)["error"])
            self.assertIsNone(r.getheader("Set-Cookie"))  # still signed in, so the cookie stays
        self.assertEqual(w.json("GET", "/api/state")[0], 200)
        # The commands say so too, without a traceback.
        for args, text in ((("--sign-out-all",), None), (("--set-password",), "another password\n")):
            r = self.cli("web", *args, input=text)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("web.json couldn't be saved", r.stderr)
            self.assertNotIn("Traceback", r.stderr)
        self.assertEqual(w.json("GET", "/api/state")[0], 200)
        lock.rmdir()
        # The right password didn't count as a wrong one.
        self.assertIsNotNone(w.login(PASSWORD))

    def test_a_web_json_that_cant_be_read_stops_signing_in_and_out(self):
        w = self.start()
        path = Path(self.home, "web.json")
        good = path.read_text()
        conn, resp = w.events()
        try:
            w.next_event(resp, "hello")
            path.write_text(good + ",")  # as from a hand edit
            w.stream_ends(resp)  # nobody is let in meanwhile
        finally:
            conn.close()
        # Every request without a session says why, instead of 401, which open pages take for a sign-out: they
        # keep trying to reconnect instead of saying "You're signed out".
        for method, route, body in (("GET", "/api/events", None), ("GET", "/api/state", None),
                                    ("POST", "/api/send", {"channel": "proj", "body": "hi"})):
            status, data = w.json(method, route, body)
            self.assertEqual((status, data.get("error")), (503, web.UNREADABLE), route)
        r, body = w.request("GET", "/", auth=False)
        self.assertEqual(r.status, 503)
        self.assertIn(b"web.json can&#x27;t be read", body)
        r, body = w.request("POST", "/login", form={"password": PASSWORD}, auth=False)
        self.assertEqual(r.status, 503)
        self.assertIn(b"web.json can&#x27;t be read", body)
        self.assertIsNone(r.getheader("Set-Cookie"))
        # Signing out says nothing ended, instead of "sign in first", which the page would take for a sign-out.
        r, data = w.request("POST", "/api/logout", {})
        self.assertEqual(r.status, 503)
        self.assertIn("web.json can't be read", json.loads(data)["error"])
        self.assertIsNone(r.getheader("Set-Cookie"))
        # Mended, the session is back, since nothing ended it.
        path.write_text(good)
        self.assertEqual(w.json("GET", "/api/state")[0], 200)

    def test_starting_with_a_web_json_that_cant_be_read(self):
        # Not a first run, so it doesn't ask for a new password, which would replace the file.
        Path(self.home, "web.json").write_text('{"password": ')
        r = subprocess.run([sys.executable, "-m", "crosstalk", "web", "--port", "0", "--host", "127.0.0.1"],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
                           env=clean_env(CROSSTALK_HOME=self.home), cwd=ROOT)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertEqual(r.stderr, f"crosstalk: {web.UNREADABLE}\n")
        self.assertEqual(Path(self.home, "web.json").read_text(), '{"password": ')

    def test_only_hashes_of_sessions_are_stored(self):
        w = self.start()
        saved = Path(self.home, "web.json").read_text()
        self.assertNotIn(w.session, saved)
        data = json.loads(saved)
        self.assertNotIn("secret", data)
        key = base64.urlsafe_b64encode(hashlib.sha256(w.session.encode()).digest()).decode().rstrip("=")
        self.assertEqual(list(data["sessions"]), [key])
        rec = data["sessions"][key]
        self.assertAlmostEqual(rec["expires"] - rec["created"], SESSION_SECONDS, delta=2)

    def test_old_cookies_are_refused(self):
        # Before sessions were stored, a cookie was its expiry, a random part and an HMAC
        # of both, keyed with a secret in web.json.
        self.assertEqual(set_password(self.home, PASSWORD).returncode, 0)
        path = Path(self.home, "web.json")
        data = json.loads(path.read_text())
        data["secret"] = secret = secrets.token_urlsafe(32)
        path.write_text(json.dumps(data))
        body = f"{int(time.time()) + 3600}.{secrets.token_urlsafe(9)}"
        mac = base64.urlsafe_b64encode(hmac.new(secret.encode(), body.encode(), hashlib.sha256).digest())
        old = body + "." + mac.decode().rstrip("=")
        # The key that signed it goes the first time web.json is written: here as the server starts, to keep the
        # page's address.
        w = self.start(sign_in=False)
        self.assertNotIn("secret", json.loads(path.read_text()))
        self.assertEqual(w.status_with(old), 401)
        r, body = w.request("GET", "/", auth=False, headers={"Cookie": f"{w.cookie_name}={old}"})
        self.assertIn(b'type="password"', body)
        self.assertIsNone(r.getheader("Set-Cookie"))
        w.session = w.login(PASSWORD)
        self.assertEqual(w.json("GET", "/api/state")[0], 200)
        self.assertEqual(w.status_with(old), 401)

    def test_other_cookies_dont_get_in_the_way(self):
        # Cookies aren't kept apart by port, so the page gets those of anything else on the same host, which
        # needn't follow the rules.
        w = self.start()
        mine = f"{w.cookie_name}={w.session}"
        for others in ("theme=dark mode", "flag", 'consent={"ads":false}', "a/b=1", "path=/x", "x=\u00e9",
                       f"{w.cookie_name}x=1", f"x{w.cookie_name}=1"):
            for cookie in (f"{others}; {mine}", f"{mine}; {others}", f'{w.cookie_name}="{w.session}"; {others}'):
                r, _ = w.request("GET", "/api/state", auth=False, headers={"Cookie": cookie})
                self.assertEqual(r.status, 200, cookie)
        r, _ = w.request("GET", "/api/state", auth=False, headers={"Cookie": "theme=dark mode"})
        self.assertEqual(r.status, 401)

    def test_needs_a_password(self):
        r = self.cli("web", "--port", "0", input="")  # not a terminal, so it can't ask
        self.assertEqual(r.returncode, 2)
        self.assertIn("--set-password", r.stderr)
        r = set_password(self.home, "short")
        self.assertEqual(r.returncode, 2)
        self.assertIn("at least 8", r.stderr)
        self.assertFalse(Path(self.home, "web.json").exists())

    def test_rejects_other_hosts_and_cross_site_posts(self):
        w = self.start()
        # Names that only start like a loopback address are anyone's to point at 127.0.0.1 (DNS rebinding).
        for host in ("evil.example:80", f"127.evil.example:{w.port}", f"127.0.0.1.nip.io:{w.port}"):
            r, _ = w.request("GET", "/api/state", headers={"Host": host})
            self.assertEqual(r.status, 403, host)
        for host in (f"localhost:{w.port}", f"LocalHost:{w.port}", f"127.0.0.2:{w.port}", f"[::1]:{w.port}"):
            r, _ = w.request("GET", "/api/state", headers={"Host": host})
            self.assertEqual(r.status, 200, host)
        self.assertIsNone(w.login(PASSWORD, headers={"Origin": "http://evil.example"}))
        self.assertIsNone(w.login(PASSWORD, headers={"Sec-Fetch-Site": "cross-site"}))
        self.assertIsNotNone(w.login(PASSWORD, headers={"Origin": f"http://{w.host}:{w.port}"}))
        self.assertIsNotNone(w.login(PASSWORD, headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"}))
        status, _ = w.json("POST", "/api/send", {"channel": "proj", "body": "x"},
                           headers={"Origin": "http://evil.example"})
        self.assertEqual(status, 403)
        status, _ = w.json("POST", "/api/send", {"channel": "proj", "body": "x"},
                           headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(status, 403)
        r, _ = w.request("POST", "/api/send", None, headers={"Content-Type": "text/plain", "Content-Length": "2"})
        self.assertEqual(r.status, 415)
        self.assertEqual(Store(self.home).channel_names(), [])

    def test_send_read_and_state(self):
        self.cli("send", "-c", "proj", "@sam please look", CROSSTALK_ID="bot-aaaa", CROSSTALK_ROLE="agent")
        self.cli("send", "-c", "proj", "agent chatter", CROSSTALK_ID="bot-aaaa", CROSSTALK_ROLE="agent")
        w = self.start()
        status, st = w.json("GET", "/api/state")
        self.assertEqual(status, 200)
        self.assertEqual(st["me"]["id"], w.ident)
        ch = st["channels"][0]
        self.assertEqual((ch["name"], ch["unread"], ch["mentions"]), ("proj", 2, 1))
        status, data = w.json("GET", "/api/messages?channel=proj")
        self.assertEqual([m["for_me"] for m in data["messages"]], [True, False])
        # Replying addresses the original sender.
        status, sent = w.json("POST", "/api/send", {"channel": "proj", "body": "on it", "reply_to": 1})
        self.assertEqual(status, 200, sent)
        self.assertEqual(sent["message"]["to"], ["bot-aaaa"])
        self.assertEqual(sent["message"]["role"], "user")
        self.assertTrue(sent["message"]["mine"])
        status, _ = w.json("POST", "/api/read", {"channel": "proj", "upto": 2})
        self.assertEqual(w.json("GET", "/api/state")[1]["channels"][0]["unread"], 0)
        status, err = w.json("POST", "/api/send", {"channel": "proj", "body": "   "})
        self.assertEqual(status, 400)
        self.assertIn("empty", err["error"])

    def test_events_stream_and_presence(self):
        self.cli("send", "-c", "proj", "before", CROSSTALK_ID="bot-aaaa", CROSSTALK_ROLE="agent")
        w = self.start()
        self.assertFalse(Store(self.home).get_client(w.ident)["online"])
        conn, resp = w.events()
        try:
            hello = w.next_event(resp, "hello")
            self.assertEqual([c["name"] for c in hello["channels"]], ["proj"])
            self.assertTrue(Store(self.home).get_client(w.ident)["online"])
            self.cli("send", "-c", "proj", "--to", "sam", "ping", CROSSTALK_ID="bot-aaaa", CROSSTALK_ROLE="agent")
            m = w.next_event(resp, "msg")
            self.assertEqual((m["body"], m["for_me"]), ("ping", True))
            # Following every channel picks up a channel created after the start.
            self.cli("send", "-c", "other", "new place", CROSSTALK_ID="bot-aaaa", CROSSTALK_ROLE="agent")
            m = w.next_event(resp, "msg")
            self.assertEqual((m["channel"], m["body"]), ("other", "new place"))
        finally:
            conn.close()

    def test_join_and_leave(self):
        w = self.start("proj")
        status, st = w.json("POST", "/api/join", {"channel": "#Side Quest"})
        self.assertEqual(status, 200)
        self.assertEqual([c["name"] for c in st["channels"]], ["proj", "side-quest"])
        status, st = w.json("POST", "/api/leave", {"channel": "proj"})
        self.assertEqual([c["name"] for c in st["channels"]], ["side-quest"])
        self.assertEqual(Store(self.home).get_client(w.ident)["channels"], ["side-quest"])

    def test_add_and_remove_agents(self):
        self.cli("join", "other", CROSSTALK_ID="bot-aaaa", CROSSTALK_NAME="bot", CROSSTALK_ROLE="agent")
        w = self.start("proj")
        conn, resp = w.events()
        try:
            w.next_event(resp, "hello")
            status, st = w.json("POST", "/api/add", {"channel": "proj", "agent": "bot"})
            self.assertEqual(status, 200, st)
            self.assertEqual((st["agent"], st["changed"]), ("bot-aaaa", True))
            self.assertEqual(st["channels"][0]["online"], ["bot-aaaa"])
            bot = next(c for c in st["clients"] if c["id"] == "bot-aaaa")
            self.assertEqual(bot["channels"], ["other", "proj"])
            m = w.next_event(resp, "msg")
            self.assertEqual((m["type"], m["from"], m["body"]), ("add", w.ident, "bot-aaaa"))
            status, st = w.json("POST", "/api/add", {"channel": "proj", "agent": "bot-aaaa"})
            self.assertFalse(st["changed"])
            status, st = w.json("POST", "/api/remove", {"channel": "proj", "agent": "bot-aaaa"})
            self.assertEqual((status, st["changed"], st["channels"][0]["online"]), (200, True, []))
            self.assertEqual(Store(self.home).get_client("bot-aaaa")["channels"], ["other"])
        finally:
            conn.close()
        status, err = w.json("POST", "/api/add", {"channel": "proj", "agent": w.ident})
        self.assertEqual(status, 400)
        self.assertIn("isn't an agent", err["error"])
        status, err = w.json("POST", "/api/add", {"channel": "proj", "agent": "ghost"})
        self.assertIn("no agent called ghost", err["error"])

    def test_roles(self):
        self.cli("join", "proj", CROSSTALK_ID="bot-aaaa", CROSSTALK_NAME="bot", CROSSTALK_ROLE="agent")
        w = self.start("proj")
        conn, resp = w.events()
        try:
            w.next_event(resp, "hello")
            status, st = w.json("POST", "/api/role", {"channel": "proj", "agent": "bot", "role": "Reviewer",
                                                      "brief": "Review the PRs."})
            self.assertEqual(status, 200, st)
            self.assertEqual((st["agent"], st["changed"]), ("bot", True))
            self.assertEqual(st["channels"][0]["roles"], [{"agent": "bot", "name": "reviewer", "brief": "Review the PRs."}])
            m = w.next_event(resp, "msg")
            self.assertEqual((m["type"], m["from"], m["body"], m["role_name"], m["brief"]),
                             ("role", w.ident, "bot", "reviewer", "Review the PRs."))
            status, st = w.json("POST", "/api/role", {"channel": "proj", "agent": "bot", "role": "reviewer",
                                                      "brief": "Review the PRs."})
            self.assertFalse(st["changed"])
            status, err = w.json("POST", "/api/role", {"channel": "proj", "agent": "bot-aaaa", "role": ""})
            self.assertEqual((status, err["error"]), (400, "bot-aaaa's role in #proj is given to bot; clear that one"))
            for bad in ({"role": None}, {"role": 5}, {"role": "lead", "brief": ["x"]}):
                status, err = w.json("POST", "/api/role", dict({"channel": "proj", "agent": "bot"}, **bad))
                self.assertEqual(status, 400, bad)
                self.assertRegex(err["error"], "must be text")
            # An empty role takes it away.
            status, st = w.json("POST", "/api/role", {"channel": "proj", "agent": "bot", "role": " "})
            self.assertEqual((status, st["changed"], st["channels"][0]["roles"]), (200, True, []))
            m = w.next_event(resp, "msg")
            self.assertEqual((m["type"], m.get("role_name")), ("role", None))
        finally:
            conn.close()
        status, err = w.json("POST", "/api/role", {"channel": "proj", "agent": w.ident, "role": "boss"})
        self.assertEqual(status, 400)
        self.assertIn("isn't an agent", err["error"])
        status, err = w.json("POST", "/api/role", {"channel": "proj", "agent": "bot", "role": "all"})
        self.assertIn("addresses everyone", err["error"])

    def test_search(self):
        store = Store(self.home)
        bot = {"id": "bot-aaaa", "name": "bot", "role": "agent"}
        store.post("proj", bot, "the deploy failed on the health check")
        store.post("proj", bot, "unrelated")
        store.post("proj", bot, "x" * 300 + " needle " + "y" * 300)
        store.post("other", bot, "Deploy again")
        w = self.start()
        w.json("POST", "/api/topic", {"channel": "proj", "topic": "deploy day"})
        status, data = w.json("GET", "/api/search?q=DEPLOY")
        self.assertEqual(status, 200)
        # Newest first, topics left out, and the text comes as a snippet.
        self.assertEqual([(r["channel"], r["id"]) for r in data["results"]], [("other", 1), ("proj", 1)])
        self.assertNotIn("body", data["results"][0])
        self.assertEqual(data["results"][1]["snippet"], "the deploy failed on the health check")
        hit = w.json("GET", "/api/search?q=needle")[1]["results"][0]
        self.assertTrue(hit["snippet"].startswith("…") and hit["snippet"].endswith("…"), hit["snippet"])
        self.assertIn("needle", hit["snippet"])
        self.assertLess(len(hit["snippet"]), 300)
        self.assertEqual(len(w.json("GET", "/api/search?q=deploy&channel=proj")[1]["results"]), 1)
        self.assertEqual(len(w.json("GET", "/api/search?q=bot-aa")[1]["results"]), 4)
        self.assertEqual(w.json("GET", "/api/search?q=d")[1]["results"], [])

    def test_topic(self):
        w = self.start("proj")
        status, st = w.json("POST", "/api/topic", {"channel": "proj", "topic": "  ship \n it  "})
        self.assertEqual(status, 200, st)
        self.assertEqual(st["channels"][0]["topic"], "ship it")
        last = Store(self.home).history("proj", 1)[0]
        self.assertEqual((last["type"], last["body"], last["from"]), ("topic", "ship it", w.ident))
        status, err = w.json("POST", "/api/topic", {"channel": "proj", "topic": "x" * 301})
        self.assertEqual(status, 400)
        self.assertIn("under 300", err["error"])
        status, st = w.json("POST", "/api/topic", {"channel": "proj", "topic": ""})
        self.assertEqual(st["channels"][0]["topic"], "")

    def test_paused_channel_and_resume(self):
        store = Store(self.home)
        for i in range(31):
            store.post("proj", {"id": "bot-aaaa", "name": "bot", "role": "agent"}, f"round {i}")
        w = self.start("proj")
        self.assertTrue(w.json("GET", "/api/state")[1]["channels"][0]["paused"])
        status, st = w.json("POST", "/api/resume", {"channel": "proj"})
        self.assertEqual(status, 200, st)
        self.assertFalse(st["channels"][0]["paused"])
        last = store.history("proj", 1)[0]
        self.assertEqual((last["type"], last["from"]), ("resume", w.ident))

    def test_people_include_recently_seen_agents(self):
        store = Store(self.home)
        store.ensure_channel("proj")
        now = time.time()
        for cid, chans, ago in [("old-bbbb", ["proj"], 3600), ("gone-cccc", ["elsewhere"], 3600),
                                ("ancient-dddd", ["proj"], 10 * 86400)]:
            store.save_client({"id": cid, "name": cid[:-5], "role": "agent", "agent": "claude", "via": "mcp",
                               "channels": chans, "wake": "none", "last_seen": now - ago, "connected": False})
        w = self.start("proj")
        clients = {c["id"]: c for c in w.json("GET", "/api/state")[1]["clients"]}
        # Offline agents seen lately in a channel the page follows are listed, with when.
        self.assertEqual(set(clients), {w.ident, "old-bbbb"})
        self.assertFalse(clients["old-bbbb"]["online"])
        self.assertAlmostEqual(clients["old-bbbb"]["last_seen"], now - 3600, delta=5)
        self.assertTrue(clients[w.ident]["me"])

    def upload(self, w, name, data, headers=None):
        h = {"Content-Type": "application/octet-stream", **(headers or {})}
        conn = http.client.HTTPConnection(w.host, w.port, timeout=10)
        conn.request("POST", w.base + "api/upload?" + urlencode({"name": name}), body=data,
                     headers={"Host": f"{w.host}:{w.port}", "Cookie": f"{w.cookie_name}={w.session}", **h})
        r = conn.getresponse()
        out = json.loads(r.read() or b"{}")
        conn.close()
        return r.status, out

    def test_attachments(self):
        w = self.start("proj")
        status, up = self.upload(w, "shot.png", png_bytes(30, 20))
        self.assertEqual(status, 200, up)
        self.assertEqual((up["name"], up["type"], up["kind"], up["width"], up["height"]),
                         ("shot.png", "image/png", "image", 30, 20))
        status, log = self.upload(w, "../../build.log", b"line one\n")
        self.assertEqual(log["name"], "build.log")
        status, other = self.upload(w, "tool.exe", b"MZ\x00")
        # The text is optional when files come along.
        status, sent = w.json("POST", "/api/send", {"channel": "proj", "files": [up["upload"], log["upload"],
                                                                                 other["upload"]]})
        self.assertEqual(status, 200, sent)
        files = sent["message"]["attachments"]
        self.assertEqual([(a["name"], a["kind"]) for a in files],
                         [("shot.png", "image"), ("build.log", "text"), ("tool.exe", "file")])
        self.assertEqual(Path(files[0]["path"]).read_bytes(), png_bytes(30, 20))
        self.assertEqual(list(Path(self.home, "uploads").iterdir()), [])
        # An upload goes with one message only.
        status, err = w.json("POST", "/api/send", {"channel": "proj", "body": "again", "files": [up["upload"]]})
        self.assertEqual(status, 400)
        self.assertIn("attach it again", err["error"])

        r, data = w.request("GET", files[0]["url"], root=True)
        self.assertEqual((r.status, data), (200, png_bytes(30, 20)))
        self.assertEqual(r.getheader("Content-Type"), "image/png")
        self.assertTrue(r.getheader("Content-Disposition").startswith("inline"))
        self.assertIn("sandbox", r.getheader("Content-Security-Policy"))
        self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff")
        r, data = w.request("GET", files[1]["url"] + "?name=build.log", root=True)
        self.assertEqual((r.getheader("Content-Type"), data), ("text/plain; charset=utf-8", b"line one\n"))
        self.assertIn("filename*=UTF-8''build.log", r.getheader("Content-Disposition"))
        r, _ = w.request("GET", files[2]["url"], root=True)
        self.assertTrue(r.getheader("Content-Disposition").startswith("attachment"))
        r, _ = w.request("GET", files[0]["url"] + "?download=1", root=True)
        self.assertTrue(r.getheader("Content-Disposition").startswith("attachment"))
        for bad in ("/api/files/proj/..%2Fmeta.json", "/api/files/proj/log.jsonl", "/api/files/..%2Fproj/x",
                    "/api/files/proj/" + files[0]["file"] + "/x"):
            self.assertEqual(w.request("GET", bad)[0].status, 404, bad)
        self.assertEqual(w.request("GET", files[0]["url"], auth=False, root=True)[0].status, 401)

        # History, search and the agents' view all carry the files.
        msgs = w.json("GET", "/api/messages?channel=proj")[1]["messages"]
        self.assertEqual(msgs[0]["attachments"][0]["url"], files[0]["url"])
        hits = w.json("GET", "/api/search?q=build.lo")[1]["results"]
        self.assertEqual([h["id"] for h in hits], [sent["message"]["id"]])
        self.assertEqual(w.json("GET", "/api/state")[1]["limits"], {"file": 25 * 1024 * 1024, "files": 10})

    def test_upload_limits_and_discarding(self):
        w = self.start("proj")
        r, _ = w.request("POST", "/api/upload?name=a.txt", headers={"Origin": "http://evil.example",
                                                                     "Content-Type": "text/plain"})
        self.assertEqual(r.status, 403)
        status, err = self.upload(w, "big.bin", b"x", headers={"Content-Length": str(26 * 1024 * 1024)})
        self.assertEqual(status, 413)
        self.assertIn("limit is 25 MB", err["error"])
        status, up = self.upload(w, "a.txt", b"hi")
        self.assertEqual(len(list(Path(self.home, "uploads").iterdir())), 1)
        w.json("POST", "/api/discard", {"uploads": [up["upload"]]})
        self.assertEqual(list(Path(self.home, "uploads").iterdir()), [])
        status, err = w.json("POST", "/api/send", {"channel": "proj", "files": [up["upload"]]})
        self.assertEqual(status, 400)
        status, err = w.json("POST", "/api/send", {"channel": "proj", "files": "nope"})
        self.assertIn("list of uploads", err["error"])

    def test_listens_on_every_interface_by_default(self):
        w = WebServer(self.home, local=False)
        self.addCleanup(w.close)
        self.assertEqual(w.host, "localhost")
        r, body = w.request("GET", "/", auth=False, headers={"Host": f"127.0.0.1:{w.port}"})
        self.assertEqual(r.status, 200)
        # Other devices use the machine's address or name, so other host names are let in.
        r, _ = w.request("GET", "/api/state", headers={"Host": f"phone.lan:{w.port}"})
        self.assertEqual(r.status, 200)
        out = ""
        while "keeps it to this device" not in out:
            out += w.lines.get(timeout=5)
        self.assertIn("anyone on the network who has the password", out)
        self.assertIn("the traffic isn't encrypted, the password included. --tls-cert serves it over HTTPS", out)

    def test_starting_doesnt_look_up_host_names(self):
        # Where the machine's name doesn't resolve, as on GitHub's macOS runners, looking up the name of the
        # address the server listens on takes 35 seconds or more.
        def lookup(*args):
            raise AssertionError("looked up a host name")
        with mock.patch("socket.getfqdn", lookup), mock.patch("socket.gethostbyaddr", lookup):
            httpd = web._Server(("127.0.0.1", 0), BaseHTTPRequestHandler)
        httpd.server_close()
        self.assertEqual(httpd.server_name, "127.0.0.1")

    def test_stopping_marks_the_page_offline(self):
        w = self.start()
        conn, resp = w.events()
        w.next_event(resp, "hello")
        w.close()
        conn.close()
        self.assertEqual(w.proc.returncode, 0)  # it stopped by itself, rather than being killed
        rec = Store(self.home).get_client(w.ident)
        self.assertFalse(rec["connected"])
        self.assertEqual(rec["via"], "web")


class WebAuthTests(TempHome):
    def setUp(self):
        super().setUp()
        self.store = Store(self.home)
        web.set_password(self.store, PASSWORD)
        self.path = web.web_file(self.store)
        self.auth = WebAuth(self.path)

    def saved(self):
        return json.loads(self.path.read_text())

    def test_a_sign_in_racing_a_new_password_leaves_no_session(self):
        check = web.check_password

        def slow_check(password, rec):
            ok = check(password, rec)
            web.set_password(self.store, "a new password")  # while the old one was being checked
            return ok

        with mock.patch.object(web, "check_password", slow_check):
            self.assertEqual(self.auth.login("192.0.2.1", PASSWORD), (None, 0))
        self.assertEqual(self.saved()["sessions"], {})
        self.assertIsNotNone(self.auth.login("192.0.2.1", "a new password")[0])
        self.assertEqual(len(self.saved()["sessions"]), 1)

    def test_writers_in_parallel_keep_every_session(self):
        # Each WebAuth stands for a process of its own, like a server and the CLI. Every
        # write reads the file afresh under the lock, so none undoes another.
        tokens, lock = [], threading.Lock()

        def sign_ins():
            auth = WebAuth(self.path)
            auth.session_expiry("warm")  # it has read the file once, as a running server has
            made = [auth.new_session() for _ in range(5)]
            with lock:
                tokens.extend(made)
        threads = [threading.Thread(target=sign_ins) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        self.assertEqual(len(tokens), 40)
        self.assertEqual(set(self.saved()["sessions"]), {web._token_key(t) for t in tokens})
        self.assertTrue(all(self.auth.session_expiry(t) > 0 for t in tokens))

    def test_expired_sessions_go_and_the_number_is_capped(self):
        now = int(time.time())
        data = self.saved()
        data["sessions"] = {"ran-out": {"created": now - 100, "expires": now - 1}}
        data["sessions"].update({f"s{i}": {"created": now, "expires": now + 1000 + i} for i in range(MAX_SESSIONS)})
        data["kept"] = "unknown keys stay"
        self.path.write_text(json.dumps(data))
        token = self.auth.new_session()
        data = self.saved()
        self.assertEqual(len(data["sessions"]), MAX_SESSIONS)
        self.assertNotIn("ran-out", data["sessions"])
        self.assertNotIn("s0", data["sessions"])  # the one that runs out soonest made room
        self.assertIn("s1", data["sessions"])
        self.assertEqual(data["kept"], "unknown keys stay")
        self.assertGreater(self.auth.session_expiry(token), now + SESSION_SECONDS - 60)

    def test_a_session_that_ran_out_is_refused_before_it_is_pruned(self):
        # Only a write prunes sessions that ran out, so until then each check looks at when
        # the session ends.
        token = self.auth.new_session(seconds=60)
        run_out(self.path, token)
        self.assertEqual(self.auth.session_expiry(token), 0)
        self.assertIn(web._token_key(token), self.saved()["sessions"])
        self.assertEqual(self.auth.renew(token), 0)  # it isn't brought back either
        self.assertNotIn(web._token_key(token), self.saved()["sessions"])

    def test_renewing_and_ending_sessions(self):
        token = self.auth.new_session(seconds=60)
        self.assertGreater(self.auth.renew(token), time.time() + SESSION_SECONDS - 60)
        self.assertTrue(self.auth.end_session(token))
        self.assertEqual(self.auth.session_expiry(token), 0)
        self.assertEqual(self.auth.renew(token), 0)  # an ended session isn't brought back
        self.assertNotIn(web._token_key(token), self.saved()["sessions"])
        self.assertFalse(self.auth.end_session(token))
        self.assertEqual(self.auth.session_expiry("1767225600.abc.def"), 0)  # the old cookie format
        self.assertEqual(self.auth.session_expiry(""), 0)

    def test_signing_in_replaces_the_session_of_the_cookie_it_came_with(self):
        old, other = self.auth.new_session(), self.auth.new_session()
        token, wait = self.auth.login("192.0.2.1", PASSWORD, old)
        self.assertEqual(wait, 0)
        self.assertEqual(set(self.saved()["sessions"]), {web._token_key(t) for t in (other, token)})
        self.assertEqual(self.auth.session_expiry(old), 0)
        # A wrong password ends nothing.
        self.assertEqual(self.auth.login("192.0.2.1", "wrong password", other), (None, 0))
        self.assertGreater(self.auth.session_expiry(other), 0)

    def test_only_sessions_made_over_https_count_there(self):
        plain = self.auth.new_session()
        secure, _ = self.auth.login("192.0.2.1", PASSWORD, secure=True)
        self.assertGreater(self.auth.session_expiry(plain), 0)
        self.assertEqual(self.auth.session_expiry(plain, secure=True), 0)
        self.assertEqual(self.auth.session(plain, secure=True), (0, False))
        self.assertGreater(self.auth.session_expiry(secure), 0)
        self.assertGreater(self.auth.session_expiry(secure, secure=True), 0)
        self.auth.renew(secure)  # stays one made over HTTPS
        self.assertGreater(self.auth.session_expiry(secure, secure=True), 0)
        self.assertIs(self.saved()["sessions"][web._token_key(secure)]["secure"], True)
        self.assertNotIn("secure", self.saved()["sessions"][web._token_key(plain)])

    def test_a_web_json_that_cant_be_read_is_left_alone(self):
        tokens = [self.auth.new_session(), self.auth.new_session()]
        good = self.path.read_text()
        broken = good + ","  # as from a hand edit; a size of its own, so cached copies are read again
        self.path.write_text(broken)
        for change in (self.auth.end_all_sessions, lambda: self.auth.end_session(tokens[0]),
                       lambda: self.auth.renew(tokens[0]), self.auth.new_session):
            with self.assertRaisesRegex(web.CrosstalkError, "web.json can't be read"):
                change()
        self.assertEqual(self.auth.session(tokens[0]), (0, True))  # meanwhile nobody is let in
        r = self.cli("web", "--sign-out-all")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("web.json can't be read; fix it or run crosstalk web --set-password", r.stderr)
        self.assertEqual(self.path.read_text(), broken)
        # Mended by hand, it has the same sessions as before.
        self.path.write_text(good)
        self.assertTrue(all(self.auth.session_expiry(t) > 0 for t in tokens))
        # Whether a session is there and whether the file can be read come from one reading, so a mend that lands
        # between the two can't make the server answer "sign in first", which open pages take for a sign-out.
        self.path.write_text(broken)
        read = web.read_json

        def read_then_mend(path, default):
            data = read(path, default)
            self.path.write_text(good)
            return data
        with mock.patch.object(web, "read_json", read_then_mend):
            self.assertEqual(self.auth.session(tokens[0]), (0, True))
        self.assertGreater(self.auth.session(tokens[0])[0], 0)
        # Broken while a right password is checked, the sign-in fails without counting as a wrong one.
        check = web.check_password

        def check_then_break(password, rec):
            ok = check(password, rec)
            self.path.write_text(broken)
            return ok

        for _ in range(web.LOGIN_ATTEMPTS):
            self.path.write_text(good)
            with mock.patch.object(web, "check_password", check_then_break):
                with self.assertRaisesRegex(web.CrosstalkError, "web.json can't be read"):
                    self.auth.login("192.0.2.1", PASSWORD)
        self.path.write_text(good)
        self.assertIsNotNone(self.auth.login("192.0.2.1", PASSWORD)[0])
        # A new password replaces a file that can't be read, so it still gets you out.
        self.path.write_text(broken)
        web.set_password(self.store, "a new password")
        self.assertEqual(self.saved()["sessions"], {})
        self.assertIsNotNone(self.auth.login("192.0.2.1", "a new password")[0])


def fingerprint(der: bytes) -> str:
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


class HttpsTests(TempHome):
    def setUp(self):
        super().setUp()
        self.certs = self.workdir()
        self.cert, self.key, self.der = tls_files(self.certs)

    def start(self, *args, **kw):
        w = WebServer(self.home, "--tls-cert", self.cert, "--tls-key", self.key, *args, **kw)
        self.addCleanup(w.close)
        return w

    def refused(self, *args, **env) -> str:
        """What `crosstalk web` says when it won't start with these TLS settings."""
        r = self.cli("web", "--port", "0", "--host", "127.0.0.1", *args, **env)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertEqual(r.stdout, "")
        return r.stderr

    def test_the_page_over_https(self):
        w = self.start()
        self.assertTrue(w.url.startswith(f"https://127.0.0.1:{w.port}/"), w.url)
        self.assertEqual(w.lines.get(timeout=5), "  The certificate is for localhost, 127.0.0.1.\n")
        self.assertEqual(w.lines.get(timeout=5), f"  Certificate SHA-256 fingerprint: {fingerprint(self.der)}\n")
        # It's served with the certificate it was given.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection((w.host, w.port), timeout=10) as raw, context.wrap_socket(raw) as conn:
            self.assertEqual(conn.getpeercert(binary_form=True), self.der)
            self.assertIn(conn.version(), ("TLSv1.2", "TLSv1.3"))
        # The session cookie is only ever sent over HTTPS, under a name of its own (see
        # test_sessions_dont_carry_over_from_plain_http).
        r, _ = w.request("POST", "/login", form={"password": PASSWORD}, auth=False)
        self.assertEqual(r.status, 303)
        self.assertRegex(r.getheader("Set-Cookie"), rf"^__Secure-crosstalk_session_{w.port}=[\w-]+; Path={w.base}; "
                                                    r"Max-Age=\d+; HttpOnly; SameSite=Strict; Secure$")
        r, body = w.request("GET", "/")
        self.assertEqual(r.status, 200)
        self.assertIsNone(r.getheader("Set-Cookie"))  # nothing to renew yet
        # Everything else works as over HTTP, the event stream and same-origin checks included.
        conn, resp = w.events()
        try:
            w.next_event(resp, "hello")
            origin = {"Origin": f"https://{w.host}:{w.port}"}
            r, _ = w.request("POST", "/api/send", {"channel": "proj", "body": "over https"}, headers=origin)
            self.assertEqual(r.status, 200)
            self.assertEqual(w.next_event(resp, "msg")["body"], "over https")
        finally:
            conn.close()
        r, _ = w.request("POST", "/api/send", {"channel": "proj", "body": "x"},
                         headers={"Origin": f"https://elsewhere.example:{w.port}"})
        self.assertEqual(r.status, 403)

    def test_one_file_with_the_certificate_and_its_key(self):
        both = Path(self.certs, "both.pem")
        both.write_text(Path(self.cert).read_text() + Path(self.key).read_text())
        w = WebServer(self.home, "--tls-cert", str(both))
        self.addCleanup(w.close)
        self.assertTrue(w.https)
        self.assertEqual(w.json("GET", "/api/state")[0], 200)

    def test_plain_http_is_sent_to_https(self):
        w = self.start()
        conn = http.client.HTTPConnection(w.host, w.port, timeout=10)
        conn.request("GET", "/api/state?x=1", headers={"Host": f"127.0.0.1:{w.port}"})
        r = conn.getresponse()
        r.read()
        conn.close()
        self.assertEqual(r.status, 307)  # not 301, which a browser would remember if HTTPS is turned off again
        self.assertEqual(r.getheader("Location"), f"https://127.0.0.1:{w.port}/api/state?x=1")
        self.assertEqual(r.getheader("Cache-Control"), "no-store")
        # Like any request to a loopback address, one for another host name is refused (DNS rebinding).
        for host in ("evil.example", f"evil.example:{w.port}", f"127.evil.example:{w.port}", "", "127.0.0.1:1\tx"):
            with socket.create_connection((w.host, w.port), timeout=10) as s:
                s.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
                data = b""
                while chunk := s.recv(4096):
                    data += chunk
            self.assertTrue(data.startswith(b"HTTP/1.1 400 Bad Request\r\n"), (host, data))
            self.assertNotIn(b"Location", data)
        # Lines may end in LF alone, as http.server takes them; a path is used only if it's all printable.
        for request, location in ((f"GET /x HTTP/1.1\nHost: 127.0.0.1:{w.port}\n\n", "/x"),
                                  (f"GET /x\n HTTP/1.1\r\nHost: 127.0.0.1:{w.port}\r\n\r\n", "/")):
            with socket.create_connection((w.host, w.port), timeout=5) as s:
                s.sendall(request.encode())
                data = b""
                while chunk := s.recv(4096):
                    data += chunk
            head = data.split(b"\r\n\r\n")[0].decode()
            self.assertIn(f"\r\nLocation: https://127.0.0.1:{w.port}{location}\r\n", head, request)
            self.assertNotIn("\n", head.replace("\r\n", ""))
        self.assertEqual(w.json("GET", "/api/state")[0], 200)  # still serving

    def test_a_client_that_says_nothing_holds_up_nobody(self):
        # Each connection's handshake happens in a thread of its own.
        w = self.start()
        silent = [socket.create_connection((w.host, w.port), timeout=10) for _ in range(3)]
        for s in silent:
            self.addCleanup(s.close)
        started = time.monotonic()
        self.assertEqual(w.json("GET", "/api/state")[0], 200)
        self.assertLess(time.monotonic() - started, 5)

    def test_failed_handshakes_are_quiet(self):
        w = self.start()
        # A browser that turns the certificate down, as one that doesn't know it does.
        context = ssl.create_default_context()
        with socket.create_connection((w.host, w.port), timeout=10) as raw:
            with self.assertRaises(ssl.SSLError):
                context.wrap_socket(raw, server_hostname="localhost")
        # Something that starts like TLS and isn't.
        with socket.create_connection((w.host, w.port), timeout=10) as raw:
            raw.sendall(b"\x16not a handshake\r\n\r\n")
            data = b""
            try:
                while chunk := raw.recv(100):
                    data += chunk
            except ConnectionResetError:
                pass
            # The server hangs up, after a TLS alert record saying why with some versions of OpenSSL.
            self.assertTrue(data == b"" or data.startswith(b"\x15\x03"), data)
        # One that breaks off in the middle of a request, as a browser tab that's closed can.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        raw = socket.create_connection((w.host, w.port), timeout=10)
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh" if os.name == "nt" else "ii", 1, 0))
        conn = context.wrap_socket(raw)
        conn.sendall(f"POST /api/send HTTP/1.1\r\nHost: {w.host}:{w.port}\r\nContent-Type: application/json\r\n"
                     f"Cookie: {w.cookie_name}={w.session}\r\nContent-Length: 1000\r\n\r\n{{".encode())
        time.sleep(0.5)  # the server is reading the rest by now
        conn.close()  # with nothing left to linger for, the connection is reset
        self.assertEqual(w.json("GET", "/api/state")[0], 200)
        w.close()
        self.assertNotIn("Traceback", w.stderr)

    def test_settings_that_cant_be_used(self):
        # Paths are shown with ~ for the home folder, which on Windows is where the temp folder is.
        missing = str(Path(self.certs, "missing.pem"))
        self.assertIn(f"can't read {tilde(missing)}: ", self.refused("--tls-cert", missing))
        self.assertIn(f"can't read {tilde(missing)}: ", self.refused(CROSSTALK_TLS_CERT=missing))
        self.assertEqual(self.refused("--tls-key", self.key),
                         "crosstalk: a key without a certificate: give --tls-cert (or CROSSTALK_TLS_CERT) too\n")
        self.assertEqual(self.refused("--tls-cert", self.cert),
                         f"crosstalk: there's no private key in {tilde(self.cert)}, and no --tls-key was given\n")
        other_cert, other_key, _ = tls_files(self.certs, key=1, cert_name="other.pem", key_name="other-key.pem")
        self.assertEqual(self.refused("--tls-cert", self.cert, "--tls-key", other_key),
                         f"crosstalk: the key in {tilde(other_key)} isn't the certificate's\n")
        self.assertEqual(self.refused("--tls-cert", self.key, "--tls-key", self.key),
                         f"crosstalk: {tilde(self.key)} has no certificate in it (PEM, -----BEGIN CERTIFICATE-----)\n")
        locked = str(Path(self.certs, "locked.pem"))
        Path(locked).write_text("-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIB\n-----END ENCRYPTED PRIVATE KEY-----\n")
        self.assertEqual(self.refused("--tls-cert", self.cert, "--tls-key", locked),
                         f"crosstalk: the key in {tilde(locked)} is protected by a passphrase; crosstalk needs it "
                         "without one\n")
        # A key of another type is never compared with the certificate; it isn't the certificate's either.
        ed25519 = str(Path(self.certs, "ed25519.pem"))
        der = bytes.fromhex("302e020100300506032b657004220420") + bytes(range(32))  # PKCS#8
        Path(ed25519).write_text("-----BEGIN PRIVATE KEY-----\n" + base64.encodebytes(der).decode()
                                 + "-----END PRIVATE KEY-----\n")
        self.assertEqual(self.refused("--tls-cert", self.cert, "--tls-key", ed25519),
                         f"crosstalk: the key in {tilde(ed25519)} isn't the certificate's\n")
        # When OpenSSL can't read one, the message says which.
        lines = Path(self.key).read_text().splitlines(keepends=True)
        cut = str(Path(self.certs, "cut.pem"))
        Path(cut).write_text("".join(lines[:5] + lines[-1:]))
        self.assertIn(f"crosstalk: can't use the key in {tilde(cut)}: ",
                      self.refused("--tls-cert", self.cert, "--tls-key", cut))
        lines = Path(self.cert).read_text().splitlines(keepends=True)
        Path(cut).write_text("".join(lines[:5] + lines[-1:]))
        self.assertIn(f"crosstalk: can't use the certificate in {tilde(cut)}: ",
                      self.refused("--tls-cert", cut, "--tls-key", self.key))

    def test_settings_from_the_environment(self):
        env = {"CROSSTALK_TLS_CERT": self.cert, "CROSSTALK_TLS_KEY": self.key}
        w = WebServer(self.home, env=env)
        self.addCleanup(w.close)
        self.assertTrue(w.https)
        self.assertEqual(w.json("GET", "/api/state")[0], 200)
        w.close()
        # The key from the environment goes with the certificate from there, not with one given on the command
        # line, which can hold its own key.
        other_cert, other_key, other_der = tls_files(self.certs, key=1, cert_name="other.pem",
                                                     key_name="other-key.pem")
        both = Path(self.certs, "both.pem")
        both.write_text(Path(other_cert).read_text() + Path(other_key).read_text())
        w = WebServer(self.home, "--tls-cert", str(both), env=env)
        self.addCleanup(w.close)
        self.assertEqual(w.lines.get(timeout=5), "  The certificate is for localhost, 127.0.0.1.\n")
        self.assertEqual(w.lines.get(timeout=5), f"  Certificate SHA-256 fingerprint: {fingerprint(other_der)}\n")

    def touch(self, *paths):
        """Give files a new time of their own, so the change shows even where file times are coarse."""
        self.touched = getattr(self, "touched", time.time_ns()) + 10 ** 9
        for p in paths:
            os.utime(p, ns=(self.touched, self.touched))

    def test_a_renewed_certificate_is_picked_up(self):
        tls = web.TLS(self.cert, self.key)
        context = tls.current()
        self.assertEqual(tls.fingerprint, fingerprint(self.der))
        now = [time.monotonic()]
        wait = web.TLS_RECHECK_SECONDS

        def after(seconds):
            now[0] += seconds
            return tls.current()

        out, err = io.StringIO(), io.StringIO()
        with mock.patch("crosstalk.web.time.monotonic", lambda: now[0]), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            self.assertIs(after(wait + 1), context)  # nothing changed
            # Renewed with a new key: picked up at the next look, not before.
            _, _, der = tls_files(self.certs, key=1)
            self.touch(self.cert, self.key)
            self.assertIs(after(1), context)
            renewed = after(wait)
            self.assertIsNot(renewed, context)
            self.assertEqual(tls.fingerprint, fingerprint(der))
            self.assertEqual(out.getvalue(), f"crosstalk web: now using the renewed certificate, SHA-256 "
                                             f"{fingerprint(der)}\n")
            self.assertIs(after(wait + 1), renewed)  # and loaded once
            self.assertEqual(out.getvalue().count("now using"), 1)
            # Half written, the new certificate with the old key: the one it has stays, and that's said once...
            tls_files(self.certs, key=0, key_name="ignored.pem")
            Path(self.certs, "ignored.pem").unlink()
            self.touch(self.cert)
            self.assertIs(after(wait + 1), renewed)
            self.assertIs(after(wait + 1), renewed)
            self.assertEqual(err.getvalue(), f"crosstalk web: kept the certificate it had: the key in "
                                             f"{tilde(self.key)} isn't the certificate's\n")
            # ...until the key is written too.
            _, _, der = tls_files(self.certs, key=0)
            self.touch(self.cert, self.key)
            self.assertIsNot(after(wait + 1), renewed)
            self.assertEqual(tls.fingerprint, fingerprint(der))
            # Files that change while they're read are read again at the next look.
            loaded = tls.context
            _, _, der = tls_files(self.certs, key=1)
            self.touch(self.cert, self.key)
            load = tls._load

            def load_while_written():
                result = load()
                self.touch(self.cert)
                return result
            with mock.patch.object(tls, "_load", side_effect=load_while_written):
                self.assertIs(after(wait + 1), loaded)
            self.assertIn("kept the certificate it had: the files changed while they were being read", err.getvalue())
            self.assertIsNot(after(wait + 1), loaded)
            self.assertEqual(tls.fingerprint, fingerprint(der))
            # Files that don't load are tried again, also when nothing about them changes: a key that couldn't be
            # read, say, until chmod (which changes nothing it looks at) let it.
            loaded = tls.context
            _, _, der = tls_files(self.certs, key=0)
            self.touch(self.cert, self.key)
            with mock.patch.object(tls, "_load", side_effect=CrosstalkError("can't read the key")):
                self.assertIs(after(wait + 1), loaded)
            with mock.patch.object(tls, "_load", side_effect=load) as tried:
                self.assertIs(after(1), loaded)  # not before the next look
                tried.assert_not_called()
                self.assertIsNot(after(wait), loaded)
            self.assertEqual(tls.fingerprint, fingerprint(der))

    def serve(self, tls):
        """A bare _Server in this process, over TLS: its address."""
        class Hello(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        httpd = web._Server(("127.0.0.1", 0), Hello)
        httpd.tls, httpd.loopback = tls, True
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        thread.start()

        def stop():
            httpd.shutdown()
            httpd.server_close()
            thread.join(10)
        self.addCleanup(stop)
        return httpd.server_address

    def peer_cert(self, address) -> bytes:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection(address, timeout=10) as raw, context.wrap_socket(raw) as conn:
            return conn.getpeercert(binary_form=True)

    def test_new_connections_get_the_renewed_certificate(self):
        address = self.serve(web.TLS(self.cert, self.key))
        self.assertEqual(self.peer_cert(address), self.der)
        _, _, der = tls_files(self.certs, key=1)
        self.touch(self.cert, self.key)
        with mock.patch.object(web, "TLS_RECHECK_SECONDS", 0), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.peer_cert(address), der)

    def test_a_client_that_says_nothing_is_let_go(self):
        address = self.serve(web.TLS(self.cert, self.key))
        with mock.patch.object(web, "HANDSHAKE_SECONDS", 0.5):
            # One that sends nothing, and one that stops after the first byte of a handshake.
            for start in (b"", b"\x16"):
                with socket.create_connection(address, timeout=5) as s:
                    s.sendall(start)
                    started = time.monotonic()
                    try:
                        self.assertEqual(s.recv(100), b"")  # the server hangs up
                    except ConnectionResetError:
                        pass
                    self.assertLess(time.monotonic() - started, 4, start)

    def test_sessions_dont_carry_over_from_plain_http(self):
        # A sign-in made over plain HTTP could have been read off the network on its way, so it doesn't work over
        # HTTPS, under either cookie name; and the HTTPS cookie has a name of its own, so a browser that has it
        # can still sign in over plain HTTP if the page goes back to that.
        w = WebServer(self.home)
        plain = w.session
        w.close()
        w = self.start()
        for name in (w.cookie_name, w.plain_cookie_name):
            r, _ = w.request("GET", "/api/state", auth=False, headers={"Cookie": f"{name}={plain}"})
            self.assertEqual(r.status, 401, name)
        self.assertEqual(w.json("GET", "/api/state")[0], 200)  # its own sign-in works
        secure = w.session
        # Signing in and out over HTTPS ends the plain HTTP session the browser still has, too, and clears its
        # cookie, so it can't come back if the page goes back to plain HTTP.
        both = {"Cookie": f"{w.plain_cookie_name}={plain}; {w.cookie_name}={secure}"}
        r, _ = w.request("POST", "/login", form={"password": PASSWORD}, auth=False, headers=both)
        self.assertEqual(r.status, 303)
        cookies = r.msg.get_all("Set-Cookie")
        self.assertEqual(len(cookies), 2, cookies)
        self.assertTrue(cookies[0].startswith(f"{w.cookie_name}="))
        self.assertEqual(cookies[1],
                         f"{w.plain_cookie_name}=; Path={w.base}; Max-Age=0; HttpOnly; SameSite=Strict")
        sessions = json.loads(Path(self.home, "web.json").read_text())["sessions"]
        self.assertEqual(set(sessions), {web._token_key(cookies[0].split(";")[0].split("=", 1)[1])})
        w.session = cookies[0].split(";")[0].split("=", 1)[1]
        plain = web.WebAuth(Path(self.home, "web.json")).new_session()  # as if made over HTTP again
        both = {"Cookie": f"{w.plain_cookie_name}={plain}; {w.cookie_name}={w.session}"}
        r, _ = w.request("POST", "/api/logout", {}, auth=False, headers=both)
        self.assertEqual(r.status, 200)
        self.assertEqual(r.msg.get_all("Set-Cookie")[1], f"{w.plain_cookie_name}=; Path={w.base}; Max-Age=0; "
                                                         "HttpOnly; SameSite=Strict")
        self.assertEqual(json.loads(Path(self.home, "web.json").read_text())["sessions"], {})
        secure = web.WebAuth(Path(self.home, "web.json")).new_session(secure=True)
        w.close()
        w = WebServer(self.home)
        self.addCleanup(w.close)
        self.assertEqual(w.json("GET", "/api/state")[0], 200)
        self.assertEqual(w.status_with(secure), 200)  # going that way, nothing was at risk

    def test_the_name_the_certificate_is_for(self):
        # A certificate for another name, as from `tailscale cert`: on every interface, the page is shown and
        # opened by that name.
        cert, key, _ = tls_files(self.certs, key=1, names=("my-pc.tail1234.ts.net",), ips=(), cert_name="ts.crt",
                                 key_name="ts.key")
        w = WebServer(self.home, "--tls-cert", cert, "--tls-key", key, local=False, sign_in=False)
        self.addCleanup(w.close)
        self.assertEqual(w.url, f"https://my-pc.tail1234.ts.net:{w.port}{w.base}")
        self.assertEqual(w.lines.get(timeout=5), "  The certificate is for my-pc.tail1234.ts.net.\n")
        tls = web.TLS(cert, key)
        self.assertTrue(tls.covers("MY-PC.tail1234.ts.net."))
        self.assertFalse(tls.covers("localhost"))
        # Wildcards cover one label; addresses are compared as addresses.
        cert, key, _ = tls_files(self.certs, names=("*.example.com",), ips=("127.0.0.1", "::1"))
        tls = web.TLS(cert, key)
        self.assertEqual(tls.names, ["*.example.com", "127.0.0.1", "::1"])
        self.assertTrue(tls.covers("a.example.com"))
        self.assertFalse(tls.covers("a.b.example.com"))
        self.assertFalse(tls.covers("example.com"))
        self.assertTrue(tls.covers("[::1]"))
        self.assertTrue(tls.covers("[0:0:0:0:0:0:0:1]"))  # the same address, written out
        self.assertEqual(web.cert_names(b"\x30\x03\x02\x01"), [])  # cut short
        # An address only by an address: browsers don't take one written as a name.
        cert, key, _ = tls_files(self.certs, names=("192.168.1.23", "crosstalk.test"), ips=("10.0.0.1",))
        tls = web.TLS(cert, key)
        self.assertEqual(tls.names, ["crosstalk.test", "10.0.0.1"])
        self.assertFalse(tls.covers("192.168.1.23"))
        self.assertTrue(tls.covers("10.0.0.1"))
        # Which name the page is shown by on every interface.
        for names, ips, listening, shown in ((("localhost", "a.test"), (), "0.0.0.0", "localhost"),
                                             (("*.example.com", "a.test"), ("::1",), "0.0.0.0", "a.test"),
                                             ((), ("::1", "127.0.0.1"), "0.0.0.0", "127.0.0.1"),
                                             ((), ("::1", "127.0.0.1"), "::", "::1"),
                                             ((), ("192.0.2.7",), "0.0.0.0", "localhost")):
            cert, key, _ = tls_files(self.certs, names=names, ips=ips)
            self.assertEqual(web.TLS(cert, key).url_host(listening), shown, (names, ips, listening))


def read_all(sock) -> bytes:
    """Everything a socket gets until the other end closes it (or resets it)."""
    data = b""
    try:
        while chunk := sock.recv(4096):
            data += chunk
    except ConnectionResetError:
        pass
    return data


class ConnectionLimitTests(TempHome):
    def serve(self, handler, tls=None):
        """A _Server in this process, with this handler: its address."""
        httpd = web._Server(("127.0.0.1", 0), handler)
        httpd.tls, httpd.loopback = tls, True
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        thread.start()

        def stop():
            httpd.shutdown()
            httpd.server_close()
            thread.join(10)
        self.addCleanup(stop)
        return httpd.server_address

    def slow_handler(self):
        """A handler that answers once self.release is set."""
        release = self.release = threading.Event()

        class Slow(BaseHTTPRequestHandler):
            def do_GET(self):
                release.wait(10)
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass
        self.addCleanup(release.set)
        return Slow

    def busy(self, address, count):
        """Connections whose requests the server is working on."""
        socks = [socket.create_connection(address, timeout=10) for _ in range(count)]
        for s in socks:
            self.addCleanup(s.close)
            s.sendall(b"GET / HTTP/1.0\r\n\r\n")
        return socks

    def test_connections_over_the_limit_are_turned_away(self):
        # The limit for all connections, then the one for each address.
        for total, each in ((2, 10), (10, 2)):
            with self.subTest(total=total, each=each), mock.patch.object(web, "MAX_CONNECTIONS", total), \
                    mock.patch.object(web, "MAX_CONNECTIONS_PER_ADDRESS", each):
                address = self.serve(self.slow_handler())
                held = self.busy(address, 2)
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    for _ in range(2):
                        # Without sending a request, which the server would close on unread: on Windows the reset
                        # that makes could throw away the answer before it's read.
                        with socket.create_connection(address, timeout=10) as s:
                            self.assertEqual(read_all(s), web._BUSY)
                # Said once, not for every connection.
                self.assertEqual(err.getvalue(), "crosstalk web: turned away connections from 127.0.0.1: too many "
                                                 "at once\n")
                # Once they're answered, there's room again.
                self.release.set()
                for s in held:
                    self.assertTrue(read_all(s).startswith(b"HTTP/1.0 200 "))
                deadline = time.monotonic() + 5
                while True:
                    with socket.create_connection(address, timeout=10) as s:
                        s.sendall(b"GET / HTTP/1.0\r\n\r\n")
                        data = read_all(s)
                    if data.startswith(b"HTTP/1.0 200 ") or time.monotonic() > deadline:
                        break
                    time.sleep(0.05)  # the server counts a connection as ended just after closing it
                self.assertTrue(data.startswith(b"HTTP/1.0 200 "), data)

    def test_over_https_they_are_just_closed(self):
        # Saying why would take a handshake.
        cert, key, _ = tls_files(self.workdir())
        with mock.patch.object(web, "MAX_CONNECTIONS_PER_ADDRESS", 1), contextlib.redirect_stderr(io.StringIO()):
            address = self.serve(self.slow_handler(), web.TLS(cert, key))
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
            held = context.wrap_socket(socket.create_connection(address, timeout=10))
            self.addCleanup(held.close)
            held.sendall(b"GET / HTTP/1.0\r\n\r\n")
            with socket.create_connection(address, timeout=10) as s:
                started = time.monotonic()
                self.assertEqual(read_all(s), b"")
                self.assertLess(time.monotonic() - started, 5)

    def page(self):
        """The page served in this process, signed in to: its app, address and request headers."""
        store = Store(self.home)
        web.set_password(store, PASSWORD)
        app = web.WebApp(store, [], auth=WebAuth(web.web_file(store)))
        address = self.serve(web.make_handler(app, loopback=True))
        self.addCleanup(app.stop.set)  # ends the event streams, before the server stops
        host = {"Host": f"127.0.0.1:{address[1]}"}
        conn = http.client.HTTPConnection(*address, timeout=10)
        conn.request("POST", app.base + "login", body=urlencode({"password": PASSWORD}),
                     headers={**host, "Content-Type": "application/x-www-form-urlencoded"})
        r = conn.getresponse()
        r.read()
        conn.close()
        return app, address, {**host, "Cookie": r.getheader("Set-Cookie").split(";")[0]}

    def test_open_pages_are_capped(self):
        app, address, cookie = self.page()
        with mock.patch.object(web, "MAX_STREAMS", 1):
            first = http.client.HTTPConnection(*address, timeout=10)
            self.addCleanup(first.close)
            first.request("GET", app.base + "api/events", headers=cookie)
            stream = first.getresponse()
            self.assertEqual(stream.status, 200)
            WebServer.next_event(stream, "hello")
            second = http.client.HTTPConnection(*address, timeout=10)
            second.request("GET", app.base + "api/events", headers=cookie)
            r = second.getresponse()
            self.assertEqual((r.status, json.loads(r.read())), (503, {"error": "1 pages are open already; close one"}))
            second.close()
            # One that ends makes room for another.
            app.stream_closed()
            self.assertTrue(app.stream_opened())
            self.assertFalse(app.stream_opened())

    def test_the_system_drops_connections_nobody_answers(self):
        if not sys.platform.startswith(("linux", "android", "darwin", "win32")):
            self.skipTest("no way to ask for it here")
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        client = socket.create_connection(listener.getsockname(), timeout=10)
        self.addCleanup(client.close)
        conn, _ = listener.accept()
        self.addCleanup(conn.close)
        self.assertTrue(web.drop_when_unanswered(conn, 45))
        if sys.platform == "darwin":
            option, value = 0x80, 45  # TCP_RXT_CONNDROPTIME, in seconds
        elif sys.platform == "win32":
            option, value = 5, 45  # TCP_MAXRT, in seconds
        else:
            option, value = socket.TCP_USER_TIMEOUT, 45_000  # in milliseconds
        self.assertEqual(conn.getsockopt(socket.IPPROTO_TCP, option), value)
        # Where it can't be had, the stream goes on without it.
        refused = mock.Mock(**{"setsockopt.side_effect": OSError(22, "Invalid argument")})
        self.assertFalse(web.drop_when_unanswered(refused, 45))

    def test_open_pages_are_dropped_when_their_browser_stops_answering(self):
        app, address, cookie = self.page()
        with mock.patch.object(web, "drop_when_unanswered", wraps=web.drop_when_unanswered) as drop:
            conn = http.client.HTTPConnection(*address, timeout=10)
            self.addCleanup(conn.close)
            conn.request("GET", app.base + "api/events", headers=cookie)
            mine = conn.sock.getsockname()
            stream = conn.getresponse()
            self.assertEqual(stream.status, 200)
            WebServer.next_event(stream, "hello")
            drop.assert_called_once_with(mock.ANY, web.STREAM_DEAD_SECONDS)
            sock = drop.call_args[0][0]
            # The server's end of this very stream.
            self.assertEqual(sock.getpeername(), mine)
        # Soon enough after a browser goes that the page doesn't show as online for long: a state event
        # goes out every STATE_SECONDS, and it's what goes unanswered.
        self.assertLessEqual(web.STATE_SECONDS, web.STREAM_DEAD_SECONDS / 2)
        self.assertLessEqual(web.STREAM_DEAD_SECONDS, 60)

if __name__ == "__main__":
    unittest.main()
