import http.client
import json
import queue
import re
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from helpers import ROOT, TempHome, clean_env, png_bytes

from crosstalk.store import Store
from crosstalk.web import WebAuth

PASSWORD = "correct horse"


def set_password(home, password):
    return subprocess.run([sys.executable, "-m", "crosstalk", "web", "--set-password"], input=password + "\n",
                          capture_output=True, text=True, env=clean_env(CROSSTALK_HOME=home), cwd=ROOT, timeout=60)


class WebServer:
    """Runs `crosstalk web --port 0`, signs in and talks to it over HTTP."""

    def __init__(self, home, *args, local=True):
        self.home = home
        if local:
            args = ("--host", "127.0.0.1", *args)
        if not Path(home, "web.json").exists():
            r = set_password(home, PASSWORD)
            assert r.returncode == 0, r.stderr
        self.proc = subprocess.Popen([sys.executable, "-m", "crosstalk", "web", "--port", "0", "--name", "sam", *args],
                                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True, env=clean_env(CROSSTALK_HOME=home), cwd=ROOT)
        self.lines = lines = queue.Queue()
        threading.Thread(target=lambda: [lines.put(x) for x in self.proc.stdout], daemon=True).start()
        first = lines.get(timeout=20)
        m = re.search(r"(http://\S+)", first)
        assert m, first
        self.url = m.group(1)
        parts = urlsplit(self.url)
        self.host, self.port = parts.hostname, parts.port
        self.ident = re.search(r"as (\S+),", lines.get(timeout=5)).group(1)
        self.cookie_name = f"crosstalk_{self.port}"
        self.session = self.login(PASSWORD)

    def login(self, password, headers=None):
        """Sign in with the form; returns the session cookie's value, or None."""
        r, _ = self.request("POST", "/login", form={"password": password}, headers=headers, auth=False)
        cookie = r.getheader("Set-Cookie") or ""
        if r.status != 303 or not cookie.startswith(self.cookie_name + "="):
            return None
        return cookie.split(";")[0].split("=", 1)[1]

    def request(self, method, path, body=None, headers=None, auth=True, form=None):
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
        conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
        conn.request(method, path, body=body, headers=h)
        r = conn.getresponse()
        data = r.read()
        conn.close()
        return r, data

    def json(self, method, path, body=None, **kw):
        r, data = self.request(method, path, body, **kw)
        return r.status, json.loads(data or b"{}")

    def events(self):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=15)
        conn.request("GET", "/api/events", headers={"Host": f"{self.host}:{self.port}",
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

    def close(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.proc.stdout.close()
        self.proc.stderr.close()


class WebTests(TempHome):
    def start(self, *args):
        w = WebServer(self.home, *args)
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
        self.assertEqual(r.getheader("Location"), "/")
        cookie = r.getheader("Set-Cookie")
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

    def test_sessions_run_out_and_renew(self):
        w = self.start()
        auth = WebAuth(Path(self.home, "web.json"))
        r, _ = w.request("GET", "/api/state", auth=False,
                         headers={"Cookie": f"{w.cookie_name}={auth.new_session(seconds=-1)}"})
        self.assertEqual(r.status, 401)
        # Opening the page late in a sign-in's life starts a new one.
        r, _ = w.request("GET", "/", auth=False, headers={"Cookie": f"{w.cookie_name}={auth.new_session(seconds=60)}"})
        self.assertEqual(r.status, 200)
        self.assertTrue(r.getheader("Set-Cookie").startswith(w.cookie_name + "="))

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
            self.assertEqual(resp.read().strip(), b"")  # an open event stream ends too
        finally:
            conn.close()
        self.assertEqual(w.json("GET", "/api/state")[0], 401)
        self.assertIsNone(w.login(PASSWORD))
        self.assertIsNotNone(w.login("a new password"))

    def test_sign_out(self):
        w = self.start()
        r, _ = w.request("POST", "/api/logout", {})
        self.assertEqual(r.status, 200)
        self.assertIn("Max-Age=0", r.getheader("Set-Cookie"))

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
        r, _ = w.request("GET", "/api/state", headers={"Host": "evil.example:80"})
        self.assertEqual(r.status, 403)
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
        conn.request("POST", "/api/upload?" + urlencode({"name": name}), body=data,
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

        r, data = w.request("GET", files[0]["url"])
        self.assertEqual((r.status, data), (200, png_bytes(30, 20)))
        self.assertEqual(r.getheader("Content-Type"), "image/png")
        self.assertTrue(r.getheader("Content-Disposition").startswith("inline"))
        self.assertIn("sandbox", r.getheader("Content-Security-Policy"))
        self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff")
        r, data = w.request("GET", files[1]["url"] + "?name=build.log")
        self.assertEqual((r.getheader("Content-Type"), data), ("text/plain; charset=utf-8", b"line one\n"))
        self.assertIn("filename*=UTF-8''build.log", r.getheader("Content-Disposition"))
        r, _ = w.request("GET", files[2]["url"])
        self.assertTrue(r.getheader("Content-Disposition").startswith("attachment"))
        r, _ = w.request("GET", files[0]["url"] + "?download=1")
        self.assertTrue(r.getheader("Content-Disposition").startswith("attachment"))
        for bad in ("/api/files/proj/..%2Fmeta.json", "/api/files/proj/log.jsonl", "/api/files/..%2Fproj/x",
                    "/api/files/proj/" + files[0]["file"] + "/x"):
            self.assertEqual(w.request("GET", bad)[0].status, 404, bad)
        self.assertEqual(w.request("GET", files[0]["url"], auth=False)[0].status, 401)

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

    def test_stopping_marks_the_page_offline(self):
        w = self.start()
        conn, resp = w.events()
        w.next_event(resp, "hello")
        w.close()
        conn.close()
        rec = Store(self.home).get_client(w.ident)
        self.assertFalse(rec["connected"])
        self.assertEqual(rec["via"], "web")


if __name__ == "__main__":
    unittest.main()
