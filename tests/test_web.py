import http.client
import json
import queue
import re
import subprocess
import sys
import threading
import time
import unittest
from urllib.parse import urlsplit

from helpers import ROOT, TempHome, clean_env

from crosstalk.store import Store


class WebServer:
    """Runs `crosstalk web --port 0` and talks to it over HTTP."""

    def __init__(self, home, *args):
        self.proc = subprocess.Popen([sys.executable, "-m", "crosstalk", "web", "--port", "0", "--name", "sam", *args],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                     env=clean_env(CROSSTALK_HOME=home), cwd=ROOT)
        lines = queue.Queue()
        threading.Thread(target=lambda: [lines.put(x) for x in self.proc.stdout], daemon=True).start()
        first = lines.get(timeout=20)
        m = re.search(r"(http://\S+)", first)
        assert m, first
        self.url = m.group(1)
        parts = urlsplit(self.url)
        self.host, self.port = parts.hostname, parts.port
        self.token = parts.query.split("t=", 1)[1]
        self.ident = re.search(r"as (\S+),", lines.get(timeout=5)).group(1)

    def request(self, method, path, body=None, headers=None, auth=True):
        h = {"Host": f"{self.host}:{self.port}"}
        if auth:
            h["Authorization"] = "Bearer " + self.token
        if body is not None:
            body = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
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
                                                     "Authorization": "Bearer " + self.token})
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

    def test_token_cookie_and_page(self):
        self.cli("send", "-c", "proj", "hello", CROSSTALK_ID="bot-aaaa", CROSSTALK_ROLE="agent")
        w = self.start()
        r, _ = w.request("GET", "/", auth=False)
        self.assertEqual(r.status, 401)
        r, _ = w.request("GET", "/api/state", auth=False)
        self.assertEqual(r.status, 401)
        r, _ = w.request("GET", "/?t=wrong", auth=False)
        self.assertEqual(r.status, 401)
        r, _ = w.request("GET", "/?t=" + w.token, auth=False)
        self.assertEqual(r.status, 303)
        self.assertEqual(r.getheader("Location"), "/")
        cookie = r.getheader("Set-Cookie")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        r, body = w.request("GET", "/", auth=False, headers={"Cookie": cookie.split(";")[0]})
        self.assertEqual(r.status, 200)
        nonce = re.search(r"'nonce-([^']+)'", r.getheader("Content-Security-Policy")).group(1)
        self.assertIn(f'<script nonce="{nonce}">'.encode(), body)
        # The token is kept, so the link still works after a restart.
        with open(f"{self.home}/web.json") as f:
            self.assertEqual(json.load(f)["token"], w.token)

    def test_rejects_other_hosts_and_cross_site_posts(self):
        w = self.start()
        r, _ = w.request("GET", "/api/state", headers={"Host": "evil.example:80"})
        self.assertEqual(r.status, 403)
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
