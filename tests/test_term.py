import http.client
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path

from helpers import ROOT, TempHome, clean_env

from crosstalk.store import Store
from crosstalk.term import WEB_TITLE, chat_title, counted

OSC_TITLE = re.compile(rb"\x1b\]0;[^\x07]*\x07")


class TitleTextTests(unittest.TestCase):
    def test_title_text(self):
        self.assertEqual(chat_title("demo"), "crosstalk #demo")
        self.assertEqual(chat_title("demo", 3), "(3) crosstalk #demo")
        self.assertEqual(chat_title("demo", 2, True), "(2) @ crosstalk #demo")
        self.assertEqual(counted(WEB_TITLE, 1, True), "(1) @ crosstalk web")


@unittest.skipUnless(os.name == "posix", "needs a pseudo-terminal")
class TerminalCase(TempHome):
    def spawn(self, *args, **env):
        """Run crosstalk with a pseudo-terminal as its terminal, collecting what it writes."""
        master, slave = os.openpty()
        env = clean_env(CROSSTALK_HOME=self.home, CROSSTALK_ROLE="user", TERM="xterm", **env)
        proc = subprocess.Popen([sys.executable, "-m", "crosstalk", *args],
                                stdin=slave, stdout=slave, stderr=slave, env=env, cwd=ROOT,
                                start_new_session=True)
        os.close(slave)
        self.buf = bytearray()

        def reader():
            while True:
                try:
                    data = os.read(master, 4096)
                except OSError:
                    break
                if not data:
                    break
                self.buf.extend(data)

        threading.Thread(target=reader, daemon=True).start()

        def cleanup():
            if proc.poll() is None:
                proc.kill()
            proc.wait(10)
            os.close(master)

        self.addCleanup(cleanup)
        return proc, master

    def until(self, needle: bytes, start: int = 0, timeout: float = 15) -> int:
        deadline = time.time() + timeout
        while time.time() < deadline:
            i = bytes(self.buf).find(needle, start)
            if i != -1:
                return i + len(needle)
            time.sleep(0.05)
        self.fail(f"never saw {needle!r}; output ends with {bytes(self.buf)[-300:]!r}")

    def bells(self) -> int:
        return OSC_TITLE.sub(b"", bytes(self.buf)).count(b"\x07")


class ChatTerminalTests(TerminalCase):
    def start_chat(self, *args, **env):
        return self.spawn("chat", "proj", "--name", "sam", *args, **env)

    def test_title_names_the_session_and_counts_unseen_messages(self):
        proc, master = self.start_chat("--bell")
        i = self.until(b"\x1b[22;0t")  # the old title is saved first
        i = self.until(b"\x1b]0;crosstalk #proj\x07", i)
        self.until(b"#proj> ", i)

        self.cli("send", "-c", "proj", "note for everyone", CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent")
        i = self.until(b"\x1b]0;(1) crosstalk #proj\x07", i)
        self.assertEqual(self.bells(), 0, "bell rang without a mention")

        self.cli("send", "-c", "proj", "@sam look at this", CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent")
        i = self.until(b"\x1b]0;(2) @ crosstalk #proj\x07", i)
        self.assertEqual(self.bells(), 1, "no bell for a mention")

        os.write(master, b"\r")  # pressing Enter counts as having looked
        i = self.until(b"\x1b]0;crosstalk #proj\x07", i)

        os.write(master, b"/quit\r")
        self.until(b"\x1b[23;0t", i)  # and the old title comes back
        self.assertEqual(proc.wait(10), 0)

    def test_add_and_remove_agents(self):
        self.cli("join", "other", CROSSTALK_ID="bot-bbbb", CROSSTALK_NAME="bot", CROSSTALK_ROLE="agent")
        proc, master = self.start_chat(CROSSTALK_TITLE="0")
        i = self.until(b"#proj> ")
        os.write(master, b"/add bot\r")
        i = self.until(b"added bot-bbbb to #proj", i)
        os.write(master, b"/add bot-bbbb\r")
        i = self.until(b"bot-bbbb is in #proj already", i)
        os.write(master, b"/add nobody\r")
        i = self.until(b"no agent called nobody", i)
        os.write(master, b"/remove bot\r")
        i = self.until(b"removed bot-bbbb from #proj", i)
        os.write(master, b"/quit\r")
        self.assertEqual(proc.wait(10), 0)
        self.assertEqual(Store(self.home).get_client("bot-bbbb")["channels"], ["other"])

    def test_roles(self):
        self.cli("join", "proj", CROSSTALK_ID="bot-bbbb", CROSSTALK_NAME="bot", CROSSTALK_ROLE="agent")
        proc, master = self.start_chat(CROSSTALK_TITLE="0")
        i = self.until(b"#proj> ")
        os.write(master, b"/role\r")
        i = self.until(b"nobody has a role in #proj", i)
        os.write(master, b"/role bot reviewer Review the PRs.\r")
        i = self.until(b"sam-", i)
        i = self.until(b" gave bot the role reviewer in #proj: Review the PRs.", i)
        os.write(master, b"/role bot\r")
        i = self.until(b"bot in #proj: reviewer: Review the PRs.", i)
        os.write(master, b"/role bot reviewer Review the PRs.\r")
        i = self.until(b"bot is reviewer in #proj already", i)
        os.write(master, b"/who\r")
        i = self.until(b"#proj (reviewer)", i)
        os.write(master, b"/channels\r")
        i = self.until(b"roles: bot (reviewer)", i)
        os.write(master, b"/role bot-bbbb\r")
        i = self.until(b"bot-bbbb in #proj: reviewer: Review the PRs. (given to bot)", i)
        os.write(master, b"/role bot-bbbb --clear\r")
        i = self.until(b"bot-bbbb's role in #proj is given to bot; clear that one", i)
        os.write(master, b"/role nobody reviewer\r")
        i = self.until(b"no agent called nobody has connected", i)
        os.write(master, b"/role bot --clear\r")
        i = self.until(b" took away bot's role in #proj", i)
        os.write(master, b"/role bot --clear\r")
        i = self.until(b"bot has no role in #proj", i)
        os.write(master, b"/quit\r")
        self.assertEqual(proc.wait(10), 0)

    def test_attach_a_file(self):
        Path(self.home, "my notes.txt").write_text("remember\n")
        proc, master = self.start_chat(CROSSTALK_TITLE="0")
        i = self.until(b"#proj> ")
        os.write(master, f'/attach "{self.home}/my notes.txt" for later\r'.encode())
        i = self.until(b"my notes.txt (text/plain", i)
        os.write(master, b"/attach /no/such.png\r")
        i = self.until(b"no file at /no/such.png", i)
        os.write(master, b"/quit\r")
        self.assertEqual(proc.wait(10), 0)
        m = Store(self.home).messages("proj")[-1]
        self.assertEqual((m["body"], m["attachments"][0]["name"]), ("for later", "my notes.txt"))

    def test_title_can_be_turned_off(self):
        proc, master = self.start_chat(CROSSTALK_TITLE="0")
        self.until(b"#proj> ")
        self.cli("send", "-c", "proj", "hello there", CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent")
        self.until(b"hello there")
        os.write(master, b"/quit\r")
        self.assertEqual(proc.wait(10), 0)
        self.assertNotIn(b"\x1b]0;", bytes(self.buf))
        self.assertNotIn(b"\x1b[22;0t", bytes(self.buf))


class WebTerminalTests(TerminalCase):
    def test_title_counts_what_the_page_has_not_shown(self):
        self.cli("join", "proj", CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent")  # an empty channel
        proc, master = self.spawn("web", "--host", "127.0.0.1", "--port", "0", "--name", "sam", "--bell")
        # The first time, it asks for a password.
        i = self.until(b"New password: ")
        os.write(master, b"short\r")
        i = self.until(b"at least 8", i)
        i = self.until(b"New password: ", i)
        os.write(master, b"correct horse\r")
        i = self.until(b"Again: ", i)
        os.write(master, b"correct horse\r")
        i = self.until(b"\x1b[22;0t", i)
        i = self.until(b"\x1b]0;crosstalk web\x07", i)
        self.assertNotIn(b"correct horse", bytes(self.buf))  # not echoed
        port, base = re.search(rb"http://127\.0\.0\.1:(\d+)(/[\w-]+/)", bytes(self.buf)).groups()
        conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=10)
        conn.request("POST", "/login", body="password=correct+horse",
                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        r = conn.getresponse()
        r.read()
        conn.close()
        self.assertEqual(r.status, 303)
        cookie = r.getheader("Set-Cookie").split(";")[0]

        self.cli("send", "-c", "proj", "note for everyone", CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent")
        i = self.until(b"\x1b]0;(1) crosstalk web\x07", i)
        self.assertEqual(self.bells(), 0, "bell rang without a mention")

        self.cli("send", "-c", "proj", "@sam look at this", CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent")
        i = self.until(b"\x1b]0;(2) @ crosstalk web\x07", i)
        deadline = time.time() + 5
        while self.bells() < 1 and time.time() < deadline:
            time.sleep(0.05)
        self.assertEqual(self.bells(), 1, "no bell for a mention")

        # Reading them in the page clears the count.
        conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=10)
        conn.request("POST", base.decode() + "api/read", body=json.dumps({"channel": "proj", "upto": 2}),
                     headers={"Cookie": cookie, "Content-Type": "application/json"})
        self.assertEqual(conn.getresponse().status, 200)
        conn.close()
        i = self.until(b"\x1b]0;crosstalk web\x07", i)

        proc.send_signal(signal.SIGTERM)
        self.until(b"\x1b[23;0t", i)  # the old title comes back
        self.assertEqual(proc.wait(10), 0)


if __name__ == "__main__":
    unittest.main()
