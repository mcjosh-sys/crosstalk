import os
import re
import subprocess
import sys
import threading
import time
import unittest

from helpers import ROOT, TempHome, clean_env

from crosstalk.term import chat_title

OSC_TITLE = re.compile(rb"\x1b\]0;[^\x07]*\x07")


class TitleTextTests(unittest.TestCase):
    def test_title_text(self):
        self.assertEqual(chat_title("demo"), "crosstalk #demo")
        self.assertEqual(chat_title("demo", 3), "(3) crosstalk #demo")
        self.assertEqual(chat_title("demo", 2, True), "(2) @ crosstalk #demo")


@unittest.skipUnless(os.name == "posix", "needs a pseudo-terminal")
class ChatTerminalTests(TempHome):
    def start_chat(self, *args, **env):
        master, slave = os.openpty()
        env = clean_env(CROSSTALK_HOME=self.home, CROSSTALK_ROLE="user", TERM="xterm", **env)
        proc = subprocess.Popen([sys.executable, "-m", "crosstalk", "chat", "proj", "--name", "sam", *args],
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

    def test_title_names_the_session_and_counts_unseen_messages(self):
        proc, master = self.start_chat("--bell")
        i = self.until(b"\x1b[22;0t")  # the old title is saved first
        i = self.until(b"\x1b]0;crosstalk #proj\x07", i)
        self.until(b"#proj> ", i)

        self.cli("send", "-c", "proj", "note for everyone", CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent")
        i = self.until(b"\x1b]0;(1) crosstalk #proj\x07", i)
        self.assertNotIn(b"\x07", OSC_TITLE.sub(b"", bytes(self.buf)), "bell rang without a mention")

        self.cli("send", "-c", "proj", "@sam look at this", CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent")
        i = self.until(b"\x1b]0;(2) @ crosstalk #proj\x07", i)
        self.assertIn(b"\x07", OSC_TITLE.sub(b"", bytes(self.buf)), "no bell for a mention")

        os.write(master, b"\r")  # pressing Enter counts as having looked
        i = self.until(b"\x1b]0;crosstalk #proj\x07", i)

        os.write(master, b"/quit\r")
        self.until(b"\x1b[23;0t", i)  # and the old title comes back
        self.assertEqual(proc.wait(10), 0)

    def test_title_can_be_turned_off(self):
        proc, master = self.start_chat(CROSSTALK_TITLE="0")
        self.until(b"#proj> ")
        self.cli("send", "-c", "proj", "hello there", CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent")
        self.until(b"hello there")
        os.write(master, b"/quit\r")
        self.assertEqual(proc.wait(10), 0)
        self.assertNotIn(b"\x1b]0;", bytes(self.buf))
        self.assertNotIn(b"\x1b[22;0t", bytes(self.buf))


if __name__ == "__main__":
    unittest.main()
