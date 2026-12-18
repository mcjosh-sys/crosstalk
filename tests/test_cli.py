import json
import unittest
from pathlib import Path

from helpers import TempHome, png_bytes


class CliTests(TempHome):
    def test_send_read_history(self):
        r = self.cli("send", "-c", "proj", "hello", "there", CROSSTALK_ID="sam-aaaa", CROSSTALK_ROLE="user")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("sent #proj 1 as sam-aaaa", r.stdout)
        r = self.cli("send", "-c", "proj", "-", input="from stdin\n", CROSSTALK_ID="sam-aaaa", CROSSTALK_ROLE="user")
        self.assertIn("sent #proj 2", r.stdout)

        r = self.cli("read", "-c", "proj", "--json", CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent")
        msgs = json.loads(r.stdout)["messages"]
        self.assertEqual([m["body"] for m in msgs], ["hello there", "from stdin"])
        r = self.cli("read", "-c", "proj", CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent")
        self.assertIn("no unread", r.stderr)

        r = self.cli("history", "-c", "proj", CROSSTALK_ID="sam-aaaa", CROSSTALK_ROLE="user")
        self.assertIn("sam-aaaa (you): hello there", r.stdout)

    def test_reply_addresses_sender(self):
        self.cli("send", "-c", "proj", "question?", CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent")
        r = self.cli("send", "-c", "proj", "-r", "1", "answer", "--json", CROSSTALK_ID="sam-aaaa", CROSSTALK_ROLE="user")
        msg = json.loads(r.stdout)
        self.assertEqual((msg["reply_to"], msg["to"]), (1, ["bot-bbbb"]))

    def test_wait_exit_codes(self):
        r = self.cli("wait", "-c", "proj", "--timeout", "1", CROSSTALK_ID="bot-bbbb")
        self.assertEqual(r.returncode, 3)
        self.cli("send", "-c", "proj", "hi", CROSSTALK_ID="sam-aaaa", CROSSTALK_ROLE="user")
        r = self.cli("wait", "-c", "proj", "--timeout", "5", CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent")
        self.assertEqual(r.returncode, 0)
        self.assertIn("hi", r.stdout)

    def test_who_channels_topic_resume_clear(self):
        self.cli("send", "-c", "proj", "hi", CROSSTALK_ID="sam-aaaa", CROSSTALK_ROLE="user")
        r = self.cli("who", CROSSTALK_ID="sam-aaaa")
        self.assertIn("sam-aaaa (you)  online  [user, via cli]  #proj", r.stdout)
        self.cli("topic", "proj", "shipping", "v2", CROSSTALK_ID="sam-aaaa", CROSSTALK_ROLE="user")
        self.assertEqual(self.cli("topic", "proj").stdout.strip(), "shipping v2")
        r = self.cli("channels", "--json", CROSSTALK_ID="sam-aaaa")
        row = json.loads(r.stdout)[0]
        self.assertEqual((row["channel"], row["messages"], row["topic"]), ("proj", 2, "shipping v2"))
        r = self.cli("resume", "proj", CROSSTALK_ID="sam-aaaa", CROSSTALK_ROLE="user")
        self.assertEqual(r.returncode, 0)
        r = self.cli("clear", "proj")
        self.assertEqual(r.returncode, 2)
        self.assertIn("--yes", r.stderr)
        self.assertIn("archived 3", self.cli("clear", "proj", "--yes").stdout)

    def test_send_files(self):
        shot = Path(self.home, "shot.png")
        shot.write_bytes(png_bytes(30, 20))
        sam = dict(CROSSTALK_ID="sam-aaaa", CROSSTALK_ROLE="user")
        r = self.cli("send", "-c", "proj", "-f", str(shot), **sam)  # no text needed
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("attached shot.png", r.stdout)
        r = self.cli("read", "-c", "proj", CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent")
        self.assertIn("Attached: shot.png (image/png, 30x20", r.stdout)
        self.assertIn(str(Path(self.home, "channels", "proj", "files").resolve()), r.stdout)
        r = self.cli("send", "-c", "proj", "see", "--file", str(Path(self.home, "nope.png")), **sam)
        self.assertEqual(r.returncode, 2)
        self.assertIn("no file at", r.stderr)

    def test_add_and_remove_agents(self):
        self.cli("join", "proj", CROSSTALK_ID="bot-bbbb", CROSSTALK_NAME="bot", CROSSTALK_ROLE="agent")
        self.cli("join", "proj", CROSSTALK_ID="sam-aaaa", CROSSTALK_ROLE="user")
        sam = dict(CROSSTALK_ID="sam-aaaa", CROSSTALK_ROLE="user")
        r = self.cli("add", "bot", "@bot-bbbb", "-c", "dev", **sam)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "added bot-bbbb to #dev\n")  # named twice, added once
        self.assertEqual(self.cli("add", "bot", "-c", "dev", **sam).stdout, "bot-bbbb is in #dev already\n")
        self.assertIn("-- sam-aaaa added bot-bbbb to #dev", self.cli("history", "-c", "dev", **sam).stdout)
        r = self.cli("read", "-c", "dev", CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent")
        self.assertIn("sam-aaaa added bot-bbbb to #dev", r.stdout)
        # Only agents can be added, and one bad name stops the lot.
        r = self.cli("add", "bot", "sam-aaaa", "-c", "elsewhere", **sam)
        self.assertEqual(r.returncode, 2)
        self.assertIn("sam-aaaa isn't an agent", r.stderr)
        r = self.cli("add", "bot", "nobody", "-c", "elsewhere", **sam)
        self.assertIn("no agent called nobody", r.stderr)
        self.assertNotIn("elsewhere", self.cli("channels", **sam).stdout)

        self.assertEqual(self.cli("remove", "bot", "-c", "dev", **sam).stdout, "removed bot-bbbb from #dev\n")
        self.assertEqual(self.cli("remove", "bot", "-c", "dev", **sam).stdout, "bot-bbbb isn't in #dev\n")
        r = self.cli("whoami", "--json", CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent")
        self.assertEqual(json.loads(r.stdout)["channels"], ["proj"])

    def test_config_name(self):
        self.assertIn("name: sam", self.cli("config", "name", "Sam").stdout)
        r = self.cli("whoami", "--json", CROSSTALK_ROLE="user")
        self.assertTrue(json.loads(r.stdout)["id"].startswith("sam-"))
        self.assertEqual(self.cli("config", "colour", "x").returncode, 2)

    def test_errors_are_short(self):
        r = self.cli("send", "-c", "///", "x")
        self.assertEqual(r.returncode, 2)
        self.assertTrue(r.stderr.startswith("crosstalk: invalid channel name"), r.stderr)

    def test_hook(self):
        self.cli("send", "-c", "proj", "for the hook", CROSSTALK_ID="sam-aaaa", CROSSTALK_ROLE="user")
        hook_input = json.dumps({"hook_event_name": "UserPromptSubmit", "session_id": "s1", "cwd": "/tmp"})
        r = self.cli("hook", input=hook_input, CROSSTALK_ID="claude-hhhh", CROSSTALK_CHANNEL="proj")
        out = json.loads(r.stdout)["hookSpecificOutput"]
        self.assertEqual(out["hookEventName"], "UserPromptSubmit")
        self.assertIn("for the hook", out["additionalContext"])
        r = self.cli("hook", input=hook_input, CROSSTALK_ID="claude-hhhh", CROSSTALK_CHANNEL="proj")
        self.assertEqual(r.stdout, "")
        # No channel, no files created, no output.
        r = self.cli("hook", input=hook_input, CROSSTALK_ID="claude-hhhh", CROSSTALK_CHANNEL="nowhere")
        self.assertEqual((r.returncode, r.stdout), (0, ""))


if __name__ == "__main__":
    unittest.main()
