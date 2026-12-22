import json
import os
import sys
import textwrap
import threading
import time
import unittest
from pathlib import Path

from helpers import McpClient, TempHome, png_bytes

from crosstalk.store import Store


class McpTests(TempHome):
    def server(self, **env):
        env.setdefault("CROSSTALK_HOME", self.home)
        env.setdefault("CROSSTALK_CHANNEL", "proj")
        env.setdefault("CROSSTALK_CLAUDE_CHANNEL", "0")
        env.setdefault("CROSSTALK_REGISTER_DELAY", "0.3")
        c = McpClient(env)
        self.addCleanup(c.close)
        return c

    def test_handshake_and_unknown_methods(self):
        c = self.server(CROSSTALK_ID="claude-aaaa")
        # Claude Code probes the 2026-07-28 revision first; the server must refuse and keep running.
        r = c.request("server/discover", {}, mid="probe")
        self.assertEqual(r["error"]["code"], -32601)
        r = c.request("tools/list")
        self.assertEqual(r["error"]["code"], -32002)
        r = c.initialize(version="2026-07-28")
        res = r["result"]
        self.assertEqual(res["protocolVersion"], "2025-11-25")
        self.assertIn("claude/channel", res["capabilities"]["experimental"])
        self.assertIn("claude-aaaa", res["instructions"])
        self.assertIn("#proj", res["instructions"])
        tools = c.request("tools/list")["result"]["tools"]
        names = [t["name"] for t in tools]
        self.assertEqual(names, ["send", "read", "wait", "history", "who", "channels", "join", "leave", "whoami"])
        # (readOnly, destructive, idempotent, openWorld); directories reject a tool missing any of them.
        expected = {"send": (False, False, False, False), "read": (False, False, False, False),
                    "wait": (False, False, False, False), "history": (True, False, True, False),
                    "who": (True, False, True, False), "channels": (True, False, True, False),
                    "join": (False, False, True, False), "leave": (False, False, True, False),
                    "whoami": (True, False, True, False)}
        for t in tools:
            a = t["annotations"]
            got = tuple(a[k] for k in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"))
            self.assertTrue(all(isinstance(v, bool) for v in got), t["name"])
            self.assertEqual(got, expected[t["name"]], t["name"])
        self.assertEqual(c.request("ping")["result"], {})
        text, err = c.call("nope")
        self.assertTrue(err)

    def test_older_protocol_is_echoed_and_other_clients_get_no_channel_capability(self):
        c = self.server(CROSSTALK_ID="codex-aaaa")
        res = c.initialize(client="codex-mcp-client", version="2025-03-26")["result"]
        self.assertEqual(res["protocolVersion"], "2025-03-26")
        self.assertNotIn("experimental", res["capabilities"])

    def test_two_agents_talk(self):
        a = self.server(CROSSTALK_ID="claude-aaaa")
        b = self.server(CROSSTALK_ID="muse-bbbb")
        a.initialize()
        b.initialize(client="tbh")
        a.call("whoami")  # registers right away instead of after the delay
        text, err = b.call("who")
        self.assertIn("claude-aaaa", text)
        self.assertIn("muse-bbbb (you)", text)

        text, err = a.call("send", body="schema is ready", to=["muse"])
        self.assertFalse(err, text)
        self.assertIn("Sent #proj 1 to muse", text)
        text, _ = b.call("read")
        self.assertIn("claude-aaaa (agent) to you", text)
        self.assertIn("schema is ready", text)
        self.assertIn("No unread", b.call("read")[0])

        # A reply addresses the original sender automatically.
        text, _ = b.call("send", body="thanks, starting", reply_to=1)
        self.assertIn("to claude-aaaa", text)

        self.assertIn("thanks, starting", a.call("read")[0])
        # wait blocks until the other side speaks.
        result = {}
        t = threading.Thread(target=lambda: result.update(r=a.call("wait", rpc_timeout=25, timeout=20)))
        t.start()
        time.sleep(1.0)
        self.assertTrue(t.is_alive())
        b.call("send", body="done")
        t.join(20)
        self.assertIn("done", result["r"][0])

        text, _ = a.call("history", limit=10)
        self.assertIn("(you)", text)
        text, _ = a.call("channels")
        self.assertIn("#proj (joined): 3 messages", text)

    def test_wait_times_out(self):
        c = self.server(CROSSTALK_ID="claude-aaaa")
        c.initialize()
        t0 = time.time()
        text, _ = c.call("wait", timeout=1)
        self.assertIn("No new messages after 1s", text)
        self.assertLess(time.time() - t0, 5)

    def test_join_leave_and_cli_join_is_picked_up(self):
        c = self.server(CROSSTALK_ID="claude-aaaa")
        c.initialize()
        text, _ = c.call("join", channel="#Lobby", make_default=True)
        self.assertIn("Joined #lobby", text)
        self.assertIn("#lobby", c.call("whoami")[0])
        c.call("send", body="in the lobby")
        self.assertEqual(Store(self.home).messages("lobby")[0]["body"], "in the lobby")
        self.assertIn("Left #proj", c.call("leave", channel="proj")[0])
        # The same agent joining from its shell updates the running server.
        r = self.cli("join", "extra", CROSSTALK_ID="claude-aaaa")
        self.assertEqual(r.returncode, 0, r.stderr)
        deadline = time.time() + 5
        while time.time() < deadline and "#extra" not in c.call("whoami")[0]:
            time.sleep(0.3)
        self.assertIn("#extra", c.call("whoami")[0])

    def test_someone_adds_the_agent_to_a_channel(self):
        c = self.server(CROSSTALK_ID="claude-aaaa", CROSSTALK_CLAUDE_CHANNEL="1")
        c.initialize()
        c.call("whoami")  # registers right away instead of after the delay
        r = self.cli("add", "claude", "-c", "side", CROSSTALK_ID="sam-cccc", CROSSTALK_ROLE="user")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "added claude-aaaa to #side")

        def until(check):
            deadline = time.time() + 5
            while time.time() < deadline and not check():
                time.sleep(0.3)
            self.assertTrue(check())

        until(lambda: "#side" in c.call("whoami")[0])

        def pushed(last, channel):
            got = []
            while last not in got:
                n = c.wait_notification("notifications/claude/channel", timeout=10)
                self.assertIsNotNone(n, f"no channel notification after {got}")
                got.append(n["params"]["content"])
                self.assertEqual(n["params"]["meta"]["channel"], channel)
            return got

        # Being added doesn't wake the agent; a message for it there does, and brings the news.
        self.assertIsNone(c.wait_notification("notifications/claude/channel", timeout=2.5))
        self.cli("send", "-c", "side", "@claude welcome aboard", CROSSTALK_ID="sam-cccc", CROSSTALK_ROLE="user")
        self.assertEqual(pushed("@claude welcome aboard", "side"),
                         ["sam-cccc added claude-aaaa to #side", "@claude welcome aboard"])
        # A message sent just before adding the agent still reaches it.
        self.cli("send", "-c", "other", "@claude-aaaa over here", CROSSTALK_ID="sam-cccc", CROSSTALK_ROLE="user")
        self.cli("add", "claude-aaaa", "-c", "other", CROSSTALK_ID="sam-cccc", CROSSTALK_ROLE="user")
        self.assertEqual(pushed("sam-cccc added claude-aaaa to #other", "other"),
                         ["@claude-aaaa over here", "sam-cccc added claude-aaaa to #other"])

        r = self.cli("remove", "claude-aaaa", "-c", "side", CROSSTALK_ID="sam-cccc", CROSSTALK_ROLE="user")
        self.assertEqual(r.stdout.strip(), "removed claude-aaaa from #side")
        until(lambda: "#side" not in c.call("whoami")[0])
        self.assertIn("#proj", c.call("whoami")[0])

    def test_send_and_receive_files(self):
        c = self.server(CROSSTALK_ID="claude-aaaa", CROSSTALK_CLAUDE_CHANNEL="1", CLAUDE_PROJECT_DIR=self.home)
        c.initialize()
        Path(self.home, "shot.png").write_bytes(png_bytes(30, 20))
        text, err = c.call("send", body="here's the screenshot", files=["shot.png"])  # relative to the project
        self.assertFalse(err, text)
        self.assertIn("Attached shot.png.", text)
        a = Store(self.home).messages("proj")[-1]["attachments"][0]
        self.assertEqual((a["name"], a["width"]), ("shot.png", 30))
        text, err = c.call("send", body="x", files=["/no/such/file.png"])
        self.assertTrue(err)
        self.assertIn("no file at /no/such/file.png", text)
        # What others attach arrives with each file's path.
        r = self.cli("send", "-c", "proj", "@claude check this", "-f", str(Path(self.home, "shot.png")),
                     CROSSTALK_ID="sam-cccc", CROSSTALK_ROLE="user")
        self.assertEqual(r.returncode, 0, r.stderr)
        n = c.wait_notification("notifications/claude/channel", timeout=10)
        self.assertIsNotNone(n)
        content = n["params"]["content"]
        self.assertTrue(content.startswith("@claude check this\nAttached: shot.png (image/png, 30x20"), content)
        self.assertTrue(Path(content.rsplit(" at ", 1)[1]).is_file())
        self.assertIn("Attached: shot.png", c.call("history")[0])

    def test_claude_channel_push(self):
        c = self.server(CROSSTALK_ID="claude-aaaa", CROSSTALK_CLAUDE_CHANNEL="1")
        c.initialize()
        self.assertIn("arrive by themselves", c.call("whoami")[0])
        # An agent message that doesn't address Claude doesn't wake it...
        self.cli("send", "-c", "proj", "agent chatter", CROSSTALK_ID="muse-bbbb", CROSSTALK_ROLE="agent")
        # ...but a message from the user does.
        r = self.cli("send", "-c", "proj", "please review the PR", CROSSTALK_ID="sam-cccc", CROSSTALK_ROLE="user")
        self.assertEqual(r.returncode, 0, r.stderr)
        n = c.wait_notification("notifications/claude/channel", timeout=10)
        self.assertIsNotNone(n, "no channel notification")
        bodies = [n["params"]["content"]]
        more = c.wait_notification("notifications/claude/channel", timeout=2)
        if more:
            bodies.append(more["params"]["content"])
        self.assertIn("please review the PR", bodies)
        meta = [x for x in [n] if x["params"]["content"] == "please review the PR"] or [more]
        self.assertEqual(meta[0]["params"]["meta"]["sender"], "sam-cccc")
        self.assertEqual(meta[0]["params"]["meta"]["role"], "user")
        self.assertIn("No unread", c.call("read")[0])

    def test_command_wake(self):
        out = os.path.join(self.home, "woken.txt")
        script = os.path.join(self.home, "wake.py")
        with open(script, "w") as f:
            f.write(textwrap.dedent(f"""
                import os, sys
                with open({out!r}, "a") as f:
                    f.write(os.environ["CROSSTALK_CLIENT_ID"] + "|" + sys.stdin.read())
            """))
        cmd = f'"{sys.executable}" "{script}"'
        c = self.server(CROSSTALK_ID="agent-aaaa", CROSSTALK_WAKE_CMD=cmd)
        c.initialize(client="some-agent")
        self.cli("send", "-c", "proj", "--to", "agent-aaaa", "wake up", CROSSTALK_ID="bot-dddd", CROSSTALK_ROLE="agent")
        deadline = time.time() + 10
        while time.time() < deadline and not os.path.exists(out):
            time.sleep(0.2)
        with open(out) as f:
            text = f.read()
        self.assertTrue(text.startswith("agent-aaaa|crosstalk: 1 new message for agent-aaaa on #proj"), text)
        self.assertIn("wake up", text)

    def test_muse_wake(self):
        log = os.path.join(self.home, "muse.log")
        fake = os.path.join(self.home, "fake_muse.py")
        with open(fake, "w") as f:
            f.write(textwrap.dedent(f"""
                import json, sys
                with open({log!r}, "a") as f:
                    f.write(json.dumps({{"argv": sys.argv[1:], "stdin": sys.stdin.read()}}) + "\\n")
                print(json.dumps({{"status": "accepted"}}))
            """))
        launcher = os.path.join(self.home, "muse.cmd" if os.name == "nt" else "muse")
        with open(launcher, "w") as f:
            f.write(f'@"{sys.executable}" "{fake}" %*\n' if os.name == "nt" else f'#!/bin/sh\nexec "{sys.executable}" "{fake}" "$@"\n')
        os.chmod(launcher, 0o755)
        c = self.server(CROSSTALK_ID="muse-aaaa", MUSE_SESSION_ID="sess-123", CROSSTALK_MUSE_BIN=launcher)
        c.initialize(client="tbh")
        self.assertIn("pushed into this Muse session", c.call("whoami")[0])
        self.cli("send", "-c", "proj", "hello muse", CROSSTALK_ID="sam-cccc", CROSSTALK_ROLE="user")
        deadline = time.time() + 10
        while time.time() < deadline and not os.path.exists(log):
            time.sleep(0.2)
        with open(log) as f:
            call = json.loads(f.readline())
        self.assertEqual(call["argv"], ["session-message", "send", "--target", "sess-123", "--json"])
        self.assertIn("hello muse", call["stdin"])
        self.assertIn("Don't answer with `muse session-message`", call["stdin"])
        self.assertIn("No unread", c.call("read")[0])

    def test_presence_follows_the_connection(self):
        c = self.server(CROSSTALK_ID="claude-aaaa")
        c.initialize()
        deadline = time.time() + 10
        while time.time() < deadline and not Store(self.home).get_client("claude-aaaa"):
            time.sleep(0.1)
        self.assertTrue(Store(self.home).get_client("claude-aaaa")["online"])
        c.close()
        rec = Store(self.home).get_client("claude-aaaa")
        self.assertFalse(rec["online"])
        self.assertEqual(rec["via"], "mcp")

    def test_health_checks_leave_no_trace(self):
        # Like `claude mcp list`: connect, list the tools, disconnect.
        c = self.server(CROSSTALK_ID="claude-aaaa", CROSSTALK_REGISTER_DELAY="3")
        c.initialize()
        c.request("tools/list")
        c.close()
        store = Store(self.home)
        self.assertEqual(store.clients(), [])
        self.assertEqual(store.channel_names(), [])

    def test_a_tool_call_registers_at_once(self):
        c = self.server(CROSSTALK_ID="claude-aaaa", CROSSTALK_REGISTER_DELAY="60")
        c.initialize()
        self.assertIsNone(Store(self.home).get_client("claude-aaaa"))
        self.assertIn("#proj", c.call("whoami")[0])
        self.assertEqual(Store(self.home).get_client("claude-aaaa")["channels"], ["proj"])


if __name__ == "__main__":
    unittest.main()
