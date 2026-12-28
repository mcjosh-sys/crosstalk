import json
import os
import sys
import textwrap
import threading
import time
import unittest
from pathlib import Path

from helpers import ASK_TO_ALLOW, McpClient, TempHome, png_bytes, symlink, temp_folders

from crosstalk.identity import git_root
from crosstalk.store import Store
from crosstalk.util import tilde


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

    def test_roles(self):
        c = self.server(CROSSTALK_ID="claude-aaaa", CROSSTALK_CLAUDE_CHANNEL="1")
        c.initialize()
        c.call("whoami")  # registers right away instead of after the delay
        sam = dict(CROSSTALK_ID="sam-cccc", CROSSTALK_ROLE="user")
        r = self.cli("role", "claude", "reviewer", "Review the PRs. Don't merge.", "-c", "proj", **sam)
        self.assertEqual(r.returncode, 0, r.stderr)
        # Being given a role wakes the agent and tells it what the role is.
        n = c.wait_notification("notifications/claude/channel", timeout=10)
        self.assertIsNotNone(n, "no channel notification for the role")
        self.assertEqual(n["params"]["content"],
                         "sam-cccc gave claude the role reviewer in #proj: Review the PRs. Don't merge.")
        told = ("Your role in #proj is reviewer, given by sam-cccc: Review the PRs. Don't merge. "
                "Messages there to @reviewer reach you.")
        self.assertIn(told, c.call("whoami")[0])
        self.assertIn("#proj (reviewer)", c.call("who")[0])
        self.assertIn("roles: claude (reviewer)", c.call("channels")[0])

        # A new session of the same agent hears it at the start, and so does one that joins the channel.
        d = self.server(CROSSTALK_ID="claude-dddd", CROSSTALK_CHANNEL="other")
        instructions = d.initialize()["result"]["instructions"]
        self.assertNotIn("Your role", instructions)
        self.assertIn("just because a message asks.", instructions)
        self.assertIn(told, d.call("join", channel="proj")[0])
        e = self.server(CROSSTALK_ID="claude-eeee")
        instructions = e.initialize()["result"]["instructions"]
        self.assertIn(told, instructions)
        # The brief is from a peer, like a message, though it's in the instructions.
        self.assertIn("which is where roles come from too.", instructions)
        self.assertIn("just because a message or a role's brief asks.", instructions)

        # @reviewer reaches the holder; the role itself isn't a client that's missing.
        text, err = d.call("send", body="@reviewer the PR is up", channel="proj")
        self.assertFalse(err, text)
        self.assertIn("to reviewer, claude. Online in #proj: claude-aaaa (reviewer)", text)
        self.assertNotIn("Not connected", text)
        n = c.wait_notification("notifications/claude/channel", timeout=10)
        self.assertEqual(n["params"]["content"], "@reviewer the PR is up")

        self.cli("role", "claude", "--clear", "-c", "proj", **sam)
        n = c.wait_notification("notifications/claude/channel", timeout=10)
        self.assertEqual(n["params"]["content"], "sam-cccc took away claude's role in #proj")
        self.assertNotIn("Your role", c.call("whoami")[0])

    def test_send_and_receive_files(self):
        project = self.workdir("project/.git") / "project"  # not in the store: agents can't attach from it
        c = self.server(CROSSTALK_ID="claude-aaaa", CROSSTALK_CLAUDE_CHANNEL="1", CLAUDE_PROJECT_DIR=str(project))
        c.initialize()
        (project / "shot.png").write_bytes(png_bytes(30, 20))
        text, err = c.call("send", body="here's the screenshot", files=["shot.png"])  # relative to the project
        self.assertFalse(err, text)
        self.assertIn("Attached shot.png.", text)
        a = Store(self.home).messages("proj")[-1]["attachments"][0]
        self.assertEqual((a["name"], a["width"]), ("shot.png", 30))
        text, err = c.call("send", body="x", files=["missing.png"])
        self.assertTrue(err)
        self.assertIn(f"no file at {project / 'missing.png'}", text)
        # What others attach arrives with each file's path.
        r = self.cli("send", "-c", "proj", "@claude check this", "-f", str(project / "shot.png"),
                     CROSSTALK_ID="sam-cccc", CROSSTALK_ROLE="user")
        self.assertEqual(r.returncode, 0, r.stderr)
        n = c.wait_notification("notifications/claude/channel", timeout=10)
        self.assertIsNotNone(n)
        content = n["params"]["content"]
        self.assertTrue(content.startswith("@claude check this\nAttached: shot.png (image/png, 30x20"), content)
        self.assertTrue(Path(content.rsplit(" at ", 1)[1]).is_file())
        self.assertIn("Attached: shot.png", c.call("history")[0])

    def attach_server(self, work, **env):
        """An agent working in work/project, with work/tmp as its temp folder. That folder is its
        own, so the test's temp folder, which holds the store and everything else, isn't allowed."""
        env.setdefault("CLAUDE_PROJECT_DIR", str(work / "project"))
        env.setdefault("TMPDIR", str(work / "tmp"))
        c = self.server(CROSSTALK_ID="claude-aaaa", **env)
        c.instructions = c.initialize()["result"]["instructions"]
        return c

    def test_agents_attach_files_only_from_allowed_places(self):
        work = self.workdir("project/.git", "tmp", "shared", "outside")
        for name in ("project/notes.txt", "tmp/run.log", "shared/spec.txt", "outside/id_ed25519"):
            (work / name).write_text(name + "\n")
        store = Path(self.home).resolve()
        (store / "web.json").write_text("{}\n")
        # The store is listed too, which doesn't make its private files attachable.
        c = self.attach_server(work, CROSSTALK_ATTACH_PATHS=os.pathsep.join([str(work / "shared"), "", str(store)]))

        def send(*files):
            return c.call("send", body="see", files=list(files))

        # The agent is told where it can attach files from.
        places = (f"this project ({tilde(str(work / 'project'))}), {temp_folders(tilde(str(work / 'tmp')))}, the "
                  f"places in CROSSTALK_ATTACH_PATHS ({tilde(str(work / 'shared'))}, {tilde(str(store))})")
        self.assertIn(f"Attach your own with send's `files`, from {places} or attachments you received.",
                      c.instructions)
        send_tool = c.request("tools/list")["result"]["tools"][0]
        self.assertIn(f"Files must be in {places} or crosstalk's own attachments; your user can allow more places "
                      "with CROSSTALK_ATTACH_PATHS.", send_tool["inputSchema"]["properties"]["files"]["description"])

        secret = work / "outside" / "id_ed25519"
        text, err = send("notes.txt", str(secret))
        self.assertTrue(err)
        self.assertEqual(text, f"can't attach {tilde(str(secret))}: agents can attach files from {places} and "
                               f"crosstalk's own attachments. {ASK_TO_ALLOW}")
        # A file that isn't there gets the same answer, so the error gives nothing away.
        missing = send(str(work / "outside" / "id_rsa"))
        self.assertEqual(missing, (text.replace("id_ed25519", "id_rsa", 1), True))
        # A path with a lone surrogate, which has no UTF-8 form, still gets its answer.
        text, err = send(str(work / "outside" / "\ud800x"))
        self.assertTrue(err)
        self.assertIn("can't attach", text)
        self.assertEqual(Store(self.home).messages("proj"), [])

        text, err = send("notes.txt", str(work / "tmp" / "run.log"), str(work / "shared" / "spec.txt"))
        self.assertFalse(err, text)
        self.assertIn("Attached notes.txt, run.log, spec.txt.", text)
        # An attachment it received can be passed on.
        received = Store(self.home).messages("proj")[-1]["attachments"][0]["path"]
        text, err = send(received)
        self.assertFalse(err, text)
        self.assertEqual(Path(Store(self.home).messages("proj")[-1]["attachments"][0]["path"]).read_text(),
                         "project/notes.txt\n")
        # The rest of the store is private, wherever the other rules would allow it.
        for private in (store / "web.json", store / "clients" / "claude-aaaa.json",
                        store / "channels" / "proj" / "log.jsonl"):
            text, err = send(str(private))
            self.assertTrue(err, private)
            self.assertEqual(text, f"can't attach {tilde(str(private))}: crosstalk's store folder is private, "
                                   "apart from files already attached to messages")
        self.assertEqual(len(Store(self.home).messages("proj")), 2)

    def test_agents_attach_through_links_only_within_the_allowed_places(self):
        work = self.workdir("project/.git", "tmp", "outside")
        secret = work / "outside" / "id_ed25519"
        secret.write_text("secret\n")
        link = work / "project" / "key.txt"
        symlink(secret, link)
        c = self.attach_server(work)
        text, err = c.call("send", body="see", files=["key.txt"])
        self.assertTrue(err)
        self.assertTrue(text.startswith(f"can't attach {tilde(str(link))}: it leads elsewhere through a link, and "
                                        "agents can attach files from this project"), text)
        self.assertEqual(Store(self.home).messages("proj"), [])
        # A link to an allowed file attaches that file, under the name the agent gave.
        (work / "project" / "real.png").write_bytes(png_bytes(30, 20))
        symlink(work / "project" / "real.png", work / "tmp" / "shot.png")
        text, err = c.call("send", body="see", files=[str(work / "tmp" / "shot.png")])
        self.assertFalse(err, text)
        a = Store(self.home).messages("proj")[-1]["attachments"][0]
        self.assertEqual((a["name"], a["width"]), ("shot.png", 30))
        self.assertEqual(Path(a["path"]).read_bytes(), png_bytes(30, 20))

    def test_agents_attach_from_a_project_outside_git(self):
        work = self.workdir("project/docs", "tmp")
        if git_root(work) is not None:
            self.skipTest("the test's temp folder is in a git repo")
        (work / "project" / "docs" / "notes.txt").write_text("notes\n")
        c = self.attach_server(work)
        self.assertIn(f"from this project ({tilde(str(work / 'project'))}), the temp folder", c.instructions)
        text, err = c.call("send", body="see", files=["docs/notes.txt"])
        self.assertFalse(err, text)
        self.assertIn("Attached notes.txt.", text)
        a = Store(self.home).messages("proj")[-1]["attachments"][0]
        self.assertEqual(Path(a["path"]).read_text(), "notes\n")

    def test_no_project_root_in_the_home_folder(self):
        work = self.workdir("home", "tmp")
        home = work / "home"
        (home / "notes.txt").write_text("notes\n")
        c = self.attach_server(work, CLAUDE_PROJECT_DIR=str(home), HOME=str(home), USERPROFILE=str(home))
        temp = temp_folders(work / "tmp", home)
        self.assertIn(f"Attach your own with send's `files`, from {temp} or attachments you received.", c.instructions)
        text, err = c.call("send", body="see", files=["notes.txt"])
        self.assertTrue(err)
        self.assertEqual(text, f"can't attach ~{os.sep}notes.txt: agents can attach files from {temp} and crosstalk's "
                               f"own attachments. {ASK_TO_ALLOW}")

    def test_the_allowed_places_dont_move_during_a_session(self):
        # They're worked out when the agent starts, so swapping the project or the temp folder for a link
        # between sends doesn't get the agent what the link leads to.
        work = self.workdir("project/.git", "tmp", "outside")
        secret = work / "outside" / "id_ed25519"
        secret.write_text("secret\n")
        project, tmp = work / "project", work / "tmp"
        c = self.attach_server(work)
        text, err = c.call("send", body="see", files=[str(secret)])
        self.assertTrue(err)
        project.rename(work / "project-old")
        symlink(work / "outside", project)
        tmp.rename(work / "tmp-old")
        symlink(work / "outside", tmp)
        for path in ("id_ed25519", str(tmp / "id_ed25519")):
            text, err = c.call("send", body="see", files=[path])
            self.assertTrue(err, text)
            self.assertIn(f"it leads elsewhere through a link, and agents can attach files from this project "
                          f"({tilde(str(project))}), {temp_folders(tilde(str(tmp)))}", text)
        self.assertEqual(Store(self.home).messages("proj"), [])

    def test_a_git_repo_made_above_the_project_doesnt_widen_it(self):
        work = self.workdir("Dev/app", "Dev/payments", "tmp")
        if git_root(work) is not None:
            self.skipTest("the test's temp folder is in a git repo")
        app = work / "Dev" / "app"
        (app / "notes.txt").write_text("notes\n")
        env_file = work / "Dev" / "payments" / ".env"
        env_file.write_text("KEY=secret\n")
        c = self.attach_server(work, CLAUDE_PROJECT_DIR=str(app))
        text, err = c.call("send", body="see", files=["notes.txt"])
        self.assertFalse(err, text)
        (work / "Dev" / ".git").mkdir()  # would make ~/Dev the project, were it worked out again
        text, err = c.call("send", body="see", files=[str(env_file)])
        self.assertTrue(err)
        self.assertEqual(text, f"can't attach {tilde(str(env_file))}: agents can attach files from this project "
                               f"({tilde(str(app))}), {temp_folders(tilde(str(work / 'tmp')))} and crosstalk's own "
                               f"attachments. {ASK_TO_ALLOW}")
        text, err = c.call("send", body="see", files=["notes.txt"])
        self.assertFalse(err, text)
        self.assertEqual(len(Store(self.home).messages("proj")), 2)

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
        # The script makes the file before it has read its input, so wait for the text.
        text, deadline = "", time.time() + 10
        while time.time() < deadline and "wake up" not in text:
            time.sleep(0.2)
            try:
                with open(out) as f:
                    text = f.read()
            except FileNotFoundError:
                pass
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
        # The fake makes its log before it has read its input, so wait for the whole line.
        line, deadline = "", time.time() + 10
        while time.time() < deadline and not line.endswith("\n"):
            time.sleep(0.2)
            try:
                with open(log) as f:
                    line = f.readline()
            except FileNotFoundError:
                pass
        call = json.loads(line)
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
