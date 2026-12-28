import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from helpers import TempHome

from crosstalk import identity
from crosstalk.identity import agent_from_argv, agent_from_client_info, default_channel, detect, user_name
from crosstalk.wake import should_wake


class IdentityTests(TempHome):
    def setUp(self):
        super().setUp()
        identity._ANCESTOR_CACHE.clear()
        self._anc = mock.patch.object(identity, "find_agent_ancestor", return_value=None)
        self._anc.start()

    def tearDown(self):
        self._anc.stop()
        super().tearDown()

    def test_client_info_names(self):
        self.assertEqual(agent_from_client_info("claude-code"), "claude")
        self.assertEqual(agent_from_client_info("tbh"), "muse")
        self.assertEqual(agent_from_client_info("codex-mcp-client"), "codex")
        self.assertEqual(agent_from_client_info("gemini-cli-mcp-client"), "gemini")
        self.assertEqual(agent_from_client_info("Some Agent MCP Client"), "some-agent")

    def test_agent_process_names(self):
        self.assertEqual(agent_from_argv(["claude", "--resume"]), "claude")
        self.assertEqual(agent_from_argv(["/usr/lib/muse/muse", "--yolo"]), "muse")
        self.assertEqual(agent_from_argv(["node", "--no-warnings", "/usr/lib/node_modules/@openai/codex/bin/codex.js"]), "codex")
        self.assertEqual(agent_from_argv(["C:\\Tools\\gemini.cmd"]), "gemini")
        self.assertIsNone(agent_from_argv(["bash", "-c", "claude"]))
        self.assertIsNone(agent_from_argv([]))

    def test_session_gives_a_stable_id(self):
        os.environ["CLAUDE_CODE_SESSION_ID"] = "abc"
        a = detect()
        b = detect(client_info="claude-code")
        self.assertEqual((a.agent, a.role), ("claude", "agent"))
        self.assertEqual(a.id, b.id)
        self.assertRegex(a.id, r"^claude-[2-9a-z]{4}$")
        os.environ["CLAUDE_CODE_SESSION_ID"] = "other"
        self.assertNotEqual(detect().id, a.id)

    def test_client_info_beats_inherited_environment(self):
        os.environ["CLAUDE_CODE_SESSION_ID"] = "outer"
        os.environ["MUSE_SESSION_ID"] = "inner"
        ident = detect(client_info="tbh")
        self.assertEqual((ident.agent, ident.session), ("muse", "inner"))

    def test_people(self):
        # An Android app's account name (u0_a123) says nothing about the person. The account name is looked for in
        # USER, USERNAME and LOGNAME, then the account itself, so each is set here; the environment comes back after.
        android = {"USER": "u0_a123", "USERNAME": "u0_a123", "LOGNAME": "u0_a123"}
        with mock.patch.dict(os.environ, android), mock.patch("getpass.getuser", return_value="u0_a123"):
            os.environ.pop("CROSSTALK_USER", None)
            self.assertEqual(user_name({}), "user")
            self.assertEqual(user_name({"name": "Sam"}), "sam")
            os.environ["LOGNAME"] = "Sam"
            self.assertEqual(user_name({}), "sam")
        one = detect(config={"name": "sam"})
        self.assertEqual((one.role, one.name), ("user", "sam"))
        self.assertEqual(detect(config={"name": "sam"}).id, one.id)
        self.assertNotEqual(detect(config={"name": "sam"}, unique=True).id, one.id)

    def test_explicit_overrides(self):
        os.environ["CROSSTALK_ID"] = "Robot-1234"
        os.environ["CROSSTALK_NAME"] = "robot"
        ident = detect()
        self.assertEqual((ident.id, ident.name), ("robot-1234", "robot"))

    def test_default_channel_is_the_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "My Project"
            (proj / ".git").mkdir(parents=True)
            (proj / "src" / "deep").mkdir(parents=True)
            self.assertEqual(default_channel(str(proj / "src" / "deep")), "my-project")
            plain = Path(tmp) / "notes"
            plain.mkdir()
            self.assertEqual(default_channel(str(plain)), "notes")
            os.environ["CROSSTALK_CHANNEL"] = "#Shared"
            self.assertEqual(default_channel(str(plain)), "shared")
        os.environ.pop("CROSSTALK_CHANNEL")
        self.assertEqual(default_channel(str(Path.home())), "lobby")

    def test_claude_project_dir_wins_over_cwd(self):
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "api"
            proj.mkdir()
            os.environ["CLAUDE_PROJECT_DIR"] = str(proj)
            self.assertEqual(default_channel(), "api")


class WakePolicyTests(unittest.TestCase):
    def msg(self, **kw):
        m = {"id": 1, "from": "other-aaaa", "role": "agent", "type": "msg", "body": "x"}
        m.update(kw)
        return m

    def test_default_policy(self):
        me, name = "claude-2vpz", "claude"
        self.assertTrue(should_wake(self.msg(role="user"), me, name, 0))
        self.assertFalse(should_wake(self.msg(role="user", to=["muse"]), me, name, 0))
        self.assertFalse(should_wake(self.msg(), me, name, 0))
        self.assertTrue(should_wake(self.msg(to=["claude"]), me, name, 0))
        self.assertTrue(should_wake(self.msg(to=[me]), me, name, 0))
        self.assertTrue(should_wake(self.msg(to=["all"]), me, name, 0))
        self.assertFalse(should_wake(self.msg(**{"from": me}, role="user"), me, name, 0))
        self.assertFalse(should_wake(self.msg(type="topic", role="user"), me, name, 0))
        # Of the events, being given a role or losing it wakes the agent it's for.
        self.assertTrue(should_wake(self.msg(type="role", role="user", to=["claude"]), me, name, 0))
        self.assertFalse(should_wake(self.msg(type="role", role="user", to=["muse"]), me, name, 0))
        self.assertFalse(should_wake(self.msg(type="role", role="user", to=["claude"]), me, name, 0, policy="none"))

    def test_loop_guard_only_mutes_agents(self):
        me, name = "claude-2vpz", "claude"
        self.assertFalse(should_wake(self.msg(to=["claude"]), me, name, 31, limit=30))
        self.assertTrue(should_wake(self.msg(to=["claude"]), me, name, 30, limit=30))
        self.assertTrue(should_wake(self.msg(role="user"), me, name, 99, limit=30))

    def test_other_policies(self):
        me, name = "claude-2vpz", "claude"
        self.assertTrue(should_wake(self.msg(), me, name, 0, policy="all"))
        self.assertFalse(should_wake(self.msg(role="user"), me, name, 0, policy="none"))


if __name__ == "__main__":
    unittest.main()
