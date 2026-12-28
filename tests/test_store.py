import json
import multiprocessing
import os
import time
import unittest

from helpers import TempHome

from crosstalk.fmt import render_for_agent
from crosstalk.store import Store, Tailer, extract_mentions, next_streak
from crosstalk.util import CrosstalkError

A = {"id": "alice-aaaa", "name": "alice", "role": "user"}
B = {"id": "bot-bbbb", "name": "bot", "role": "agent"}


def _writer(home, n, tag):
    store = Store(home)
    for i in range(n):
        store.post("race", {"id": f"w{tag}-xxxx", "name": f"w{tag}", "role": "agent"}, f"{tag}:{i}")


class StoreTests(TempHome):
    def test_ids_count_up_per_channel(self):
        s = Store()
        self.assertEqual(s.post("one", A, "a")["id"], 1)
        self.assertEqual(s.post("one", A, "b")["id"], 2)
        self.assertEqual(s.post("two", A, "c")["id"], 1)
        self.assertEqual([m["body"] for m in s.messages("one")], ["a", "b"])
        self.assertEqual(s.channel_names(), ["one", "two"])

    def test_concurrent_writers_get_unique_gapless_ids(self):
        ctx = multiprocessing.get_context("spawn")
        procs = [ctx.Process(target=_writer, args=(self.home, 40, t)) for t in range(6)]
        for p in procs:
            p.start()
        for p in procs:
            p.join(60)
            self.assertEqual(p.exitcode, 0)
        ids = [m["id"] for m in Store().messages("race")]
        self.assertEqual(ids, list(range(1, 241)))

    def test_recovers_from_a_torn_last_line(self):
        s = Store()
        s.post("ch", A, "first")
        with open(s.channel_dir("ch") / "log.jsonl", "ab") as f:
            f.write(b'{"id": 2, "body": "half')
        m = s.post("ch", A, "after crash")
        self.assertEqual(m["id"], 2)
        self.assertEqual([x["body"] for x in s.messages("ch")], ["first", "after crash"])

    def test_validation(self):
        s = Store()
        with self.assertRaises(CrosstalkError):
            s.post("ch", A, "   ")
        with self.assertRaises(CrosstalkError):
            s.post("../etc", A, "x")
        with self.assertRaises(CrosstalkError):
            s.post("ch", A, "x" * (64 * 1024 + 1))
        with self.assertRaises(CrosstalkError):
            s.post("ch", A, "x", to=["bad name!"])

    def test_mentions_and_recipients(self):
        self.assertEqual(extract_mentions("hi @Muse-q9xe and @claude. mail a@b.com"), ["muse-q9xe", "claude"])
        m = Store().post("ch", A, "ping @claude", to=["@muse", "bot-bbbb,muse"])
        self.assertEqual(m["to"], ["muse", "bot-bbbb", "claude"])

    def test_mentions_dont_repeat_listed_clients(self):
        s = Store()
        # "@claude" names the listed claude-yv6y, so it isn't added again.
        m = s.post("ch", B, "@claude can you check this?", to=["claude-yv6y", "alice-aaaa"])
        self.assertEqual(m["to"], ["claude-yv6y", "alice-aaaa"])
        # The other way round: the listed name already covers the mentioned id.
        m = s.post("ch", B, "thanks @muse-q9xe", to=["muse"])
        self.assertEqual(m["to"], ["muse"])
        # Ids that aren't generated use the client record to find the name.
        s.save_client({"id": "reviewer", "name": "rita", "role": "agent"})
        m = s.post("ch", B, "@rita have a look", to=["reviewer"])
        self.assertEqual(m["to"], ["reviewer"])
        # Different names are still added.
        m = s.post("ch", B, "@muse see this", to=["claude-yv6y"])
        self.assertEqual(m["to"], ["claude-yv6y", "muse"])

    def test_unread_and_cursor(self):
        s = Store()
        s.post("ch", A, "one")
        s.post("ch", B, "mine")
        s.post("ch", A, "two")
        unread = s.unread(B["id"], ["ch"])
        self.assertEqual([m["body"] for m in unread], ["one", "two"])
        s.mark_read(B["id"], unread[:1])
        self.assertEqual([m["body"] for m in s.unread(B["id"], ["ch"])], ["two"])
        s.set_cursor("ch", B["id"], 1)  # never moves backwards
        self.assertEqual(s.get_cursor("ch", B["id"]), 1)
        s.mark_read(B["id"], unread)
        self.assertEqual(s.unread(B["id"], ["ch"]), [])

    def test_new_reader_skips_old_backlog(self):
        s = Store()
        s.post("ch", A, "old")
        log = s.channel_dir("ch") / "log.jsonl"
        lines = [json.loads(x) for x in log.read_text().splitlines()]
        lines[0]["ts"] = "2000-01-01T00:00:00.000Z"
        log.write_text("".join(json.dumps(x) + "\n" for x in lines))
        s.post("ch", A, "recent")
        self.assertEqual([m["body"] for m in s.unread("new-cccc", ["ch"])], ["recent"])

    def test_find_agent(self):
        s = Store()
        now = time.time()
        s.save_client({"id": "claude-aaaa", "name": "claude", "role": "agent", "connected": True, "last_seen": now})
        s.save_client({"id": "claude-bbbb", "name": "claude", "role": "agent", "connected": False, "last_seen": now})
        s.save_client({"id": "alice-aaaa", "name": "alice", "role": "user", "connected": True, "last_seen": now})
        # A name picks the connected agent; an id picks exactly.
        self.assertEqual(s.find_agent("@Claude")["id"], "claude-aaaa")
        self.assertEqual(s.find_agent("claude-bbbb")["id"], "claude-bbbb")
        with self.assertRaisesRegex(CrosstalkError, "isn't an agent"):
            s.find_agent("alice-aaaa")
        with self.assertRaisesRegex(CrosstalkError, "no agent called nobody"):
            s.find_agent("nobody")
        s.save_client({"id": "claude-bbbb", "name": "claude", "role": "agent", "connected": True, "last_seen": now})
        with self.assertRaisesRegex(CrosstalkError, "claude could be claude-aaaa, claude-bbbb; give the id"):
            s.find_agent("claude")

    def test_add_and_remove_agents(self):
        s = Store()
        s.save_client({"id": "bot-bbbb", "name": "bot", "role": "agent", "channels": ["proj"],
                       "connected": True, "last_seen": time.time()})
        s.post("dev", A, "before the agent came")
        ev = s.add_member("dev", B["id"], A)
        self.assertEqual((ev["type"], ev["from"], ev["body"]), ("add", A["id"], B["id"]))
        self.assertEqual(s.get_client(B["id"])["channels"], ["proj", "dev"])
        # As when it joins by itself, the agent finds the last few minutes unread.
        self.assertEqual([m["id"] for m in s.unread(B["id"], ["dev"])], [1, 2])
        self.assertEqual(render_for_agent(ev, B["id"], B["name"]).split(": ", 1)[1],
                         "alice-aaaa added bot-bbbb to #dev")
        self.assertIsNone(s.add_member("dev", B["id"], A))
        self.assertEqual(s.last_id("dev"), 2)  # nothing posted for a repeat

        ev = s.remove_member("dev", B["id"], A)
        self.assertEqual(ev["type"], "remove")
        self.assertEqual(s.get_client(B["id"])["channels"], ["proj"])
        self.assertIsNone(s.remove_member("dev", B["id"], A))
        with self.assertRaisesRegex(CrosstalkError, "no client"):
            s.add_member("dev", "gone-gggg", A)

    def test_adding_an_agent_back_skips_what_it_missed(self):
        s = Store()
        s.save_client({"id": "bot-bbbb", "name": "bot", "role": "agent", "channels": [],
                       "connected": True, "last_seen": time.time()})
        s.post("dev", A, "seen")
        s.set_cursor("dev", B["id"], 1)
        s.post("dev", A, "while it was away")
        log = s.channel_dir("dev") / "log.jsonl"
        lines = [json.loads(x) for x in log.read_text().splitlines()]
        for line in lines:
            line["ts"] = "2000-01-01T00:00:00.000Z"
        log.write_text("".join(json.dumps(x) + "\n" for x in lines))
        s.add_member("dev", B["id"], A)
        self.assertEqual([m["type"] for m in s.unread(B["id"], ["dev"])], ["add"])

    def test_roles(self):
        s = Store()
        now = time.time()
        for rec in ({"id": "muse-mmmm", "name": "muse", "role": "agent"},
                    {"id": "claude-cccc", "name": "claude", "role": "agent"},
                    {"id": "claude-dddd", "name": "claude", "role": "agent"}, A):
            s.save_client(dict(rec, channels=["dev"], connected=True, last_seen=now))
        # Given to a name, a role covers every agent with it. The name is tidied, the brief kept on one line.
        ev = s.set_role("dev", "@Muse", "Code Reviewer", "  Review the\n PRs.  ", A)
        self.assertEqual((ev["type"], ev["from"], ev["body"], ev["to"], ev["role_name"], ev["brief"]),
                         ("role", A["id"], "muse", ["muse"], "code-reviewer", "Review the PRs."))
        self.assertEqual(render_for_agent(ev, "muse-mmmm", "muse").split(": ", 1)[1],
                         "alice-aaaa gave muse the role code-reviewer in #dev: Review the PRs.")
        self.assertEqual(s.role_of("dev", "muse-mmmm", "muse")["name"], "code-reviewer")
        self.assertIsNone(s.role_of("other", "muse-mmmm", "muse"))
        # The same again changes nothing; a new brief does.
        self.assertIsNone(s.set_role("dev", "muse", "code-reviewer", "Review the PRs.", A))
        self.assertEqual(s.set_role("dev", "muse", "code-reviewer", "", A)["role_name"], "code-reviewer")
        self.assertNotIn("brief", s.history("dev", 1)[0])
        # Given to an id, a role is for that session only, and wins over one for its name.
        s.set_role("dev", "claude", "builder", "", A)
        s.set_role("dev", "claude-dddd", "tester", "Run the tests.", A)
        self.assertEqual(s.role_of("dev", "claude-cccc", "claude")["name"], "builder")
        self.assertEqual(s.role_of("dev", "claude-dddd", "claude"),
                         {"name": "tester", "brief": "Run the tests.", "set_by": A["id"],
                          "set_at": s.roles("dev")["claude-dddd"]["set_at"], "agent": "claude-dddd"})
        self.assertEqual(s.client_roles(s.get_client("claude-dddd"))["dev"]["name"], "tester")
        self.assertEqual(sorted(s.roles("dev")), ["claude", "claude-dddd", "muse"])
        # Asked about by id, an agent has its name's role unless it has its own.
        self.assertEqual(s.effective_role("dev", "claude-cccc")["agent"], "claude")
        self.assertEqual(s.effective_role("dev", "claude-dddd")["name"], "tester")
        self.assertIsNone(s.effective_role("dev", "nobody-1234"))

        # @role and to: role bring in the holders, right after the role, which stays.
        m = s.post("dev", A, "@code-reviewer have a look")
        self.assertEqual(m["to"], ["code-reviewer", "muse"])
        # claude-dddd has a role of its own, so the name's role reaches the other claude only.
        m = s.post("dev", A, "go", to=["builder", "muse"])
        self.assertEqual(m["to"], ["builder", "claude-cccc", "muse"])
        self.assertEqual(s.post("dev", A, "@tester @claude-dddd")["to"], ["tester", "claude-dddd"])
        # Only in the channel the role is in.
        self.assertEqual(s.post("elsewhere", A, "@builder hi")["to"], ["builder"])

        # Taking a role away; there's nothing to take a second time.
        ev = s.set_role("dev", "claude-dddd", None, None, A)
        self.assertEqual((ev["type"], ev["body"], ev["to"]), ("role", "claude-dddd", ["claude-dddd"]))
        self.assertNotIn("role_name", ev)
        self.assertEqual(render_for_agent(ev, "claude-dddd", "claude").split(": ", 1)[1],
                         "alice-aaaa took away claude-dddd's role in #dev")
        self.assertIsNone(s.set_role("dev", "claude-dddd", None, None, A))
        self.assertIsNone(s.set_role("nowhere", "claude", None, None, A))
        self.assertEqual(s.role_of("dev", "claude-dddd", "claude")["name"], "builder")
        self.assertEqual(s.post("dev", A, "@builder hi")["to"], ["builder", "claude"])
        # A role named like one of a client's ids still counts as a mention of its own.
        s.set_role("dev", "muse", "claude-team", "", A)
        self.assertEqual(s.post("dev", A, "@claude-team and @claude sync up")["to"], ["claude-team", "muse", "claude"])
        self.assertEqual(s.post("dev", A, "@claude and @claude-team")["to"], ["claude", "claude-team", "muse"])

    def test_role_mistakes(self):
        s = Store()
        now = time.time()
        for rec in ({"id": "muse-mmmm", "name": "muse", "role": "agent"}, A):
            s.save_client(dict(rec, channels=["dev"], connected=True, last_seen=now))
        for agent, role, brief, error in [
            ("nobody", "reviewer", "", "no agent called nobody has connected"),
            ("alice", "reviewer", "", "alice isn't an agent; roles are for agents"),
            ("muse", "  !! ", "", "give the role a name"),
            ("muse", "all", "", "@all addresses everyone"),
            ("muse", "Alice", "", r"alice is a client's name \(alice-aaaa\)"),
            ("muse", "muse-mmmm", "", "muse-mmmm is a client's name"),
            ("muse", "reviewer", "x" * 501, "keep the brief under 500 characters"),
            ("", "reviewer", "", "name the agent"),
            ("bad name!", "reviewer", "", "invalid agent"),
        ]:
            with self.assertRaisesRegex(CrosstalkError, error):
                s.set_role("dev", agent, role, brief, A)
        with self.assertRaisesRegex(CrosstalkError, "muse isn't in #deb; add it to the channel first"):
            s.set_role("deb", "muse", "reviewer", "", A)
        self.assertFalse(s.channel_exists("deb"))
        self.assertEqual(s.roles("dev"), {})
        self.assertFalse(s.channel_exists("dev"))  # nothing was made for a mistake

    def test_clear_keeps_numbering_and_tailer_follows(self):
        s = Store()
        for i in range(3):
            s.post("ch", A, f"m{i}")
        t = Tailer(s, "ch")
        self.assertEqual(t.poll(), [])
        self.assertEqual(s.clear("ch"), 3)
        self.assertEqual(s.messages("ch"), [])
        self.assertEqual(s.post("ch", A, "after")["id"], 4)
        self.assertEqual([m["body"] for m in t.poll()], ["after"])
        self.assertTrue(any((s.channel_dir("ch") / "archive").iterdir()))

    def test_history_and_get_message(self):
        s = Store()
        for i in range(1, 6):
            s.post("ch", A, f"m{i}")
        self.assertEqual([m["id"] for m in s.history("ch", limit=2)], [4, 5])
        self.assertEqual([m["id"] for m in s.history("ch", limit=2, before=3)], [1, 2])
        self.assertEqual(s.get_message("ch", 3)["body"], "m3")
        self.assertIsNone(s.get_message("ch", 9))

    def test_clients_online_and_prune(self):
        s = Store()
        now = time.time()
        s.save_client({"id": "on-aaaa", "name": "on", "connected": True, "last_seen": now})
        s.save_client({"id": "stale-aaaa", "name": "stale", "connected": True, "last_seen": now - 120})
        s.save_client({"id": "gone-aaaa", "name": "gone", "connected": False, "last_seen": now - 30 * 86400})
        online = {c["id"]: c["online"] for c in s.clients()}
        self.assertEqual(online, {"gone-aaaa": False, "on-aaaa": True, "stale-aaaa": False})
        self.assertEqual(s.prune(7), ["gone-aaaa"])

    def test_agent_streak(self):
        s = Store()
        for _ in range(3):
            s.post("ch", B, "agent talk")
        self.assertEqual(s.agent_streak("ch"), 3)
        s.post("ch", A, "human")
        self.assertEqual(s.agent_streak("ch"), 0)
        self.assertEqual(next_streak(5, {"type": "resume"}), 0)

    def test_store_folder_is_private(self):
        if os.name != "posix":
            self.skipTest("POSIX permissions")
        sub = os.path.join(self.home, "fresh")
        Store(sub)
        self.assertEqual(os.stat(sub).st_mode & 0o777, 0o700)


if __name__ == "__main__":
    unittest.main()
