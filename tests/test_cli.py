import json
import os
import unittest
from pathlib import Path

from helpers import ASK_TO_ALLOW, TempHome, png_bytes, symlink, temp_folders

from crosstalk.identity import git_root
from crosstalk.store import Store
from crosstalk.util import tilde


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

    def test_agents_send_files_only_from_allowed_places(self):
        work = self.workdir("project/.git", "tmp", "outside")
        (work / "tmp" / "run.log").write_text("log\n")
        secret = work / "outside" / "id_ed25519"
        secret.write_text("secret\n")
        # Its own temp folder, so the test's, which holds everything here, isn't allowed.
        where = dict(CLAUDE_PROJECT_DIR=str(work / "project"), TMPDIR=str(work / "tmp"))
        bot = dict(CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent", **where)
        r = self.cli("send", "-c", "proj", "see", "-f", str(secret), **bot)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(r.stderr, f"crosstalk: can't attach {tilde(str(secret))}: agents can attach files from this "
                                   f"project ({tilde(str(work / 'project'))}), "
                                   f"{temp_folders(tilde(str(work / 'tmp')))} and crosstalk's own attachments. "
                                   f"{ASK_TO_ALLOW}\n")
        # A relative path is taken from the current folder, not the project.
        r = self.cli("send", "-c", "proj", "-f", "run.log", cwd=str(work / "tmp"), **bot)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("attached run.log", r.stdout)
        # People attach what they like.
        r = self.cli("send", "-c", "proj", "-f", str(secret), CROSSTALK_ID="sam-aaaa", CROSSTALK_ROLE="user", **where)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("attached id_ed25519", r.stdout)

    def test_agents_send_files_through_links_only_within_the_allowed_places(self):
        work = self.workdir("project/.git", "tmp", "outside")
        (work / "outside" / "id_ed25519").write_text("secret\n")
        bot = dict(CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent", CLAUDE_PROJECT_DIR=str(work / "project"),
                   TMPDIR=str(work / "tmp"))
        symlink(work / "outside" / "id_ed25519", work / "project" / "key.txt")
        r = self.cli("send", "-c", "proj", "-f", "key.txt", cwd=str(work / "project"), **bot)
        self.assertEqual(r.returncode, 2)
        self.assertIn("it leads elsewhere through a link", r.stderr)
        # A link to an allowed file attaches that file, under the link's name.
        (work / "project" / "real.png").write_bytes(png_bytes(30, 20))
        symlink(work / "project" / "real.png", work / "tmp" / "shot.png")
        r = self.cli("send", "-c", "proj", "-f", str(work / "tmp" / "shot.png"), **bot)
        self.assertEqual(r.returncode, 0, r.stderr)
        a = Store(self.home).messages("proj")[-1]["attachments"][0]
        self.assertEqual((a["name"], a["width"]), ("shot.png", 30))
        self.assertEqual(Path(a["path"]).read_bytes(), png_bytes(30, 20))

    def test_relative_attach_paths_are_ignored(self):
        # They'd be taken from the current folder, which the agent picks: `.` would allow wherever it goes.
        work = self.workdir("project/.git", "tmp", "outside")
        (work / "outside" / "id_ed25519").write_text("secret\n")
        bot = dict(CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent", CLAUDE_PROJECT_DIR=str(work / "project"),
                   TMPDIR=str(work / "tmp"))
        for value in (".", "./", os.pathsep.join(["keys", "."])):
            r = self.cli("send", "-c", "proj", "-f", "id_ed25519", cwd=str(work / "outside"),
                         CROSSTALK_ATTACH_PATHS=value, **bot)
            self.assertEqual(r.returncode, 2, value)
            self.assertNotIn("CROSSTALK_ATTACH_PATHS (", r.stderr)
        self.assertEqual(Store(self.home).messages("proj"), [])

    def test_a_project_outside_git(self):
        work = self.workdir("plain/sub", "tmp")
        if git_root(work) is not None:
            self.skipTest("the test's temp folder is in a git repo")
        plain = work / "plain"
        (plain / "sub" / "notes.txt").write_text("notes\n")
        bot = dict(CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent", TMPDIR=str(work / "tmp"))
        # Named by CLAUDE_PROJECT_DIR, the folder is the project.
        r = self.cli("send", "-c", "proj", "-f", "notes.txt", cwd=str(plain / "sub"), CLAUDE_PROJECT_DIR=str(plain),
                     **bot)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("attached notes.txt", r.stdout)
        # Only moved into, it isn't, and the refusal says why.
        r = self.cli("send", "-c", "proj", "-f", "notes.txt", cwd=str(plain / "sub"), **bot)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(r.stderr, f"crosstalk: can't attach {tilde(str(plain / 'sub' / 'notes.txt'))}: agents can "
                                   f"attach files from {temp_folders(tilde(str(work / 'tmp')))} and crosstalk's own "
                                   f"attachments. The current folder ({tilde(str(plain / 'sub'))}) isn't in a git "
                                   "repo, so it isn't your project when you run crosstalk send. crosstalk's send tool "
                                   f"can attach files from the project you were started in. {ASK_TO_ALLOW}\n")
        self.assertEqual(len(Store(self.home).messages("proj")), 1)

    def test_an_agent_moving_into_a_folder_doesnt_make_it_its_project(self):
        work = self.workdir("home/.ssh", "home/Dev/app/.git", "tmp")
        home = work / "home"
        (home / ".ssh" / "id_ed25519").write_text("secret\n")
        (home / "Dev" / "app" / "notes.txt").write_text("notes\n")
        # No CLAUDE_PROJECT_DIR, as in Claude Code's Bash tool. With HOME here, a git repo above the test's
        # folder is above the home folder too, so it doesn't count either.
        bot = dict(CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent", TMPDIR=str(work / "tmp"), HOME=str(home),
                   USERPROFILE=str(home))
        r = self.cli("send", "-c", "proj", "-f", "id_ed25519", cwd=str(home / ".ssh"), **bot)
        self.assertEqual(r.returncode, 2)
        # The note is only for a folder outside any git repo; above the test's folder there may be one.
        note = (f"The current folder (~{os.sep}.ssh) isn't in a git repo, so it isn't your project when you run "
                "crosstalk send. crosstalk's send tool can attach files from the project you were started in. "
                if git_root(work) is None else "")
        self.assertEqual(r.stderr, f"crosstalk: can't attach ~{os.sep}.ssh{os.sep}id_ed25519: agents can attach "
                                   f"files from {temp_folders(work / 'tmp', home)} and crosstalk's own attachments. "
                                   f"{note}{ASK_TO_ALLOW}\n")
        # In a git repo, the repo is the project.
        r = self.cli("send", "-c", "proj", "-f", "notes.txt", cwd=str(home / "Dev" / "app"), **bot)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("attached notes.txt", r.stdout)
        self.assertEqual(len(Store(self.home).messages("proj")), 1)

    def test_the_home_folder_by_another_name_is_still_the_home_folder(self):
        # On Android, /data/user/0 is /data/data under another name, which isn't a link. The home folder here
        # is a git repo (dotfiles), so moving into ~/.ssh by the other name would make the home folder the project.
        work = self.workdir("home/.git", "home/.ssh", "tmp")
        if not str(work).startswith("/data/data/") or not os.path.isdir("/data/user/0"):
            self.skipTest("only Android has a second name for its app folders")
        alias = Path("/data/user/0") / work.relative_to("/data/data")
        if not os.path.samefile(alias, work):
            self.skipTest("/data/user/0 isn't /data/data here")
        home = work / "home"
        (home / ".ssh" / "id_ed25519").write_text("secret\n")
        bot = dict(CROSSTALK_ID="bot-bbbb", CROSSTALK_ROLE="agent", TMPDIR=str(work / "tmp"), HOME=str(home),
                   USERPROFILE=str(home))
        for where in (home, alias / "home"):
            r = self.cli("send", "-c", "proj", "-f", "id_ed25519", cwd=str(where / ".ssh"), **bot)
            self.assertEqual(r.returncode, 2, r.stdout)
            self.assertIn(f"agents can attach files from {temp_folders(work / 'tmp', home)} and crosstalk's own "
                          "attachments.", r.stderr)
        self.assertEqual(Store(self.home).messages("proj"), [])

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

    def test_roles(self):
        muse = dict(CROSSTALK_ID="muse-mmmm", CROSSTALK_NAME="muse", CROSSTALK_ROLE="agent")
        sam = dict(CROSSTALK_ID="sam-aaaa", CROSSTALK_ROLE="user")
        self.cli("join", "proj", **muse)
        r = self.cli("role", "-c", "proj", **sam)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", "nobody has a role in #proj\n"))
        r = self.cli("role", "muse", "Reviewer", "Review", "the PRs.", "-c", "proj", **sam)
        self.assertEqual((r.returncode, r.stdout), (0, "muse is now reviewer in #proj; @reviewer reaches it\n"), r.stderr)
        r = self.cli("role", "muse", "reviewer", "Review the PRs.", "-c", "proj", **sam)
        self.assertEqual(r.stdout, "muse is reviewer in #proj already\n")
        self.assertEqual(self.cli("role", "-c", "proj", **sam).stdout, "muse  reviewer: Review the PRs.\n")
        self.assertEqual(self.cli("role", "@muse", "-c", "proj", **sam).stdout, "reviewer: Review the PRs.\n")
        self.assertEqual(json.loads(self.cli("role", "-c", "proj", "--json", **sam).stdout)["muse"]["brief"],
                         "Review the PRs.")
        # Named by id, the agent has its name's role, and that's the one to clear.
        self.assertEqual(self.cli("role", "muse-mmmm", "-c", "proj", **sam).stdout,
                         "reviewer: Review the PRs. (given to muse)\n")
        r = self.cli("role", "muse-mmmm", "--clear", "-c", "proj", **sam)
        self.assertEqual((r.returncode, r.stderr),
                         (2, "crosstalk: muse-mmmm's role in #proj is given to muse; clear that one\n"))
        line = next(x for x in self.cli("channels", **sam).stdout.splitlines() if x.startswith("#proj "))
        self.assertIn("roles: muse (reviewer)", line)
        rows = json.loads(self.cli("channels", "--json", **sam).stdout)
        self.assertEqual(next(r for r in rows if r["channel"] == "proj")["roles"], {"muse": "reviewer"})
        line = next(x for x in self.cli("who", **sam).stdout.splitlines() if x.startswith("muse-mmmm  online"))
        self.assertIn("]  #proj (reviewer)", line)
        rec = next(c for c in json.loads(self.cli("who", "--json", **sam).stdout) if c["id"] == "muse-mmmm")
        self.assertEqual(rec["roles"]["proj"]["name"], "reviewer")
        self.assertIn("role in #proj: reviewer: Review the PRs.\n", self.cli("whoami", **muse).stdout)
        self.assertIn("sam-aaaa gave muse the role reviewer in #proj: Review the PRs.",
                      self.cli("read", "-c", "proj", **muse).stdout)
        self.assertEqual(self.cli("send", "-c", "proj", "@reviewer have a look", **sam).stdout,
                         "sent #proj 2 as sam-aaaa to reviewer, muse\n")

        # Agents can see roles but not give them out.
        r = self.cli("role", "muse", "boss", "-c", "proj", **muse)
        self.assertEqual(r.returncode, 2)
        self.assertIn("only people give out roles", r.stderr)
        r = self.cli("role", "muse", "lead", "--clear", "-c", "proj", **sam)
        self.assertIn("give a role or --clear, not both", r.stderr)
        self.assertEqual(self.cli("role", "muse", "--clear", "-c", "proj", **sam).stdout,
                         "took away muse's role in #proj\n")
        self.assertEqual(self.cli("role", "muse", "--clear", "-c", "proj", **sam).stdout, "muse has no role in #proj\n")
        self.assertEqual(self.cli("role", "muse", "-c", "proj", **sam).stdout, "muse has no role in #proj\n")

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
