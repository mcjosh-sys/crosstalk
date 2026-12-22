import errno
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from helpers import ASK_TO_ALLOW, TempHome, jpeg_header, png_bytes, symlink

from crosstalk import files as crosstalk_files
from crosstalk.files import (FILE_RE, AttachPolicy, attach_paths, display_name, human_size, image_info, kind,
                             project_root, stored_name, system_temp_root, temp_root)
from crosstalk.fmt import render, render_for_agent
from crosstalk.store import Store
from crosstalk.util import CrosstalkError, tilde

A = {"id": "alice-aaaa", "name": "alice", "role": "user"}


class FileNameTests(unittest.TestCase):
    def test_names(self):
        self.assertEqual(display_name("../../etc/pass\x00wd"), "passwd")
        self.assertEqual(display_name(r"C:\Users\me\shot.png"), "shot.png")
        self.assertEqual(display_name(""), "file")
        stored = stored_name("Résumé final (2).PDF")
        self.assertRegex(stored, FILE_RE)
        self.assertTrue(stored.endswith("-Resume-final-2.PDF"), stored)
        self.assertRegex(stored_name("..."), FILE_RE)
        self.assertRegex(stored_name("日本語"), FILE_RE)
        self.assertNotEqual(stored_name("a.txt"), stored_name("a.txt"))

    def test_sizes_and_kinds(self):
        self.assertEqual(human_size(1), "1 byte")
        self.assertEqual(human_size(1536), "1.5 KB")
        self.assertEqual(human_size(25 * 1024 * 1024), "25 MB")
        self.assertEqual(kind({"type": "image/png", "name": "a.png"}), "image")
        self.assertEqual(kind({"type": "application/octet-stream", "name": "build.log"}), "text")
        self.assertEqual(kind({"type": "image/svg+xml", "name": "logo.svg"}), "file")
        self.assertEqual(kind({"type": "application/pdf", "name": "spec.pdf"}), "file")


class ImageInfoTests(TempHome):
    def write(self, name, data):
        path = Path(self.home, name)
        path.write_bytes(data)
        return path

    def test_reads_image_sizes(self):
        self.assertEqual(image_info(self.write("a.png", png_bytes(30, 20))), ("image/png", 30, 20))
        self.assertEqual(image_info(self.write("a.gif", b"GIF89a" + struct.pack("<HH", 64, 48) + b"\x00" * 8)),
                         ("image/gif", 64, 48))
        self.assertEqual(image_info(self.write("a.jpg", jpeg_header(400, 300))), ("image/jpeg", 400, 300))
        # A phone photo stored sideways reports the size it's shown at.
        self.assertEqual(image_info(self.write("b.jpg", jpeg_header(400, 300, orientation=6))), ("image/jpeg", 300, 400))
        vp8x = b"RIFF" + b"\x00" * 4 + b"WEBPVP8X" + b"\x00" * 8 + (639).to_bytes(3, "little") + (479).to_bytes(3, "little")
        self.assertEqual(image_info(self.write("a.webp", vp8x)), ("image/webp", 640, 480))
        # Lossy and lossless WebP put the size in their own headers (scale bits and all).
        vp8 = b"RIFF" + b"\x00" * 4 + b"WEBPVP8 " + b"\x00" * 4 + b"\x00\x00\x00\x9d\x01\x2a" + struct.pack("<HH", 333 | 0x4000, 177)
        self.assertEqual(image_info(self.write("b.webp", vp8)), ("image/webp", 333, 177))
        bits = (333 - 1) | ((177 - 1) << 14)
        vp8l = b"RIFF" + b"\x00" * 4 + b"WEBPVP8L" + b"\x00" * 4 + b"\x2f" + bits.to_bytes(4, "little")
        self.assertEqual(image_info(self.write("c.webp", vp8l)), ("image/webp", 333, 177))
        self.assertIsNone(image_info(self.write("fake.png", b"<svg onload=alert(1)>")))
        self.assertIsNone(image_info(self.write("cut.jpg", b"\xff\xd8\xff\xe0\x00")))


class AttachmentTests(TempHome):
    def setUp(self):
        super().setUp()
        self.src = Path(self.home, "src")
        self.src.mkdir()

    def file(self, name, data=b"hello\n"):
        path = self.src / name
        path.write_bytes(data)
        return path

    def test_post_with_files(self):
        s = Store()
        shot = self.file("shot.png", png_bytes(30, 20))
        log = self.file("build output.log")
        m = s.post("proj", A, "look", files=[shot, (log, "build.log")])
        a, b = m["attachments"]
        self.assertEqual((a["name"], a["type"], a["width"], a["height"], a["size"]), ("shot.png", "image/png", 30, 20,
                                                                                    shot.stat().st_size))
        self.assertEqual((b["name"], b["type"]), ("build.log", "text/plain"))
        # Copied into the channel's files folder; the originals stay put.
        self.assertTrue(shot.exists())
        self.assertEqual(Path(a["path"]).parent, Path(self.home, "channels", "proj", "files").resolve())
        self.assertEqual(Path(a["path"]).read_bytes(), shot.read_bytes())
        self.assertEqual(s.file_path("proj", a["file"]).resolve(), Path(a["path"]))
        self.assertEqual(s.messages("proj")[0]["attachments"], m["attachments"])
        # A file alone is a message; nothing at all isn't.
        self.assertEqual(s.post("proj", A, "", files=[log])["body"], "")
        with self.assertRaisesRegex(CrosstalkError, "empty"):
            s.post("proj", A, "  ")

    def test_moving_files(self):
        s = Store()
        tmp = self.file("upload-token")
        m = s.post("proj", A, "x", files=[(tmp, "notes.txt")], move_files=True)
        self.assertFalse(tmp.exists())
        self.assertEqual(Path(m["attachments"][0]["path"]).read_text(), "hello\n")

    def test_open_files(self):
        # What AttachPolicy.opened gives: the file it opened, attached under the name the agent used.
        s = Store()
        with open(self.file("real.png", png_bytes(30, 20)), "rb") as f:
            m = s.post("proj", A, "x", files=[(f, "shot.png")])
            self.assertFalse(f.closed)
        a = m["attachments"][0]
        self.assertEqual((a["name"], a["width"], a["file"].endswith("-shot.png")), ("shot.png", 30, True))
        self.assertEqual(Path(a["path"]).read_bytes(), png_bytes(30, 20))
        os.environ["CROSSTALK_MAX_FILE_MB"] = "0.001"
        with open(self.file("big.bin", b"x" * 2000), "rb") as f:
            with self.assertRaisesRegex(CrosstalkError, "^huge.bin is 2.0 KB and the limit is 1.0 KB"):
                s.post("proj", A, "x", files=[(f, "huge.bin")])

    def test_refuses_what_cant_be_attached(self):
        s = Store()
        with self.assertRaisesRegex(CrosstalkError, "no file at"):
            s.post("proj", A, "x", files=[self.src / "missing.png"])
        with self.assertRaisesRegex(CrosstalkError, "is a folder"):
            s.post("proj", A, "x", files=[self.src])
        with self.assertRaisesRegex(CrosstalkError, "up to 10"):
            s.post("proj", A, "x", files=[self.file(f"{i}.txt") for i in range(11)])
        os.environ["CROSSTALK_MAX_FILE_MB"] = "0.001"
        with self.assertRaisesRegex(CrosstalkError, "limit is 1.0 KB"):
            s.post("proj", A, "x", files=[self.file("big.bin", b"x" * 2000)])
        # Nothing was posted, and a refused message leaves no files behind.
        with self.assertRaisesRegex(CrosstalkError, "characters"):
            s.post("proj", A, "x" * 70000, files=[self.file("ok.txt")])
        self.assertEqual(s.messages("proj"), [])
        self.assertFalse(Path(self.home, "channels", "proj", "files").exists()
                         and any(Path(self.home, "channels", "proj", "files").iterdir()))

    def test_file_path_only_finds_attachments(self):
        s = Store()
        m = s.post("proj", A, "x", files=[self.file("a.txt")])
        for bad in ("../meta.json", "log.jsonl", m["attachments"][0]["file"] + "/..", "aaaaaaaaaa-missing.txt"):
            with self.assertRaises(CrosstalkError, msg=bad):
                s.file_path("proj", bad)
        with self.assertRaises(CrosstalkError):
            s.file_path("../proj", m["attachments"][0]["file"])

    def test_rendering(self):
        s = Store()
        m = s.post("proj", A, "", files=[self.file("shot.png", png_bytes(30, 20))])
        path = m["attachments"][0]["path"]
        self.assertIn(f"Attached: shot.png (image/png, 30x20, {human_size(m['attachments'][0]['size'])}) at {path}",
                      render_for_agent(m, "bot-bbbb", "bot"))
        line = render(m)
        self.assertIn("shot.png (image/png, 30x20", line)
        self.assertTrue(line.split("\n")[0].endswith(":"))


class AttachPolicyTests(unittest.TestCase):
    """Where agents may attach files from, with every place given rather than looked up."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        for name in ("store/channels/proj/files", "project/src", "tmp", "outside"):
            (self.root / name).mkdir(parents=True)
        self.store, self.project, self.temp = self.root / "store", self.root / "project", self.root / "tmp"
        self.secret = self.root / "outside" / "id_ed25519"
        self.secret.write_text("secret\n")
        self.policy = AttachPolicy(self.store, project=self.project, temp=self.temp)
        # Only repos inside the test's folder count, so one above it (a dotfiles repo in ~) changes nothing.
        patcher = mock.patch("crosstalk.files.git_root", self.git_root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def git_root(self, path):
        for p in (path, *path.parents):
            if (p / ".git").exists():
                return p
            if p == self.root:
                break
        return None

    def refused(self, policy, path, base=None) -> str:
        with self.assertRaises(CrosstalkError, msg=str(path)) as cm:
            policy.check(path, base)
        return str(cm.exception)

    def open_refused(self, paths, policy=None) -> str:
        with self.assertRaises(CrosstalkError, msg=str(paths)) as cm:
            with (policy or self.policy).opened(paths):
                pass
        return str(cm.exception)

    def read(self, paths, policy=None) -> list:
        with (policy or self.policy).opened(paths) as files:
            return [(f.read(), name) for f, name in files]

    def test_allowed_places(self):
        p = self.policy
        self.assertEqual(p.check(self.project / "src" / "app.py"), (self.project / "src" / "app.py", "app.py"))
        self.assertEqual(p.check(self.project), (self.project, "project"))
        self.assertEqual(p.check(self.temp / "run.log"), (self.temp / "run.log", "run.log"))
        self.assertEqual(p.check("src/app.py", base=self.project), (self.project / "src" / "app.py", "app.py"))
        attached = self.store / "channels" / "proj" / "files" / "abcdefghjk-shot.png"
        self.assertEqual(p.check(attached), (attached, "abcdefghjk-shot.png"))
        # CROSSTALK_ATTACH_PATHS can list folders and single files.
        extra = AttachPolicy(self.store, extra=[self.root / "outside"])
        self.assertEqual(extra.check(self.secret), (self.secret, "id_ed25519"))
        self.assertEqual(AttachPolicy(self.store, extra=[self.secret]).check(self.secret)[0], self.secret)
        self.refused(AttachPolicy(self.store, extra=[self.secret]), self.root / "outside" / "other")

    def test_refuses_everything_else(self):
        text = self.refused(self.policy, self.secret)
        self.assertEqual(text, f"can't attach {tilde(str(self.secret))}: agents can attach files from this project "
                               f"({tilde(str(self.project))}), the temp folder ({tilde(str(self.temp))}) and "
                               f"crosstalk's own attachments. {ASK_TO_ALLOW}")
        # Whether a file is there makes no difference.
        missing = self.root / "outside" / "id_rsa"
        self.assertEqual(self.refused(self.policy, missing), text.replace("id_ed25519", "id_rsa", 1))
        self.refused(self.policy, self.project / ".." / "outside" / "id_ed25519")
        self.refused(self.policy, "../outside/id_ed25519", base=self.project)
        self.refused(self.policy, self.root / "project-other" / "x")  # a name that starts the same
        # Without a project or a temp folder, the error leaves them out.
        self.assertEqual(self.refused(AttachPolicy(self.store, temp=self.temp), self.secret),
                         f"can't attach {tilde(str(self.secret))}: agents can attach files from the temp folder "
                         f"({tilde(str(self.temp))}) and crosstalk's own attachments. {ASK_TO_ALLOW}")
        self.assertIn("files from crosstalk's own attachments.", self.refused(AttachPolicy(self.store), self.secret))
        # A note goes before the request to the user.
        self.assertTrue(self.refused(AttachPolicy(self.store, note="Here's why."), self.secret).endswith(
            f"crosstalk's own attachments. Here's why. {ASK_TO_ALLOW}"))

    def test_the_store_is_private(self):
        # Even with the store inside the project, only its attachments can be attached.
        policy = AttachPolicy(self.store, project=self.root, extra=[self.store])
        ch = self.store / "channels" / "proj"
        for path in (self.store, self.store / "web.json", self.store / "config.json",
                     self.store / "clients" / "claude-aaaa.json", self.store / "uploads" / "abc123",
                     ch / "meta.json", ch / "log.jsonl", ch / "cursors" / "claude-aaaa", ch / "archive" / "log-1.jsonl",
                     ch / "files", ch / "files" / "not-an-attachment.txt", ch / "files" / "abcdefghjk-x" / "y",
                     self.store / "channels" / "BAD NAME" / "files" / "abcdefghjk-shot.png"):
            self.assertEqual(self.refused(policy, path), f"can't attach {tilde(str(path))}: crosstalk's store folder "
                                                         "is private, apart from files already attached to messages")
        attached = ch / "files" / "abcdefghjk-shot.png"
        self.assertEqual(policy.check(attached)[0], attached)
        self.assertEqual(policy.check(self.root / "outside" / "id_ed25519")[0], self.secret)

    def test_links_are_followed(self):
        link = self.project / "key.txt"
        symlink(self.secret, link)
        self.assertEqual(self.refused(self.policy, "key.txt", base=self.project),
                         f"can't attach {tilde(str(link))}: it leads elsewhere through a link, and agents can attach "
                         f"files from this project ({tilde(str(self.project))}), the temp folder "
                         f"({tilde(str(self.temp))}) and crosstalk's own attachments. {ASK_TO_ALLOW}")
        # A linked folder, and a link into the store.
        symlink(self.root / "outside", self.project / "docs")
        self.refused(self.policy, self.project / "docs" / "id_ed25519")
        (self.store / "web.json").write_text("{}")
        symlink(self.store / "web.json", self.project / "web.json")
        self.assertIn("store folder is private", self.refused(self.policy, self.project / "web.json"))
        # A link to an allowed file attaches the file, under the link's name.
        (self.project / "src" / "real.png").write_bytes(b"x")
        symlink(self.project / "src" / "real.png", self.temp / "shot.png")
        self.assertEqual(self.policy.check(self.temp / "shot.png"), (self.project / "src" / "real.png", "shot.png"))
        self.assertEqual(self.read([self.temp / "shot.png"]), [(b"x", "shot.png")])
        # The error never says where a link leads: not for a path outside the allowed places, and not where a
        # chain of links that starts in them ends up, which could tell what's outside.
        symlink(self.secret, self.root / "outside" / "key")
        self.assertNotIn("leads", self.refused(self.policy, self.root / "outside" / "key"))
        (self.root / "outside" / "vault").mkdir()
        symlink(self.root / "outside" / "vault" / "key", self.root / "outside" / "hop")
        symlink(self.root / "outside" / "hop", self.project / "probe")
        text = self.refused(self.policy, self.project / "probe")
        self.assertIn("it leads elsewhere through a link", text)
        self.assertNotIn(tilde(str(self.root / "outside")), text)

    def test_store_by_another_spelling(self):
        upper = self.root / "STORE"
        if not upper.exists():
            self.skipTest("this filesystem tells upper and lower case apart")
        self.assertIn("store folder is private",
                      self.refused(AttachPolicy(self.store, project=self.root), upper / "web.json"))

    def test_paths_compare_ignoring_case_where_the_platform_does(self):
        # As on Windows. Neither folder exists, so the store can't be matched by identity instead, and resolving
        # can't change the case either.
        later = self.root / "later"
        policy = AttachPolicy(later / "store", project=later / "project")

        def lower(path):
            return os.fspath(path).lower()
        with mock.patch("crosstalk.files.os.path.normcase", lower):
            path = self.root / "LATER" / "Project" / "app.py"
            self.assertEqual(policy.check(path), (path, "app.py"))
            self.assertIn("store folder is private", self.refused(policy, self.root / "Later" / "STORE" / "web.json"))

    def test_link_loops(self):
        symlink(self.project / "loop-b", self.project / "loop-a")
        symlink(self.project / "loop-a", self.project / "loop-b")
        for path in (self.project / "loop-a", self.project / "loop-a" / "x"):
            text = f"can't attach {tilde(str(path))}: its links go round in a loop"
            self.assertEqual(self.refused(self.policy, path), text)
            self.assertEqual(self.open_refused([path]), text)
        # Windows with Python 3.12 or later can say a path through a looping folder isn't there; the folder says why.
        stat = os.stat

        def missing_through_a_loop(p, *args, **kwargs):
            if Path(p).parent.name in ("loop-a", "loop-b"):  # Windows resolves loop-a/x to loop-b/x
                raise FileNotFoundError(errno.ENOENT, "No such file or directory", str(p))
            return stat(p, *args, **kwargs)
        with mock.patch("crosstalk.files.os.stat", missing_through_a_loop):
            path = self.project / "loop-a" / "x"
            self.assertEqual(self.refused(self.policy, path),
                             f"can't attach {tilde(str(path))}: its links go round in a loop")
        # Outside the allowed places, it's refused like anything else there.
        symlink(self.root / "outside" / "loop-b", self.root / "outside" / "loop-a")
        symlink(self.root / "outside" / "loop-a", self.root / "outside" / "loop-b")
        self.assertIn("agents can attach files from", self.refused(self.policy, self.root / "outside" / "loop-a"))

    def test_places_known_by_a_link(self):
        # A project given by a link, as a CLAUDE_PROJECT_DIR can be: paths through the link get the same answers as
        # paths in the folder it leads to.
        link = self.root / "link"
        symlink(self.project, link)
        policy = AttachPolicy(self.store, project=link, temp=self.temp)
        self.assertEqual(policy.project, self.project)
        symlink(self.project / "loop-b", self.project / "loop-a")
        symlink(self.project / "loop-a", self.project / "loop-b")
        path = link / "loop-a"
        text = f"can't attach {tilde(str(path))}: its links go round in a loop"
        self.assertEqual(self.refused(policy, path), text)
        self.assertEqual(self.open_refused([path], policy), text)
        symlink(self.secret, self.project / "key.txt")
        self.assertEqual(self.refused(policy, link / "key.txt"),
                         f"can't attach {tilde(str(link / 'key.txt'))}: it leads elsewhere through a link, and agents "
                         f"can attach files from this project ({tilde(str(self.project))}), the temp folder "
                         f"({tilde(str(self.temp))}) and crosstalk's own attachments. {ASK_TO_ALLOW}")
        (self.project / "src" / "app.py").write_bytes(b"app\n")
        self.assertEqual(self.read([link / "src" / "app.py"], policy), [(b"app\n", "app.py")])
        # Another name that doesn't lead into the places doesn't count.
        symlink(self.secret, self.root / "outside" / "key")
        other = AttachPolicy(self.store, project=self.project, aliases=[self.root / "outside"])
        self.assertNotIn("leads elsewhere", self.refused(other, self.root / "outside" / "key"))

    def test_here_knows_the_folders_by_the_names_given(self):
        project, temp = self.root / "project-link", self.root / "tmp-link"
        symlink(self.project, project)
        symlink(self.temp, temp)
        symlink(self.secret, self.temp / "key")
        env = {"CLAUDE_PROJECT_DIR": str(project), "CROSSTALK_ATTACH_PATHS": ""}
        with mock.patch.dict(os.environ, env), mock.patch.object(tempfile, "tempdir", str(temp)):
            policy = AttachPolicy.here(self.store)
        self.assertEqual((policy.project, policy.temp), (self.project, self.temp))
        for path in (temp / "key", project / ".." / "tmp-link" / "key"):
            self.assertIn("it leads elsewhere through a link, and agents can attach files from this project",
                          self.refused(policy, path))

    def test_opening_files(self):
        (self.project / "src" / "app.py").write_bytes(b"print(1)\n")
        (self.temp / "run.log").write_bytes(b"log\n")
        self.assertEqual(self.read([self.project / "src" / "app.py", self.temp / "run.log"]),
                         [(b"print(1)\n", "app.py"), (b"log\n", "run.log")])
        with self.policy.opened([self.temp / "run.log"]) as files:
            f = files[0][0]
        self.assertTrue(f.closed)
        # Every path is checked before any file is opened, so a refusal comes before a missing file.
        missing = self.project / "missing.txt"
        self.assertIn("agents can attach files from", self.open_refused([missing, self.secret]))
        self.assertEqual(self.open_refused([missing]), f"there's no file at {missing}")
        self.assertEqual(self.open_refused([self.project / "src" / "app.py" / "x"]),
                         f"there's no file at {self.project / 'src' / 'app.py' / 'x'}")
        self.assertEqual(self.open_refused([self.project / "src"]),
                         f"{self.project / 'src'} is a folder; attach the files in it instead")
        self.assertEqual(self.open_refused([self.secret] * 11), "that's 11 files and a message takes up to 10")
        try:
            os.mkfifo(self.temp / "pipe")
        except (AttributeError, OSError):
            pass  # no named pipes here
        else:
            self.assertEqual(self.open_refused([self.temp / "pipe"]),
                             f"can't attach {tilde(str(self.temp / 'pipe'))}: it isn't a regular file")

    def swapped_after_check(self, swap):
        """Patch the policy so swap() runs right after each check, like a process racing it."""
        check = AttachPolicy.check

        def check_then_swap(policy, path, base=None):
            result = check(policy, path, base)
            swap()
            return result
        return mock.patch.object(AttachPolicy, "check", check_then_swap)

    def test_a_link_swapped_in_after_the_check_is_refused(self):
        # Opening folder by folder (Linux, macOS); opening, then asking where the open file is (Windows); and
        # opening, then following the path again, where neither works.
        ways = [("by folder", {"_WALK": crosstalk_files._WALK}), ("where it is", {"_WALK": False}),
                ("by name", {"_WALK": False, "_where": lambda fd: None})]
        for i, (way, patches) in enumerate(ways):
            with self.subTest(way), mock.patch.multiple("crosstalk.files", **patches):
                plain = self.temp / f"plain-{i}.txt"
                plain.write_text("plain\n")

                def swap_file():
                    plain.unlink()
                    symlink(self.secret, plain)
                with self.swapped_after_check(swap_file):
                    self.assertEqual(self.open_refused([plain]), f"can't attach {tilde(str(plain))}: it, or a "
                                                                 "folder above it, became a link while crosstalk "
                                                                 "was opening it")
                # A folder above it, swapped for a link to a folder outside with a file of the same name in it.
                folder = self.project / f"keys-{i}"
                folder.mkdir()
                (folder / "id_ed25519").write_text("decoy\n")

                def swap_folder():
                    folder.rename(folder.with_name(folder.name + ".bak"))
                    symlink(self.root / "outside", folder)
                with self.swapped_after_check(swap_folder):
                    self.assertIn("became a link while crosstalk was opening it",
                                  self.open_refused([folder / "id_ed25519"]))
                # Without a swap, the same file opens.
                (self.temp / "run.log").write_bytes(b"log\n")
                self.assertEqual(self.read([self.temp / "run.log"]), [(b"log\n", "run.log")])

    def test_opening_in_one_call_where_the_system_refuses_links(self):
        # On macOS 11 and later, with Python 3.10 or later, a file is opened with O_NOFOLLOW_ANY, which fails with
        # ELOOP on a link anywhere in the path, and which macOS refuses together with O_NOFOLLOW (EINVAL). Acted out
        # here, so that way of opening is tested everywhere.
        flag = 0x20000000
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        real_open = os.open

        def macos_open(path, flags, *args, **kwargs):
            if flags & flag:
                if flags & nofollow:
                    raise OSError(errno.EINVAL, "Invalid argument")
                if any(p.is_symlink() for p in (Path(path), *Path(path).parents)):
                    raise OSError(errno.ELOOP, "Too many levels of symbolic links")
                flags &= ~flag
            return real_open(path, flags, *args, **kwargs)
        notes = self.project / "notes.txt"
        notes.write_bytes(b"notes\n")
        folder = self.project / "keys"
        folder.mkdir()
        (folder / "id_ed25519").write_bytes(b"decoy\n")

        def swap_folder():
            folder.rename(folder.with_name("keys.bak"))
            symlink(self.root / "outside", folder)
        with mock.patch.multiple("crosstalk.files", _NOFOLLOW_ANY=flag, _WALK=False), \
                mock.patch("crosstalk.files.os.open", macos_open):
            self.assertEqual(self.read([notes]), [(b"notes\n", "notes.txt")])
            with self.swapped_after_check(swap_folder):
                self.assertIn("became a link while crosstalk was opening it",
                              self.open_refused([folder / "id_ed25519"]))

    def test_a_link_swapped_in_and_out_again_is_refused(self):
        # Where the file is opened by name (Windows): a folder that's a link only while the file is opened, and is
        # put back before anything looks again, still doesn't get the outside file attached.
        folder, backup = self.project / "keys", self.project / "keys.bak"
        folder.mkdir()
        (folder / "id_ed25519").write_text("decoy\n")

        def swap():
            folder.rename(backup)
            symlink(self.root / "outside", folder)
        where = crosstalk_files._where

        def put_back_then_where(fd):
            folder.unlink()
            backup.rename(folder)
            return where(fd)
        with mock.patch.multiple("crosstalk.files", _WALK=False, _where=put_back_then_where), \
                self.swapped_after_check(swap):
            self.assertIn("became a link while crosstalk was opening it", self.open_refused([folder / "id_ed25519"]))

    def test_hard_links_are_refused(self):
        link = self.project / "notes.txt"
        try:
            os.link(self.secret, link)
        except (AttributeError, NotImplementedError, OSError) as e:
            self.skipTest(f"can't make hard links here: {e}")
        self.assertEqual(self.policy.check(link)[0], link)  # it doesn't lead anywhere else
        self.assertEqual(self.open_refused([link]), f"can't attach {tilde(str(link))}: it's a hard link, so the "
                                                    "same file may also be somewhere agents can't attach from. Ask "
                                                    "your user to attach it.")

    def test_files_with_more_than_one_name_are_refused(self):
        # The same as above where hard links can't be made (Android): the file only says it has two names.
        notes = self.project / "notes.txt"
        notes.write_bytes(b"notes\n")
        fstat = os.fstat

        def two_names(fd):
            st = fstat(fd)
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, 2) + tuple(st)[4:10])
        with mock.patch("crosstalk.files.os.fstat", two_names):
            self.assertIn("it's a hard link", self.open_refused([notes]))
        self.assertEqual(self.read([notes]), [(b"notes\n", "notes.txt")])

    def test_places_are_matched_whatever_their_case(self):
        # macOS and Android's shared storage ignore case, which os.path.normcase doesn't know: there,
        # ~/storage/shared/download is the Download folder, and following links keeps the case as given.
        download = self.root / "shared" / "Download"
        download.mkdir(parents=True)
        (download / "shot.png").write_bytes(b"png")
        other = self.root / "shared" / "download"
        policy = AttachPolicy(self.store, extra=[download])
        file_id = crosstalk_files._file_id

        def ignoring_case(path, **kw):
            path = Path(path)
            if path == other or other in path.parents:
                path = download / path.relative_to(other)
            return file_id(path, **kw)
        if other.exists():  # this filesystem ignores case, so the real identities match
            self.assertEqual(policy.check(other / "shot.png")[1], "shot.png")
        else:
            self.assertIn("can't attach", self.refused(policy, other / "shot.png"))
        with mock.patch("crosstalk.files._file_id", ignoring_case):
            self.assertEqual(policy.check(other / "shot.png")[1], "shot.png")
            self.assertIn("can't attach", self.refused(policy, self.secret))

    def test_a_place_moved_away_or_replaced_by_a_link_no_longer_counts(self):
        place = self.root / "place"
        place.mkdir()
        (place / "notes.txt").write_bytes(b"notes\n")
        policy = AttachPolicy(self.store, extra=[place])
        self.assertEqual(self.read([place / "notes.txt"], policy), [(b"notes\n", "notes.txt")])
        # The place is where it was when the policy was made; the folder that was there doesn't take it along.
        moved = self.root / "moved"
        place.rename(moved)
        self.assertIn("can't attach", self.refused(policy, moved / "notes.txt"))
        # A link in its stead doesn't count as where it leads.
        symlink(self.secret.parent, place)
        self.assertIn("can't attach", self.refused(policy, place / self.secret.name))
        self.assertIn("can't attach", self.refused(policy, self.secret))

    def test_a_folder_above_a_place_replaced_by_a_link_doesnt_move_it(self):
        place = self.root / "Dev" / "app"
        place.mkdir(parents=True)
        other = self.root / "clients" / "app"  # another folder by the same name
        other.mkdir(parents=True)
        (other / ".env").write_text("SECRET=1\n")
        policy = AttachPolicy(self.store, extra=[place])
        (self.root / "Dev").rename(self.root / "Dev.bak")
        symlink(self.root / "clients", self.root / "Dev")
        self.assertIn("can't attach", self.refused(policy, place / ".env"))
        self.assertIn("can't attach", self.refused(policy, other / ".env"))

    def test_system_temp_root(self):
        # A Mac's temp folder is a private one under /var/folders, but agents there write to /tmp too.
        home = self.root / "home"
        self.assertEqual(system_temp_root(home=home, platform="darwin", folder=str(self.temp)), self.temp)
        self.assertIsNone(system_temp_root(home=home, platform="linux", folder=str(self.temp)))
        self.assertIsNone(system_temp_root(home=home, platform="darwin", folder=str(self.root / "none")))
        self.assertIsNone(system_temp_root(home=self.temp, platform="darwin", folder=str(self.temp)))
        systmp = self.root / "systmp"
        systmp.mkdir()
        (systmp / "app.png").write_bytes(b"png")
        policy = AttachPolicy(self.store, temp=self.temp, system_temp=systmp)
        self.assertEqual(self.read([systmp / "app.png"], policy), [(b"png", "app.png")])
        self.assertEqual(self.refused(policy, self.secret),
                         f"can't attach {tilde(str(self.secret))}: agents can attach files from the temp folders "
                         f"({tilde(str(self.temp))}, {tilde(str(systmp))}) and crosstalk's own attachments. "
                         f"{ASK_TO_ALLOW}")
        # Where /tmp is the temp folder, it's said once.
        self.assertIsNone(AttachPolicy(self.store, temp=self.temp, system_temp=self.temp).system_temp)

    def test_a_folder_on_the_way_that_cant_be_listed(self):
        # Without O_PATH or O_NOFOLLOW_ANY (macOS before 11, or with Python 3.9), opening a folder needs leave to
        # list it. One that can only be passed through is refused, as opening the file by its whole path could
        # follow a link swapped in meanwhile.
        if not crosstalk_files._WALK or crosstalk_files._NOFOLLOW_ANY:
            self.skipTest("folders aren't opened one by one here")
        notes = self.project / "src" / "notes.txt"
        notes.write_text("notes\n")
        open_part = crosstalk_files._open_part

        def no_listing(name, flags, folder):
            if name == "src" and flags == crosstalk_files._FOLDER_FLAGS:
                raise PermissionError("Permission denied")
            return open_part(name, flags, folder)
        with mock.patch("crosstalk.files._open_part", no_listing), \
                mock.patch("crosstalk.files._open_and_recheck") as recheck:
            self.assertEqual(self.open_refused([notes]), f"can't read {notes}: Permission denied")
        recheck.assert_not_called()

    def test_nofollow_any_only_where_the_kernel_knows_it(self):
        flag = 0x20000000
        self.assertEqual(crosstalk_files._nofollow_any(flag, "darwin", "20.6.0"), flag)  # macOS 11
        self.assertEqual(crosstalk_files._nofollow_any(flag, "darwin", "24.1.0"), flag)
        self.assertEqual(crosstalk_files._nofollow_any(flag, "darwin", "19.6.0"), 0)  # macOS 10.15
        self.assertEqual(crosstalk_files._nofollow_any(flag, "darwin", "odd"), 0)
        self.assertEqual(crosstalk_files._nofollow_any(flag, "linux", "5.10.0"), 0)
        self.assertEqual(crosstalk_files._nofollow_any(0, "darwin", "24.1.0"), 0)

    def test_project_root(self):
        home = self.root / "home"
        repo = home / "Dev" / "app"
        (repo / ".git").mkdir(parents=True)
        (repo / "src").mkdir()
        (home / "notes").mkdir()
        self.assertEqual(project_root(repo / "src", home=home), repo)
        self.assertEqual(project_root(home / "notes", home=home), home / "notes")
        # Where the agent picks the folder itself (`crosstalk send`), only a git repo counts.
        self.assertEqual(project_root(repo / "src", home=home, plain_folder=False), repo)
        self.assertIsNone(project_root(home / "notes", home=home, plain_folder=False))
        # The home folder, folders above it and filesystem roots would open up everything in ~.
        self.assertIsNone(project_root(home, home=home))
        self.assertIsNone(project_root(self.root, home=home))
        self.assertIsNone(project_root(Path(self.root.anchor), home=home))
        # So does a git repo in the home folder itself.
        (home / ".git").mkdir()
        self.assertIsNone(project_root(home / "notes", home=home))
        self.assertEqual(project_root(repo / "src", home=home), repo)

    def test_the_home_folder_by_another_name(self):
        # On Android, /data/user/0 is /data/data under another name, which isn't a link, so following links doesn't
        # turn one into the other. Here "alias" is a second name for "data".
        data, alias = self.root / "data", self.root / "alias"
        home = data / "home"
        (home / "Dev" / "app").mkdir(parents=True)
        file_id = crosstalk_files._file_id

        def same_as_data(path):
            path = Path(path)
            if path == alias or alias in path.parents:
                path = data / path.relative_to(alias)
            return file_id(path)
        with mock.patch("crosstalk.files._file_id", same_as_data):
            self.assertIsNone(project_root(alias / "home", home=home))
            self.assertIsNone(project_root(alias, home=home))
            app = alias / "home" / "Dev" / "app"
            self.assertEqual(project_root(app, home=home), app)
            with mock.patch.object(tempfile, "tempdir", str(alias / "home")):
                self.assertIsNone(temp_root(home=home))
            # And the other way round, with the home folder known by the second name.
            self.assertIsNone(project_root(home, home=alias / "home"))

    def test_a_filesystem_root_never_counts(self):
        # Even where there's no home folder to compare with, or it's on another drive.
        anchor = Path(self.root.anchor)
        with mock.patch("crosstalk.files.home_folder", return_value=None):
            self.assertIsNone(project_root(anchor))
            self.assertEqual(project_root(self.project), self.project)
            with mock.patch.object(tempfile, "tempdir", str(anchor)):
                self.assertIsNone(temp_root())
            with mock.patch.object(tempfile, "tempdir", str(self.temp)):
                self.assertEqual(temp_root(), self.temp)

    def test_temp_root(self):
        with mock.patch.object(tempfile, "tempdir", str(self.temp)):
            self.assertEqual(temp_root(home=self.root / "home"), self.temp)
            self.assertIsNone(temp_root(home=self.temp))
            self.assertIsNone(temp_root(home=self.temp / "me"))
        with mock.patch.object(tempfile, "gettempdir", side_effect=FileNotFoundError("no usable temporary directory")):
            self.assertIsNone(temp_root(home=self.root / "home"))

    def test_temp_root_isnt_the_current_folder(self):
        # When tempfile can't write to any temp folder, it settles on the current folder, which an agent running
        # `crosstalk send` picks: `cd ~/.ssh` would make that the temp folder.
        home = self.root / "home"
        ssh = home / ".ssh"
        ssh.mkdir(parents=True)
        no_temp_vars = {k: v for k, v in os.environ.items() if k not in ("TMPDIR", "TEMP", "TMP")}
        with mock.patch.dict(os.environ, no_temp_vars, clear=True):
            with mock.patch.object(os, "getcwd", return_value=str(ssh)), \
                    mock.patch.object(tempfile, "gettempdir", return_value=str(ssh)):
                self.assertIsNone(temp_root(home=home))
                # Named by TMPDIR, it's the temp folder even while the agent is in it.
                with mock.patch.dict(os.environ, {"TMPDIR": str(ssh)}):
                    self.assertEqual(temp_root(home=home), ssh)
            # So is a temp folder tempfile tries before the current folder, such as /tmp for an agent working there.
            usual = tempfile._candidate_tempdir_list()[0]  # the platform's first choice, such as /tmp
            with mock.patch.object(os, "getcwd", return_value=usual), \
                    mock.patch.object(tempfile, "gettempdir", return_value=usual):
                elsewhere = Path(Path(usual).anchor) / "crosstalk-test-home"  # the test's home is in that folder
                self.assertEqual(temp_root(home=elsewhere), Path(os.path.realpath(usual)))

    def test_attach_paths(self):
        value = os.pathsep.join(["~/shared", "", "  ", str(self.secret), " " + str(self.temp) + " "])
        self.assertEqual(attach_paths(value), [Path(os.path.expanduser("~/shared")), self.secret, self.temp])
        # Relative entries would move with the current folder, so they're left out.
        self.assertEqual(attach_paths(os.pathsep.join([".", "./", "..", "shots", "shots/x", str(self.temp)])),
                         [self.temp])
        self.assertEqual(attach_paths(""), [])
        with mock.patch.dict(os.environ, {"CROSSTALK_ATTACH_PATHS": str(self.temp)}):
            self.assertEqual(attach_paths(), [self.temp])


if __name__ == "__main__":
    unittest.main()
