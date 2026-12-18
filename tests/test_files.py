import os
import struct
import unittest
from pathlib import Path

from helpers import TempHome, jpeg_header, png_bytes

from crosstalk.files import FILE_RE, display_name, human_size, image_info, kind, stored_name
from crosstalk.fmt import render, render_for_agent
from crosstalk.store import Store
from crosstalk.util import CrosstalkError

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


if __name__ == "__main__":
    unittest.main()
