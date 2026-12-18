"""Attachments: naming files, reading image sizes and the limits on what can be attached.

A message's attachments live in its channel's `files` folder, each under a random id
plus a plain-ASCII form of its name, so two files called `screenshot.png` never clash
and agents can open them by path.
"""

from __future__ import annotations

import mimetypes
import os
import re
import secrets
import struct
import unicodedata
from pathlib import Path

from .util import ID_ALPHABET, CrosstalkError

DEFAULT_MAX_FILE_MB = 25
MAX_FILES = 10
FILE_ID_LEN = 10
FILE_RE = re.compile(r"^[" + ID_ALPHABET + r"]{%d}-[A-Za-z0-9][A-Za-z0-9._-]{0,99}$" % FILE_ID_LEN)
# Formats every browser shows and the size reader below understands.
IMAGE_TYPES = ("image/png", "image/jpeg", "image/gif", "image/webp")
# Files a browser can show as plain text instead of downloading.
TEXT_EXTS = frozenset("""
    txt text log out err md markdown rst json jsonl ndjson yaml yml toml ini cfg conf env csv tsv xml html htm
    css scss js mjs cjs ts tsx jsx py pyi rb go rs java kt kts c h cc cpp hpp cs swift php sh bash zsh fish
    ps1 bat sql diff patch gradle properties lua pl r scala vue svelte graphql proto tf nix el clj ex exs erl
    hs ml dart zig gitignore dockerfile makefile lock
""".split())


def max_file_bytes() -> int:
    """The largest file that can be attached: CROSSTALK_MAX_FILE_MB megabytes, 25 by default."""
    try:
        mb = float(os.environ.get("CROSSTALK_MAX_FILE_MB", DEFAULT_MAX_FILE_MB))
    except ValueError:
        mb = DEFAULT_MAX_FILE_MB
    return int(max(mb, 0.001) * 1024 * 1024)


def human_size(n) -> str:
    n = int(n or 0)
    if n < 1024:
        return f"{n} byte{'s' if n != 1 else ''}"
    size = float(n)
    for unit in ("KB", "MB", "GB"):
        size /= 1024
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if size >= 10 else f"{size:.1f} {unit}"
    return f"{n} bytes"  # not reached


def display_name(name) -> str:
    """A file's own name, without folders or control characters."""
    base = re.split(r"[\\/]", str(name or ""))[-1]
    base = "".join(ch for ch in base if unicodedata.category(ch)[0] != "C").strip()
    return base[:200] or "file"


def _ascii(text: str) -> str:
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-._")


def stored_name(name: str) -> str:
    """A fresh id plus a version of the name that's safe on every filesystem."""
    stem, dot, ext = display_name(name).rpartition(".")
    if not dot:
        stem, ext = ext, ""
    stem, ext = _ascii(stem)[:80] or "file", _ascii(ext)[:16]
    fid = "".join(secrets.choice(ID_ALPHABET) for _ in range(FILE_ID_LEN))
    return f"{fid}-{stem}" + (f".{ext}" if ext else "")


def extension(name: str) -> str:
    base = display_name(name).lower()
    if base in ("dockerfile", "makefile"):
        return base
    stem, dot, ext = base.rpartition(".")
    return ext if dot and (stem or base.startswith(".")) else ""


def kind(rec: dict) -> str:
    """How a page shows an attachment: "image", "text" or "file"."""
    t = rec.get("type") or ""
    if t in IMAGE_TYPES:
        return "image"
    if t.startswith("text/") or extension(rec.get("name") or rec.get("file") or "") in TEXT_EXTS:
        return "text"
    return "file"


def check_source(path: Path) -> int:
    """The size of a file that can be attached, or an error saying why it can't."""
    try:
        st = path.stat()
    except FileNotFoundError:
        raise CrosstalkError(f"there's no file at {path}")
    except OSError as e:
        raise CrosstalkError(f"can't read {path}: {e.strerror or e}")
    if path.is_dir():
        raise CrosstalkError(f"{path} is a folder; attach the files in it instead")
    limit = max_file_bytes()
    if st.st_size > limit:
        raise CrosstalkError(f"{path.name} is {human_size(st.st_size)} and the limit is {human_size(limit)} "
                             "(set CROSSTALK_MAX_FILE_MB to change it)")
    if not os.access(path, os.R_OK):
        raise CrosstalkError(f"can't read {path}")
    return st.st_size


def describe(path: Path, name: str) -> dict:
    """An attachment record's name, size, type and, for images, width and height."""
    info = image_info(path)
    if info:
        ctype = info[0]
    else:
        ctype = mimetypes.guess_type(name)[0] or ("text/plain" if extension(name) in TEXT_EXTS
                                                   else "application/octet-stream")
        if ctype in IMAGE_TYPES:
            ctype = "application/octet-stream"  # named like an image but isn't one
    rec = {"name": name, "size": path.stat().st_size, "type": ctype}
    if info and info[1] and info[2]:
        rec["width"], rec["height"] = info[1], info[2]
    return rec


# ---- image sizes ----------------------------------------------------------------

def image_info(path) -> tuple | None:
    """(type, width, height) for a PNG, JPEG, GIF or WebP file, else None. Sizes are as
    shown, so a phone photo stored sideways with an EXIF rotation reports upright."""
    try:
        with open(path, "rb") as f:
            head = f.read(32)
            if head.startswith(b"\x89PNG\r\n\x1a\n") and head[12:16] == b"IHDR":
                w, h = struct.unpack(">II", head[16:24])
                return "image/png", w, h
            if head[:6] in (b"GIF87a", b"GIF89a"):
                w, h = struct.unpack("<HH", head[6:10])
                return "image/gif", w, h
            if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
                return _webp(head)
            if head[:3] == b"\xff\xd8\xff":
                f.seek(2)
                return _jpeg(f)
    except (OSError, struct.error, ValueError):
        return None
    return None


def _webp(b: bytes):
    chunk = b[12:16]
    if chunk == b"VP8 " and b[23:26] == b"\x9d\x01\x2a":
        w, h = struct.unpack("<HH", b[26:30])
        return "image/webp", w & 0x3FFF, h & 0x3FFF
    if chunk == b"VP8L" and b[20] == 0x2F:
        bits = int.from_bytes(b[21:25], "little")
        return "image/webp", (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
    if chunk == b"VP8X":
        return "image/webp", int.from_bytes(b[24:27], "little") + 1, int.from_bytes(b[27:30], "little") + 1
    return "image/webp", 0, 0


def _jpeg(f):
    orientation = 1
    for _ in range(512):  # segments before the frame header; real files need a handful
        b = f.read(1)
        while b and b != b"\xff":
            b = f.read(1)
        while b == b"\xff":
            b = f.read(1)
        if not b:
            return None
        marker = b[0]
        if marker == 0x01 or 0xD0 <= marker <= 0xD8:
            continue  # markers without a length
        if marker in (0xD9, 0xDA):
            return None  # end of image, or the image data, before any frame header
        (length,) = struct.unpack(">H", f.read(2))
        data = f.read(max(0, length - 2))
        if marker == 0xE1 and data[:6] == b"Exif\x00\x00":
            orientation = _exif_orientation(data[6:]) or orientation
        elif 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
            h, w = struct.unpack(">HH", data[1:5])
            if orientation in (5, 6, 7, 8):
                w, h = h, w
            return "image/jpeg", w, h
    return None


def _exif_orientation(tiff: bytes):
    order = {b"II": "<", b"MM": ">"}.get(tiff[:2])
    if not order:
        return None
    (start,) = struct.unpack(order + "I", tiff[4:8])
    (count,) = struct.unpack(order + "H", tiff[start:start + 2])
    for i in range(min(count, 256)):
        p = start + 2 + 12 * i
        tag, _type, _n = struct.unpack(order + "HHI", tiff[p:p + 8])
        if tag == 0x0112:
            return struct.unpack(order + "H", tiff[p + 8:p + 10])[0]
    return None
