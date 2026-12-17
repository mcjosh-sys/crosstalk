"""Small cross-platform helpers: data folder, file locks, atomic writes, names and ids."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

IS_WINDOWS = os.name == "nt"

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
# No 0/1/i/l/o, so ids read back unambiguously.
ID_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"


class CrosstalkError(Exception):
    """An error with a message meant for the person or agent using the tool."""


def data_dir() -> Path:
    """Where the shared store lives. CROSSTALK_HOME overrides the platform default."""
    env = os.environ.get("CROSSTALK_HOME")
    if env:
        return Path(env).expanduser()
    home = Path.home()
    if IS_WINDOWS:
        base = os.environ.get("LOCALAPPDATA")
        return (Path(base) if base else home / "AppData" / "Local") / "crosstalk"
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "crosstalk"
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg and os.path.isabs(xdg):
        return Path(xdg) / "crosstalk"
    return home / ".local" / "share" / "crosstalk"


def slug(text: str, maxlen: int = 64) -> str:
    """Lower-case text reduced to a valid channel or client name, or '' if nothing is left."""
    s = re.sub(r"[^a-z0-9._-]+", "-", (text or "").lower()).strip("-._")
    return s[:maxlen].rstrip("-._")


def check_name(value: str, what: str) -> str:
    if not isinstance(value, str) or not NAME_RE.match(value):
        raise CrosstalkError(
            f"invalid {what} {value!r}: use lower-case letters, digits, '.', '_' or '-' "
            "(up to 64 characters, starting with a letter or digit)"
        )
    return value


def short_hash(key: str, n: int = 4) -> str:
    h = int.from_bytes(hashlib.sha256(key.encode("utf-8")).digest()[:8], "big")
    out = []
    for _ in range(n):
        h, r = divmod(h, len(ID_ALPHABET))
        out.append(ID_ALPHABET[r])
    return "".join(out)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_iso(ts: str) -> float:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except (ValueError, AttributeError):
        return 0.0


def tilde(path: str) -> str:
    """Show a path with the home folder as ~."""
    if not path:
        return ""
    home = str(Path.home())
    if path == home:
        return "~"
    if path.startswith(home + os.sep):
        return "~" + path[len(home):]
    return path


class FileLock:
    """An exclusive lock on a file, held for the duration of a `with` block.

    Uses flock on POSIX and msvcrt.locking on Windows. Locks are per open file, so they
    also exclude other threads of this process.
    """

    def __init__(self, path: Path):
        self.path = path
        self.fd: int | None = None

    def __enter__(self) -> "FileLock":
        fd = os.open(str(self.path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if IS_WINDOWS:
                import msvcrt

                while True:
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                        break
                    except OSError:
                        time.sleep(0.05)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX)
        except BaseException:
            os.close(fd)
            raise
        self.fd = fd
        return self

    def __exit__(self, *exc) -> None:
        fd, self.fd = self.fd, None
        if fd is None:
            return
        try:
            if IS_WINDOWS:
                import msvcrt

                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def read_json(path: Path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, NotADirectoryError):
        return default
    except (ValueError, OSError):
        return default


def write_json_atomic(path: Path, data) -> None:
    """Write JSON through a temporary file and a rename, so readers never see half a file."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
        f.write("\n")
    for attempt in range(50):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            # Windows refuses to replace a file another process has open; retry briefly.
            if attempt == 49:
                raise
            time.sleep(0.02)


def write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        view = view[n:]


def enable_windows_ansi() -> bool:
    """Turn on ANSI escape handling in a Windows console. Returns whether it worked."""
    if not IS_WINDOWS:
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False
