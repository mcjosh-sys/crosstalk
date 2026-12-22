import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
# A failed comparison shows the whole difference, so a CI log holds everything needed to see what went wrong.
unittest.TestCase.maxDiff = None

# Variables that change who crosstalk thinks it is; tests set what they need explicitly.
IDENTITY_VARS = (
    "CROSSTALK_HOME", "CROSSTALK_ID", "CROSSTALK_NAME", "CROSSTALK_ROLE", "CROSSTALK_SESSION",
    "CROSSTALK_CHANNEL", "CROSSTALK_WAKE", "CROSSTALK_WAKE_CMD", "CROSSTALK_WAKE_ON", "CROSSTALK_CLAUDE_CHANNEL",
    "CROSSTALK_BACKLOG", "CROSSTALK_LOOP_LIMIT", "CROSSTALK_MUSE_BIN", "CLAUDE_CODE_SESSION_ID", "CLAUDECODE",
    "MUSE_SESSION_ID", "AI_AGENT", "CLAUDE_PROJECT_DIR", "CROSSTALK_REGISTER_DELAY", "CROSSTALK_TITLE",
    "CROSSTALK_MAX_FILE_MB", "CROSSTALK_ATTACH_PATHS",
)
# How the refusal of a file outside the places agents can attach from ends.
ASK_TO_ALLOW = "Ask your user to add the folder to CROSSTALK_ATTACH_PATHS if it should be allowed."


def temp_folders(temp, home=None) -> str:
    """How a refusal names the temp folders an agent can attach from: `temp` is the agent's own, written as the
    text shows it, and on macOS /tmp comes after it, unless /tmp holds the agent's home folder (see
    system_temp_root). `home` is the agent's home folder, when it isn't this process's."""
    from crosstalk.files import system_temp_root
    from crosstalk.util import tilde
    system = system_temp_root(home=home)
    if system is None:
        return f"the temp folder ({temp})"
    return f"the temp folders ({temp}, {tilde(str(system))})"


def png_bytes(width, height):
    """A real (red) PNG image of that size."""
    import struct
    import zlib

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    rows = b"".join(b"\x00" + b"\xd0\x30\x30" * width for _ in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def jpeg_header(width, height, orientation=None):
    """The start of a JPEG: an optional EXIF orientation, then the frame header."""
    import struct
    out = b"\xff\xd8"
    if orientation:
        tiff = b"MM\x00\x2a" + struct.pack(">I", 8) + struct.pack(">H", 1)
        tiff += struct.pack(">HHIHH", 0x0112, 3, 1, orientation, 0) + struct.pack(">I", 0)
        app1 = b"Exif\x00\x00" + tiff
        out += b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1
    sof = struct.pack(">BHHB", 8, height, width, 3) + b"\x01\x22\x00\x02\x11\x01\x03\x11\x01"
    return out + b"\xff\xc0" + struct.pack(">H", len(sof) + 2) + sof + b"\xff\xd9"


def clean_env(**extra):
    env = {k: v for k, v in os.environ.items() if k not in IDENTITY_VARS}
    env["PYTHONPATH"] = ROOT + os.pathsep + env.get("PYTHONPATH", "")
    env["NO_COLOR"] = "1"
    env.update({k: str(v) for k, v in extra.items()})
    return env


class TempHome(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.home = self._tmp.name
        self.addCleanup(self._restore, {k: os.environ.get(k) for k in IDENTITY_VARS})
        # Cleanups run last first, so the store goes after the servers and clients a test started and stops with
        # addCleanup. In tearDown it would go while they still run, and on Windows a folder that one of them writes
        # to in the meantime can't be deleted.
        self.addCleanup(self._tmp.cleanup)
        for k in IDENTITY_VARS:
            os.environ.pop(k, None)
        os.environ["CROSSTALK_HOME"] = self.home

    @staticmethod
    def _restore(saved):
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def cli(self, *args, input=None, cwd=ROOT, **env):
        env.setdefault("CROSSTALK_HOME", self.home)
        return subprocess.run([sys.executable, "-m", "crosstalk", *args], input=input, capture_output=True,
                              text=True, env=clean_env(**env), cwd=cwd, timeout=60)

    def workdir(self, *folders):
        """A temporary folder outside the store, resolved, with these folders made in it. The
        store's own folder won't do for files an agent attaches: agents can't attach from it."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        for name in folders:
            (root / name).mkdir(parents=True)
        return root


def symlink(target, link):
    """Make a symbolic link, or skip the test where the platform or account can't."""
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError, AttributeError) as e:
        raise unittest.SkipTest(f"can't make symbolic links here: {e}")


class McpClient:
    """Drives `crosstalk mcp` over stdio the way an agent would."""

    def __init__(self, env: dict, cwd: str = ROOT):
        self.proc = subprocess.Popen([sys.executable, "-m", "crosstalk", "mcp"], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=clean_env(**env), cwd=cwd)
        self.inbox = queue.Queue()
        self.notifications = []
        self.next_id = 1
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self):
        for line in self.proc.stdout:
            try:
                self.inbox.put(json.loads(line))
            except ValueError:
                self.inbox.put({"_bad": line})

    def send_raw(self, obj):
        self.proc.stdin.write((json.dumps(obj) + "\n").encode())
        self.proc.stdin.flush()

    def request(self, method, params=None, timeout=20, mid=None):
        if mid is None:
            mid = self.next_id
            self.next_id += 1
        self.send_raw({"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}})
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                msg = self.inbox.get(timeout=0.2)
            except queue.Empty:
                continue
            if msg.get("id") == mid and ("result" in msg or "error" in msg):
                return msg
            self.notifications.append(msg)
        raise AssertionError(f"no reply to {method}")

    def initialize(self, client="claude-code", version="2025-11-25"):
        r = self.request("initialize", {"protocolVersion": version, "capabilities": {},
                                        "clientInfo": {"name": client, "version": "9.9"}})
        self.send_raw({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return r

    def call(self, tool, rpc_timeout=20, **args):
        r = self.request("tools/call", {"name": tool, "arguments": args}, timeout=rpc_timeout)
        res = r["result"]
        return res["content"][0]["text"], bool(res.get("isError"))

    def wait_notification(self, method, timeout=10):
        deadline = time.time() + timeout
        while time.time() < deadline:
            for n in self.notifications:
                if n.get("method") == method:
                    self.notifications.remove(n)
                    return n
            try:
                self.notifications.append(self.inbox.get(timeout=0.2))
            except queue.Empty:
                pass
        return None

    def close(self):
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.proc.stdout.close()
        self.proc.stderr.close()
