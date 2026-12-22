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
    "CROSSTALK_MAX_FILE_MB", "CROSSTALK_ATTACH_PATHS", "CROSSTALK_TLS_CERT", "CROSSTALK_TLS_KEY",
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


# ---- certificates for testing HTTPS ---------------------------------------------
#
# The standard library can serve HTTPS but can't make a certificate, and openssl may not be
# installed, so the tests make their own: a self-signed RSA one, built here. The keys are made
# for each run and protect nothing, so none is kept in the repo.

def _der(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + content


def _der_int(n: int) -> bytes:
    return _der(0x02, n.to_bytes(n.bit_length() // 8 + 1, "big"))  # a leading 0 keeps it positive


def _der_oid(dotted: str) -> bytes:
    first, second, *rest = (int(x) for x in dotted.split("."))
    out = bytearray([40 * first + second])
    for n in rest:
        chunk = [n & 0x7F]
        while n > 0x7F:
            n >>= 7
            chunk.append(0x80 | (n & 0x7F))
        out += bytes(reversed(chunk))
    return _der(0x06, bytes(out))


def _der_seq(*items: bytes) -> bytes:
    return _der(0x30, b"".join(items))


def _der_time(t) -> bytes:
    import datetime
    when = datetime.datetime.fromtimestamp(t, datetime.timezone.utc)
    return _der(0x17, when.strftime("%y%m%d%H%M%SZ").encode()) if when.year < 2050 else \
        _der(0x18, when.strftime("%Y%m%d%H%M%SZ").encode())


def _prime(bits: int) -> int:
    import secrets
    small = [p for p in range(3, 2000, 2) if all(p % q for q in range(3, int(p ** 0.5) + 1, 2))]
    while True:
        n = secrets.randbits(bits) | (3 << (bits - 2)) | 1  # the top two bits set, so p * q has 2 * bits
        if any(n % p == 0 for p in small):
            continue
        d, r = n - 1, 0
        while d % 2 == 0:
            d, r = d // 2, r + 1
        for _ in range(40):  # Miller-Rabin
            x = pow(secrets.randbelow(n - 3) + 2, d, n)
            if x in (1, n - 1):
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                break
        else:
            if (n - 1) % 65537:
                return n


_RSA_KEYS: dict = {}


def _rsa_key(which: int) -> tuple:
    """An RSA-2048 key (n, e, d, p, q), the same one for each `which` during a run."""
    if which not in _RSA_KEYS:
        p, q = _prime(1024), _prime(1024)
        e = 65537
        _RSA_KEYS[which] = (p * q, e, pow(e, -1, (p - 1) * (q - 1)), p, q)
    return _RSA_KEYS[which]


def tls_files(folder, *, key=0, names=("localhost",), ips=("127.0.0.1",), cert_name="cert.pem",
              key_name="key.pem", days=30) -> tuple:
    """Write a self-signed certificate and its key as PEM files in `folder`; returns their
    paths and the certificate in DER. Each `key` number is its own key pair."""
    import base64
    import hashlib
    import ipaddress
    import secrets
    n, e, d, p, q = _rsa_key(key)
    sha256_rsa = _der_seq(_der_oid("1.2.840.113549.1.1.11"), b"\x05\x00")
    name = _der_seq(_der(0x31, _der_seq(_der_oid("2.5.4.3"), _der(0x0C, b"crosstalk test"))))
    now = time.time()
    alt_names = b"".join([_der(0x82, h.encode()) for h in names] +
                         [_der(0x87, ipaddress.ip_address(a).packed) for a in ips])
    tbs = _der_seq(
        _der(0xA0, _der_int(2)),  # version 3
        _der_int(secrets.randbits(63)),
        sha256_rsa, name, _der_seq(_der_time(now - 86400), _der_time(now + days * 86400)), name,
        _der_seq(_der_seq(_der_oid("1.2.840.113549.1.1.1"), b"\x05\x00"),
                 _der(0x03, b"\x00" + _der_seq(_der_int(n), _der_int(e)))),
        _der(0xA3, _der_seq(_der_seq(_der_oid("2.5.29.17"), _der(0x04, _der_seq(alt_names))))),
    )
    # PKCS #1 v1.5: the SHA-256 DigestInfo, padded to the key's size, then signed.
    digest_info = _der_seq(_der_seq(_der_oid("2.16.840.1.101.3.4.2.1"), b"\x05\x00"),
                           _der(0x04, hashlib.sha256(tbs).digest()))
    size = (n.bit_length() + 7) // 8
    padded = b"\x00\x01" + b"\xff" * (size - len(digest_info) - 3) + b"\x00" + digest_info
    signature = pow(int.from_bytes(padded, "big"), d, n).to_bytes(size, "big")
    der = _der_seq(tbs, sha256_rsa, _der(0x03, b"\x00" + signature))
    key_der = _der_seq(*(_der_int(x) for x in (0, n, e, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p))))

    def pem(kind, data):
        b64 = base64.b64encode(data).decode()
        lines = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
        return f"-----BEGIN {kind}-----\n{lines}\n-----END {kind}-----\n"
    cert_path, key_path = Path(folder, cert_name), Path(folder, key_name)
    cert_path.write_text(pem("CERTIFICATE", der))
    key_path.write_text(pem("RSA PRIVATE KEY", key_der))
    return str(cert_path), str(key_path), der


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
