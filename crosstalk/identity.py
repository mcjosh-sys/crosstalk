"""Working out who is talking: agent detection, client ids and default channels.

A client id looks like `claude-7k2m`: a display name and four characters derived from
what identifies the connection. For an agent that is its own session id when the agent
exposes one (Claude Code, Muse), otherwise the agent process found by walking up the
process tree. So the MCP server, hooks and shell commands running inside one agent
session all get the same id.
"""

from __future__ import annotations

import getpass
import os
import re
import socket
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .util import check_name, short_hash, slug

# Executable names (without extension) of known agent CLIs.
AGENT_BINARIES = {
    "claude": "claude",
    "claude-code": "claude",
    "muse": "muse",
    "codex": "codex",
    "gemini": "gemini",
    "opencode": "opencode",
    "goose": "goose",
    "aider": "aider",
    "cursor-agent": "cursor",
    "amp": "amp",
    "qwen": "qwen",
    "crush": "crush",
    "droid": "droid",
    "copilot": "copilot",
    "kiro-cli": "kiro",
    "auggie": "auggie",
    "cline": "cline",
}
# Agents shipped as scripts run by an interpreter, recognised by their package path.
PACKAGE_HINTS = (
    ("claude-code", "claude"),
    ("@openai/codex", "codex"),
    ("gemini-cli", "gemini"),
    ("opencode", "opencode"),
    ("@githubnext/github-copilot-cli", "copilot"),
    ("@github/copilot", "copilot"),
)
INTERPRETERS = {"node", "nodejs", "bun", "deno", "python", "python3", "pythonw"}
# MCP clientInfo.name values, matched as substrings in this order.
CLIENT_INFO_HINTS = (
    ("claude", "claude"),
    ("muse", "muse"),
    ("codex", "codex"),
    ("gemini", "gemini"),
    ("cursor", "cursor"),
    ("opencode", "opencode"),
    ("goose", "goose"),
    ("copilot", "copilot"),
    ("windsurf", "windsurf"),
    ("cline", "cline"),
    ("roo", "roo"),
    ("zed", "zed"),
    ("continue", "continue"),
    ("qwen", "qwen"),
    ("kiro", "kiro"),
    ("amp", "amp"),
)
# Environment variables that carry an agent's own session id.
SESSION_ENV = {"claude": "CLAUDE_CODE_SESSION_ID", "muse": "MUSE_SESSION_ID"}


@dataclass
class Ancestor:
    agent: str
    pid: int
    start: str
    argv: list = field(default_factory=list)


@dataclass
class Identity:
    id: str
    name: str
    role: str  # "agent" or "user"
    agent: str | None = None
    session: str | None = None
    ancestor: Ancestor | None = None

    def sender(self) -> dict:
        return {"id": self.id, "name": self.name, "role": self.role}


def agent_from_client_info(name: str) -> str:
    n = (name or "").strip().lower()
    if n == "tbh":  # Muse's MCP client name
        return "muse"
    for needle, agent in CLIENT_INFO_HINTS:
        if needle in n:
            return agent
    n = re.sub(r"[-_ ]?(mcp[-_ ]?)?client$", "", n)
    return slug(n, 40) or "agent"


def agent_from_env() -> str | None:
    if os.environ.get("MUSE_SESSION_ID"):
        return "muse"
    if os.environ.get("CLAUDE_CODE_SESSION_ID") or os.environ.get("CLAUDECODE"):
        return "claude"
    ai = os.environ.get("AI_AGENT", "").strip()
    if ai:
        return agent_from_client_info(re.split(r"[_\s/]", ai)[0])
    return None


def _basename(path: str) -> str:
    b = re.split(r"[\\/]", path)[-1].lower()
    return re.sub(r"\.(exe|cmd|bat|js|mjs|cjs|py)$", "", b)


def agent_from_argv(argv: list) -> str | None:
    if not argv:
        return None
    names = [_basename(argv[0])]
    script = ""
    if names[0] in INTERPRETERS:
        for a in argv[1:]:
            if not a.startswith("-"):
                script = a
                names.append(_basename(a))
                break
    for n in names:
        if n in AGENT_BINARIES:
            return AGENT_BINARIES[n]
    hay = (argv[0] + " " + script).lower().replace("\\", "/")
    for needle, agent in PACKAGE_HINTS:
        if needle in hay:
            return agent
    return None


def _proc_linux(pid: int):
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            stat = f.read().decode("utf-8", "replace")
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            argv = [a.decode("utf-8", "replace") for a in f.read().split(b"\0") if a]
    except OSError:
        return None
    rest = stat[stat.rfind(")") + 2:].split()
    try:
        return int(rest[1]), rest[19], argv
    except (IndexError, ValueError):
        return None


def _proc_ps(pid: int):
    try:
        out = subprocess.run(
            ["ps", "-o", "ppid=,lstart=,command=", "-p", str(pid)],
            capture_output=True, text=True, timeout=3,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    parts = out.split()
    if len(parts) < 7:
        return None
    try:
        return int(parts[0]), " ".join(parts[1:6]), parts[6:]
    except ValueError:
        return None


def _proc_reader():
    if os.path.exists("/proc/self/stat"):
        return _proc_linux
    if os.name == "posix":
        return _proc_ps
    return None  # Windows: rely on environment variables


_ANCESTOR_CACHE: dict = {}


def find_agent_ancestor(max_depth: int = 16) -> Ancestor | None:
    """The nearest ancestor process that is a known agent CLI, if the OS lets us look."""
    if "value" in _ANCESTOR_CACHE:
        return _ANCESTOR_CACHE["value"]
    result = None
    reader = _proc_reader()
    if reader:
        pid, seen = os.getppid(), set()
        for _ in range(max_depth):
            if pid <= 1 or pid in seen:
                break
            seen.add(pid)
            info = reader(pid)
            if not info:
                break
            ppid, start, argv = info
            agent = agent_from_argv(argv)
            if agent:
                result = Ancestor(agent, pid, start, argv)
                break
            pid = ppid
    _ANCESTOR_CACHE["value"] = result
    return result


def user_name(config: dict | None = None) -> str:
    name = (config or {}).get("name")
    if name:
        return slug(name, 40) or "user"
    for var in ("CROSSTALK_USER", "USER", "USERNAME", "LOGNAME"):
        value = os.environ.get(var, "")
        if value and not re.match(r"^u\d+_a\d+$", value):  # Android app uids say nothing
            return slug(value, 40) or "user"
    try:
        value = getpass.getuser()
        if value and not re.match(r"^u\d+_a\d+$", value):
            return slug(value, 40) or "user"
    except Exception:
        pass
    return "user"


def detect(*, name: str | None = None, client_info: str | None = None, config: dict | None = None,
           unique: bool = False, role: str | None = None, variant: str | None = None) -> Identity:
    """Work out this process's identity.

    name:        display name to use instead of the detected one
    client_info: the MCP client's clientInfo.name, when running as an MCP server
    unique:      give this process its own id (interactive chat windows)
    variant:     a stable id of its own for one kind of client (the web page)
    """
    agent = agent_from_client_info(client_info) if client_info else None
    anc = find_agent_ancestor()
    if agent is None and anc:
        agent = anc.agent
    if agent is None:
        agent = agent_from_env()
    role = role or os.environ.get("CROSSTALK_ROLE") or ("agent" if agent else "user")
    if role not in ("agent", "user"):
        role = "agent" if agent else "user"
    if role == "user":
        agent = None  # a person typing in an agent's shell is still a person
    if name is None:
        name = os.environ.get("CROSSTALK_NAME") or (agent if role == "agent" and agent else user_name(config))
    name = slug(name, 58) or ("agent" if role == "agent" else "user")

    session = os.environ.get("CROSSTALK_SESSION") or (
        os.environ.get(SESSION_ENV[agent]) if agent in SESSION_ENV else None
    )
    explicit = os.environ.get("CROSSTALK_ID")
    if explicit:
        client_id = check_name(explicit.strip().lower(), "client id")
    else:
        if role == "agent" and session:
            key = f"{agent}:session:{session}"
        elif role == "agent" and anc and anc.agent == agent:
            key = f"{agent}:pid:{anc.pid}:{anc.start}"
        elif role == "agent":
            key = f"{agent}:process:{uuid.uuid4()}"
        else:
            try:
                login = getpass.getuser()
            except Exception:
                login = ""
            key = f"user:{name}:{socket.gethostname()}:{login}"
        if variant:
            key += f":{variant}"
        if unique:
            key += f":{os.getpid()}:{time.time()}"
        client_id = f"{name}-{short_hash(key)}"
    return Identity(id=client_id, name=name, role=role, agent=agent, session=session,
                    ancestor=anc if anc and anc.agent == agent else None)


def git_root(path: Path) -> Path | None:
    p = path
    for _ in range(64):
        if (p / ".git").exists():
            return p
        if p.parent == p:
            return None
        p = p.parent
    return None


def project_dir(cwd: str | None = None) -> Path:
    return Path(cwd or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())


def default_channel(cwd: str | None = None) -> str:
    """The channel for a project: CROSSTALK_CHANNEL, else the git root's (or folder's) name.

    Outside any project (the home folder, a filesystem root) it is `lobby`.
    """
    env = os.environ.get("CROSSTALK_CHANNEL", "").strip()
    if env:
        return check_name(slug(env) or env, "channel name")
    path = project_dir(cwd)
    try:
        path = path.resolve()
    except OSError:
        pass
    root = git_root(path) or path
    try:
        home = Path.home().resolve()
    except (OSError, RuntimeError):
        home = None
    if root == home or root.parent == root:
        return "lobby"
    return slug(root.name) or "lobby"


def hostname() -> str:
    try:
        return socket.gethostname()
    except OSError:
        return "localhost"


def platform_name() -> str:
    return sys.platform
