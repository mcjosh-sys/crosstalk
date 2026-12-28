"""Command-line interface."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import time
from pathlib import Path

from . import __version__
from .files import MAX_FILES, AttachPolicy, human_size, project_root
from .fmt import agent_batch, ago, client_line, paint, render, role_text, unicode_ok, use_color
from .identity import default_channel, detect, hostname, project_dir
from .store import Store, Tailer, holder_key
from .util import CrosstalkError, check_name, now_iso, slug, tilde

EXIT_TIMEOUT = 3


def _channel(value: str | None) -> str:
    if not value:
        return default_channel()
    return check_name(slug(value.lstrip("#")) or value, "channel name")


def _identity(store: Store, args) -> "Identity":  # noqa: F821
    return detect(name=getattr(args, "as_name", None), config=store.config())


def _touch(store: Store, ident, channels: list) -> None:
    """Record a one-off command's client so `who` can show it was recently active.

    Records owned by a running MCP server or chat are left alone.
    """
    def update(rec):
        if rec and rec.get("via") not in (None, "cli"):
            return None
        rec = rec or {"id": ident.id, "started": now_iso(), "channels": []}
        rec.update({
            "name": ident.name,
            "role": ident.role,
            "agent": ident.agent,
            "via": "cli",
            "session": ident.session,
            "host": hostname(),
            "platform": sys.platform,
            "project": tilde(str(project_dir())),
            "wake": "none",
            "last_seen": time.time(),
            "connected": True,
        })
        rec["channels"] = list(dict.fromkeys(list(rec.get("channels") or []) + channels))
        rec.setdefault("default_channel", channels[0] if channels else None)
        return rec

    store.update_client(ident.id, update)


def _attaching(store: Store, ident, files: list):
    """The files to attach, as a context manager for Store.post. An agent's go through
    AttachPolicy, which opens them; a person's are attached as given."""
    if ident.role != "agent" or not files:
        return contextlib.nullcontext(files)
    # A message from another agent could ask for any file. The agent picks the current folder, so on its own
    # that folder counts as the project only inside a git repo: otherwise `cd ~/.ssh` would make ~/.ssh one.
    plain_folder = bool(os.environ.get("CLAUDE_PROJECT_DIR"))
    policy = AttachPolicy.here(store.root, plain_folder=plain_folder)
    if policy.project is None and not plain_folder:
        folder = project_root()  # the current folder, if it would count as a project outside a git repo
        if folder is not None:
            policy.note = (f"The current folder ({tilde(str(folder))}) isn't in a git repo, so it isn't your project "
                           "when you run crosstalk send. crosstalk's send tool can attach files from the project you "
                           "were started in.")
    return policy.opened(files)


def _reading_channels(store: Store, ident, args) -> list:
    if getattr(args, "channel", None):
        return [_channel(c) for c in args.channel]
    rec = store.get_client(ident.id)
    if rec and rec.get("channels"):
        return list(rec["channels"])
    return [default_channel()]


def _print_msgs(msgs: list, ident, as_json: bool, more: int = 0) -> None:
    if as_json:
        print(json.dumps({"messages": msgs, "more": more}, ensure_ascii=False, indent=1))
        return
    if ident.role == "agent":
        print(agent_batch(msgs, ident.id, ident.name, more))
        return
    color, uni = use_color(), unicode_ok()
    show = len({m["channel"] for m in msgs}) > 1
    for m in msgs:
        print(render(m, me=ident.id, color=color, show_channel=show, uni=uni))
    if more:
        print(paint(f"-- {more} more unread", 2, color))


# ---- commands ---------------------------------------------------------------

def cmd_send(store: Store, args) -> int:
    text = " ".join(args.message)
    files = [Path(f).expanduser() for f in args.file or []]
    if args.message == ["-"] or (not args.message and not files):
        if sys.stdin.isatty():
            raise CrosstalkError("nothing to send: give the message as arguments or on stdin")
        text = sys.stdin.read()
    ident = _identity(store, args)
    with _attaching(store, ident, files) as files:
        ch = _channel(args.channel)
        to = args.to
        if args.reply_to and not to:
            orig = store.get_message(ch, args.reply_to)
            if orig and orig.get("from") != ident.id:
                to = [orig["from"]]
        msg = store.post(ch, ident.sender(), text, to=to, reply_to=args.reply_to, files=files)
    _touch(store, ident, [ch])
    if args.json:
        print(json.dumps(msg, ensure_ascii=False))
        return 0
    others = [c for c in store.clients() if c["online"] and c["id"] != ident.id and ch in (c.get("channels") or [])]
    line = f"sent #{ch} {msg['id']} as {ident.id}" + (f" to {', '.join(msg['to'])}" if msg.get("to") else "")
    print(line)
    for a in msg.get("attachments") or []:
        print(f"  attached {a['name']} ({human_size(a['size'])})")
    if not others:
        print(f"(nobody else is connected to #{ch} right now)", file=sys.stderr)
    return 0


def cmd_read(store: Store, args) -> int:
    ident = _identity(store, args)
    chans = _reading_channels(store, ident, args)
    msgs = store.unread(ident.id, chans)
    batch = msgs[: args.limit]
    if not args.peek:
        store.mark_read(ident.id, batch)
    if args.json or batch:
        _print_msgs(batch, ident, args.json, len(msgs) - len(batch))
    else:
        print("no unread messages in " + ", ".join("#" + c for c in chans), file=sys.stderr)
    return 0


def cmd_wait(store: Store, args) -> int:
    ident = _identity(store, args)
    chans = _reading_channels(store, ident, args)
    for ch in chans:
        store.ensure_channel(ch)
    _touch(store, ident, chans)
    deadline = time.time() + args.timeout if args.timeout > 0 else None
    tailers = [Tailer(store, ch) for ch in chans]
    check = True
    last_touch = time.time()
    while True:
        if check:
            msgs = store.unread(ident.id, chans)
            if msgs:
                batch = msgs[: args.limit]
                store.mark_read(ident.id, batch)
                _print_msgs(batch, ident, args.json, len(msgs) - len(batch))
                return 0
        if deadline and time.time() >= deadline:
            print(f"no new messages after {args.timeout}s", file=sys.stderr)
            return EXIT_TIMEOUT
        time.sleep(0.4)
        check = any([t.poll() for t in tailers])
        if time.time() - last_touch > 15:
            _touch(store, ident, chans)
            last_touch = time.time()


def cmd_history(store: Store, args) -> int:
    ident = _identity(store, args)
    ch = _channel(args.channel[0] if args.channel else None)
    msgs = store.history(ch, limit=args.limit, before=args.before)
    if args.json:
        print(json.dumps({"channel": ch, "messages": msgs}, ensure_ascii=False, indent=1))
        return 0
    if not msgs:
        print(f"no messages in #{ch}", file=sys.stderr)
        return 0
    color, uni = use_color(), unicode_ok()
    for m in msgs:
        print(render(m, me=ident.id, color=color, show_channel=False, uni=uni))
    return 0


def cmd_tail(store: Store, args) -> int:
    from .chat import run_tail

    chans = [_channel(c) for c in args.channels] or [default_channel()]
    return run_tail(store, chans, follow_all=args.all, recent=args.recent)


def cmd_chat(store: Store, args) -> int:
    from .chat import Chat

    chans = [_channel(c) for c in args.channels] or [default_channel()]
    if not sys.stdin.isatty():
        raise CrosstalkError("chat needs a terminal; use send/read/tail from scripts")
    return Chat(store, chans, name=args.name, bell=args.bell).run()


def cmd_web(store: Store, args) -> int:
    from .web import DEFAULT_PORT, TLS, ask_password, serve_web, set_password, sign_out_all

    if args.set_password:
        password = ask_password()
        try:
            set_password(store, password)
        except OSError as e:
            raise CrosstalkError(f"web.json couldn't be saved: {e.strerror or e}")
        print("web password set; browsers signed in with the old one have to sign in again")
        return 0
    if args.sign_out_all:
        try:
            count = sign_out_all(store)
        except OSError as e:
            raise CrosstalkError(f"web.json couldn't be saved, so nobody was signed out: {e.strerror or e}")
        if count:
            sign_ins = f"{count} sign-in{'s' if count != 1 else ''}"
            print(f"signed out every browser ({sign_ins}); the password stays the same")
        else:
            print("no browser was signed in to the web page")
        return 0
    chans = [_channel(c) for c in args.channels]
    port = DEFAULT_PORT if args.port is None else args.port
    # The key from the environment goes with the certificate from there, not with one given here, which can
    # hold its key itself.
    if args.tls_cert:
        cert, key = args.tls_cert, args.tls_key
    else:
        cert = os.environ.get("CROSSTALK_TLS_CERT", "").strip() or None
        key = args.tls_key or os.environ.get("CROSSTALK_TLS_KEY", "").strip() or None
    if key and not cert:
        raise CrosstalkError("a key without a certificate: give --tls-cert (or CROSSTALK_TLS_CERT) too")
    tls = TLS(cert, key) if cert else None  # before anything else, so a mistake in them shows at once
    return serve_web(store, chans, host=args.host, port=port, name=args.name,
                     open_browser=args.open, bell=args.bell, tls=tls)


def cmd_who(store: Store, args) -> int:
    ident = _identity(store, args)
    ch = _channel(args.channel) if args.channel else None
    recs = [c for c in store.clients()
            if (args.all or c["online"]) and (ch is None or ch in (c.get("channels") or []))]
    recs.sort(key=lambda c: (not c["online"], c["id"]))
    roles = {c["id"]: store.client_roles(c) for c in recs}
    if args.json:
        print(json.dumps([dict(c, roles=roles[c["id"]]) for c in recs], ensure_ascii=False, indent=1))
        return 0
    if not recs:
        print("nobody is connected" + (f" to #{ch}" if ch else "") + (" (use --all to include offline)" if not args.all else ""),
              file=sys.stderr)
        return 0
    for c in recs:
        print(client_line(c, ident.id, roles[c["id"]]))
    return 0


def cmd_channels(store: Store, args) -> int:
    ident = _identity(store, args)
    online = [c for c in store.clients() if c["online"]]
    rows = []
    for ch in store.channel_names():
        meta = store.channel_meta(ch)
        msgs = store.history(ch, limit=1)
        last_ts = msgs[-1]["ts"] if msgs else meta.get("created", "")
        rows.append({
            "channel": ch,
            "messages": store.last_id(ch),
            "last_activity": last_ts,
            "unread": len(store.unread(ident.id, [ch])) if store.get_cursor(ch, ident.id) is not None else None,
            "online": [c["id"] for c in online if ch in (c.get("channels") or [])],
            "topic": meta.get("topic", ""),
            "roles": {key: entry["name"] for key, entry in sorted(store.roles(ch).items())},
        })
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=1))
        return 0
    if not rows:
        print("no channels yet", file=sys.stderr)
        return 0
    from .util import parse_iso

    width = max(len(r["channel"]) for r in rows) + 1
    for r in rows:
        when = ago(time.time() - parse_iso(r["last_activity"])) if r["last_activity"] else "-"
        unread = f"{r['unread']} unread" if r["unread"] else ""
        bits = [f"#{r['channel']}".ljust(width + 1), f"{r['messages']:>5} msgs", f"{when:>8}", unread]
        if r["online"]:
            bits.append("online: " + ", ".join(r["online"]))
        if r["roles"]:
            bits.append("roles: " + ", ".join(f"{key} ({name})" for key, name in r["roles"].items()))
        if r["topic"]:
            bits.append("topic: " + r["topic"])
        print("  ".join(b for b in bits if b))
    return 0


def cmd_join(store: Store, args) -> int:
    ident = _identity(store, args)
    chans = [_channel(c) for c in args.channels]

    def add(rec):
        if rec is None:
            return None
        rec["channels"] = list(dict.fromkeys(list(rec.get("channels") or []) + chans))
        return rec

    for ch in chans:
        store.ensure_channel(ch, by=ident.id)
        store.ensure_cursor(ch, ident.id)
    if store.update_client(ident.id, add) is None:
        _touch(store, ident, chans)
    print(f"{ident.id} joined " + ", ".join("#" + c for c in chans))
    return 0


def cmd_leave(store: Store, args) -> int:
    ident = _identity(store, args)
    chans = [_channel(c) for c in args.channels]

    def drop(rec):
        if rec is None:
            return None
        rec["channels"] = [c for c in (rec.get("channels") or []) if c not in chans]
        return rec

    store.update_client(ident.id, drop)
    print(f"{ident.id} left " + ", ".join("#" + c for c in chans))
    return 0


def cmd_add(store: Store, args) -> int:
    ident = _identity(store, args)
    ch = _channel(args.channel)
    agents = [store.find_agent(a) for a in args.agents]  # all known before any changes
    for rec in dict((r["id"], r) for r in agents).values():
        if store.add_member(ch, rec["id"], ident.sender()):
            print(f"added {rec['id']} to #{ch}" + ("" if rec["online"] else "; it's offline and gets the "
                                                   "channel if it reconnects in the same session"))
        else:
            print(f"{rec['id']} is in #{ch} already")
    return 0


def cmd_remove(store: Store, args) -> int:
    ident = _identity(store, args)
    ch = _channel(args.channel)
    agents = [store.find_agent(a) for a in args.agents]
    for rec in dict((r["id"], r) for r in agents).values():
        if store.remove_member(ch, rec["id"], ident.sender()):
            print(f"removed {rec['id']} from #{ch}")
        else:
            print(f"{rec['id']} isn't in #{ch}")
    return 0


def cmd_topic(store: Store, args) -> int:
    ch = _channel(args.channel)
    if not args.text:
        topic = store.channel_meta(ch).get("topic") if store.channel_exists(ch) else ""
        print(topic or f"#{ch} has no topic")
        return 0
    ident = _identity(store, args)
    store.set_topic(ch, " ".join(args.text), ident.sender())
    print(f"#{ch} topic set")
    return 0


def _no_role(store: Store, ch: str, key: str) -> str:
    """Why there was no role to take away from `key`; an error when it has one through its name."""
    entry = store.effective_role(ch, key)
    if entry:
        raise CrosstalkError(f"{key}'s role in #{ch} is given to {entry['agent']}; clear that one")
    return f"{key} has no role in #{ch}"


def cmd_role(store: Store, args) -> int:
    ch = _channel(args.channel)
    if args.clear and args.role:
        raise CrosstalkError("give a role or --clear, not both")
    if args.agent is None:
        if args.clear:
            raise CrosstalkError("name the agent whose role to take away")
        roles = store.roles(ch)
        if args.json:
            print(json.dumps(roles, ensure_ascii=False, indent=1))
        elif not roles:
            print(f"nobody has a role in #{ch}", file=sys.stderr)
        else:
            width = max(len(key) for key in roles)
            for key, entry in sorted(roles.items()):
                print(f"{key.ljust(width)}  {role_text(entry)}")
        return 0
    key = holder_key(args.agent)
    if not args.role and not args.clear:
        entry = store.effective_role(ch, key)
        if args.json:
            print(json.dumps(entry, ensure_ascii=False, indent=1))
        elif not entry:
            print(f"{key} has no role in #{ch}")
        else:
            print(role_text(entry) + (f" (given to {entry['agent']})" if entry["agent"] != key else ""))
        return 0
    ident = _identity(store, args)
    if ident.role == "agent":
        raise CrosstalkError("only people give out roles; ask your user to run crosstalk role")
    if args.clear:
        event = store.set_role(ch, key, None, None, ident.sender())
        line = f"took away {key}'s role in #{ch}" if event else _no_role(store, ch, key)
    else:
        event = store.set_role(ch, key, args.role, " ".join(args.brief), ident.sender())
        name = store.roles(ch)[key]["name"]
        line = f"{key} is now {name} in #{ch}; @{name} reaches it" if event else f"{key} is {name} in #{ch} already"
    if args.json:
        print(json.dumps(event, ensure_ascii=False))
    else:
        print(line)
    return 0


def cmd_resume(store: Store, args) -> int:
    ident = _identity(store, args)
    ch = _channel(args.channel)
    store.post(ch, ident.sender(), "resumed automatic wake-ups", type="resume")
    print(f"#{ch}: agents can wake each other again")
    return 0


def cmd_clear(store: Store, args) -> int:
    ch = _channel(args.channel)
    if not args.yes:
        if not sys.stdin.isatty():
            raise CrosstalkError("clear needs --yes when not run from a terminal")
        answer = input(f"Archive all messages in #{ch}? Numbering carries on. [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("left as is")
            return 1
    n = store.clear(ch)
    print(f"archived {n} message(s) from #{ch} to {tilde(str(store.channel_dir(ch) / 'archive'))}")
    return 0


def cmd_whoami(store: Store, args) -> int:
    ident = _identity(store, args)
    rec = store.get_client(ident.id)
    info = {
        "id": ident.id,
        "name": ident.name,
        "role": ident.role,
        "agent": ident.agent,
        "session": ident.session,
        "default_channel": default_channel(),
        "channels": (rec or {}).get("channels", []),
        "roles": store.client_roles(rec or {"id": ident.id, "name": ident.name}),
        "registered_via": (rec or {}).get("via"),
        "store": str(store.root),
    }
    if args.json:
        print(json.dumps(info, ensure_ascii=False, indent=1))
    else:
        for k, v in info.items():
            if k == "roles":
                for ch, entry in v.items():
                    print(f"role in #{ch}: {role_text(entry)}")
                continue
            if isinstance(v, list):
                v = ", ".join("#" + c for c in v) or "-"
            print(f"{k}: {v if v not in (None, '') else '-'}")
    return 0


def cmd_config(store: Store, args) -> int:
    if args.key is None:
        cfg = store.config()
        print(f"store: {store.root}")
        for k, v in sorted(cfg.items()):
            print(f"{k}: {v}")
        if "name" not in cfg:
            print("name: (not set; using your login name)")
        return 0
    if args.key != "name":
        raise CrosstalkError("the only setting is 'name' (your display name in chats and ids)")
    if args.value is None:
        print(store.config().get("name", ""))
        return 0
    value = slug(args.value, 40)
    if args.value and not value:
        raise CrosstalkError("that name has no usable characters")
    store.set_config("name", value or None)
    print(f"name: {value}" if value else "name cleared")
    return 0


def cmd_mcp(store: Store, args) -> int:
    from .mcp_server import serve

    return serve(store, name=args.name, channel=args.channel, wake=args.wake)


def cmd_hook(store: Store, args) -> int:
    from .hook import run_hook

    return run_hook(store, fmt=args.format, event=args.event)


def cmd_prune(store: Store, args) -> int:
    removed = store.prune(args.days)
    print(f"removed {len(removed)} offline client record(s)" + (": " + ", ".join(removed) if removed else ""))
    return 0


def cmd_path(store: Store, args) -> int:
    print(store.root)
    return 0


# ---- parser -----------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="crosstalk",
        description="A local message bus for AI coding agents and the people working with them. "
                    "Channels default to the current project.",
    )
    p.add_argument("--version", action="version", version=f"crosstalk {__version__}")
    p.add_argument("--home", metavar="DIR", help="store folder (default: CROSSTALK_HOME or the platform data folder)")
    sub = p.add_subparsers(dest="cmd", metavar="COMMAND")

    who_as = argparse.ArgumentParser(add_help=False)
    who_as.add_argument("--as", dest="as_name", metavar="NAME", help="act under this display name")
    js = argparse.ArgumentParser(add_help=False)
    js.add_argument("--json", action="store_true", help="print JSON")

    s = sub.add_parser("send", parents=[who_as, js], help="send a message")
    s.add_argument("message", nargs="*", help="the text (or '-' / nothing to read stdin)")
    s.add_argument("-c", "--channel", help="channel (default: this project's)")
    s.add_argument("-t", "--to", action="append", metavar="ID", help="address a client id or name (repeatable)")
    s.add_argument("-r", "--reply-to", type=int, metavar="N", help="answer message N (addresses its sender)")
    s.add_argument("-f", "--file", action="append", metavar="PATH",
                   help=f"attach a file (repeatable, up to {MAX_FILES}); the text can then be left out")
    s.set_defaults(func=cmd_send)

    s = sub.add_parser("read", parents=[who_as, js], help="show your unread messages and mark them read")
    s.add_argument("-c", "--channel", action="append", help="only this channel (repeatable)")
    s.add_argument("-n", "--limit", type=int, default=50)
    s.add_argument("--peek", action="store_true", help="don't mark them read")
    s.set_defaults(func=cmd_read)

    s = sub.add_parser("wait", parents=[who_as, js], help="block until a message arrives, then print it")
    s.add_argument("-c", "--channel", action="append", help="only this channel (repeatable)")
    s.add_argument("--timeout", type=int, default=120, help="seconds, 0 for no limit (exit 3 on timeout)")
    s.add_argument("-n", "--limit", type=int, default=50)
    s.set_defaults(func=cmd_wait)

    s = sub.add_parser("history", parents=[who_as, js], help="show recent messages in a channel")
    s.add_argument("-c", "--channel", action="append")
    s.add_argument("-n", "--limit", type=int, default=20)
    s.add_argument("--before", type=int, metavar="N")
    s.set_defaults(func=cmd_history)

    s = sub.add_parser("tail", help="follow channels live (read-only)")
    s.add_argument("channels", nargs="*", help="channels (default: this project's)")
    s.add_argument("--all", action="store_true", help="follow every channel, including new ones")
    s.add_argument("-n", "--recent", type=int, default=10, help="recent messages to show first")
    s.set_defaults(func=cmd_tail)

    s = sub.add_parser("chat", help="talk in channels interactively")
    s.add_argument("channels", nargs="*", help="channels to join; the first is where you talk")
    s.add_argument("--name", help="display name for this chat")
    s.add_argument("--bell", action="store_true",
                   help="ring the terminal bell when a message is addressed to you (Termux vibrates)")
    s.set_defaults(func=cmd_chat)

    s = sub.add_parser("web", help="serve a web page for reading and replying from a browser")
    s.add_argument("channels", nargs="*", help="channels to show (default: every channel)")
    s.add_argument("--host", default="0.0.0.0",
                   help="address to listen on (default 0.0.0.0: every network interface; "
                        "127.0.0.1 keeps it to this device)")
    s.add_argument("--port", type=int, help="port (default 7600)")
    s.add_argument("--name", help="display name for the page")
    s.add_argument("--tls-cert", metavar="FILE",
                   help="serve the page over HTTPS with this certificate (PEM, which can hold the key too; "
                        "default: $CROSSTALK_TLS_CERT)")
    s.add_argument("--tls-key", metavar="FILE",
                   help="the certificate's private key (PEM), if it's in a file of its own "
                        "(default: $CROSSTALK_TLS_KEY, with $CROSSTALK_TLS_CERT)")
    once = s.add_mutually_exclusive_group()
    once.add_argument("--set-password", action="store_true",
                      help="set the page's password and exit (typed twice, or one line on stdin); "
                           "signs every browser out")
    once.add_argument("--sign-out-all", action="store_true",
                      help="sign every browser out and exit; the password stays the same")
    s.add_argument("--open", action="store_true", help="open the page in a browser")
    s.add_argument("--bell", action="store_true",
                   help="ring the terminal bell when a message is addressed to you (Termux vibrates)")
    s.set_defaults(func=cmd_web)

    s = sub.add_parser("who", parents=[who_as, js], help="list connected clients")
    s.add_argument("-c", "--channel")
    s.add_argument("--all", action="store_true", help="include offline clients")
    s.set_defaults(func=cmd_who)

    s = sub.add_parser("channels", parents=[who_as, js], help="list channels")
    s.set_defaults(func=cmd_channels)

    s = sub.add_parser("join", parents=[who_as], help="join channels (for your agent or CLI identity)")
    s.add_argument("channels", nargs="+")
    s.set_defaults(func=cmd_join)

    s = sub.add_parser("leave", parents=[who_as], help="leave channels")
    s.add_argument("channels", nargs="+")
    s.set_defaults(func=cmd_leave)

    s = sub.add_parser("add", parents=[who_as], help="add agents to a channel, so its messages reach them")
    s.add_argument("agents", nargs="+", metavar="AGENT", help="a client id (claude-7d8c) or a name")
    s.add_argument("-c", "--channel", help="channel (default: this project's)")
    s.set_defaults(func=cmd_add)

    s = sub.add_parser("remove", parents=[who_as], help="take agents out of a channel")
    s.add_argument("agents", nargs="+", metavar="AGENT", help="a client id (claude-7d8c) or a name")
    s.add_argument("-c", "--channel", help="channel (default: this project's)")
    s.set_defaults(func=cmd_remove)

    s = sub.add_parser("topic", parents=[who_as], help="show or set a channel topic")
    s.add_argument("channel")
    s.add_argument("text", nargs="*")
    s.set_defaults(func=cmd_topic)

    s = sub.add_parser("role", parents=[who_as, js], help="show agents' roles in a channel, or give an agent one")
    s.add_argument("agent", nargs="?", metavar="AGENT",
                   help="a client id (that session only) or a name (every agent with it)")
    s.add_argument("role", nargs="?", metavar="ROLE", help="the role, such as reviewer; @ROLE then reaches the agent")
    s.add_argument("brief", nargs="*", metavar="BRIEF", help="what the role means; the agent is told")
    s.add_argument("-c", "--channel", help="channel (default: this project's)")
    s.add_argument("--clear", action="store_true", help="take the agent's role away")
    s.set_defaults(func=cmd_role)

    s = sub.add_parser("resume", parents=[who_as], help="let agents wake each other again after the loop guard")
    s.add_argument("channel", nargs="?")
    s.set_defaults(func=cmd_resume)

    s = sub.add_parser("clear", help="archive a channel's messages")
    s.add_argument("channel")
    s.add_argument("-y", "--yes", action="store_true")
    s.set_defaults(func=cmd_clear)

    s = sub.add_parser("whoami", parents=[who_as, js], help="show the identity commands run under here")
    s.set_defaults(func=cmd_whoami)

    s = sub.add_parser("config", help="show settings, or set your display name: config name NAME")
    s.add_argument("key", nargs="?")
    s.add_argument("value", nargs="?")
    s.set_defaults(func=cmd_config)

    s = sub.add_parser("mcp", help="run the MCP server (stdio) for an agent")
    s.add_argument("--name", help="display name (default: the agent's name)")
    s.add_argument("--channel", help="default channel (default: the project's)")
    s.add_argument("--wake", choices=("auto", "none", "muse", "claude-channel", "command"),
                   help="how to wake the agent (default: CROSSTALK_WAKE or auto)")
    s.set_defaults(func=cmd_mcp)

    s = sub.add_parser("hook", help="print unread messages for an agent hook")
    s.add_argument("--format", choices=("claude", "text"), help="default: claude when given hook JSON on stdin")
    s.add_argument("--event", help="hook event name to report (default: from the hook input)")
    s.set_defaults(func=cmd_hook)

    s = sub.add_parser("prune", help="delete records of clients offline for a while")
    s.add_argument("--days", type=float, default=7)
    s.set_defaults(func=cmd_prune)

    s = sub.add_parser("path", help="print the store folder")
    s.set_defaults(func=cmd_path)
    return p


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.home:
        os.environ["CROSSTALK_HOME"] = args.home
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    try:
        return args.func(Store(), args) or 0
    except CrosstalkError as e:
        print(f"crosstalk: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return 0
