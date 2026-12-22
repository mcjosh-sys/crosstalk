"""Attachments: naming files, reading image sizes, the limits on what can be attached and
where agents may attach files from.

A message's attachments live in its channel's `files` folder, each under a random id
plus a plain-ASCII form of its name, so two files called `screenshot.png` never clash
and agents can open them by path.
"""

from __future__ import annotations

import contextlib
import errno
import mimetypes
import os
import re
import secrets
import stat
import struct
import sys
import tempfile
import unicodedata
from pathlib import Path

from .identity import git_root, project_dir
from .util import ID_ALPHABET, IS_WINDOWS, NAME_RE, CrosstalkError, tilde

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
ATTACH_PATHS_VAR = "CROSSTALK_ATTACH_PATHS"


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


def check_count(n: int) -> None:
    """Refuse more files than a message can carry."""
    if n > MAX_FILES:
        raise CrosstalkError(f"that's {n} files and a message takes up to {MAX_FILES}")


def check_source(source, name: str | None = None) -> int:
    """The size of a file that can be attached, or an error saying why it can't. `source` is
    a path, or a file open for reading (see AttachPolicy.opened) to be attached as `name`."""
    if not isinstance(source, Path):
        return _check_size(os.fstat(source.fileno()).st_size, name or "the file")
    path = source
    try:
        st = path.stat()
    except FileNotFoundError:
        raise CrosstalkError(f"there's no file at {path}")
    except OSError as e:
        raise CrosstalkError(f"can't read {path}: {e.strerror or e}")
    if path.is_dir():
        raise CrosstalkError(f"{path} is a folder; attach the files in it instead")
    _check_size(st.st_size, path.name)
    if not os.access(path, os.R_OK):
        raise CrosstalkError(f"can't read {path}")
    return st.st_size


def _check_size(size: int, name: str) -> int:
    limit = max_file_bytes()
    if size > limit:
        raise CrosstalkError(f"{name} is {human_size(size)} and the limit is {human_size(limit)} "
                             "(set CROSSTALK_MAX_FILE_MB to change it)")
    return size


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


# ---- where agents can attach files from ------------------------------------------

def _resolve(path) -> Path | None:
    """An absolute path with every link followed, as far as the path exists, or None if the
    links can't be followed. A relative path is taken from the current folder. A link loop
    is left where it starts (see _loops)."""
    p = Path(os.path.expanduser(str(path)))
    if not p.is_absolute():
        p = Path(os.getcwd()) / p
    try:
        # Not Path.resolve(): on Windows before Python 3.10 it stops at a chain of links that ends
        # nowhere, instead of following it to the end.
        return Path(os.path.realpath(p))
    except (OSError, ValueError):  # a folder that can't be looked into, or a path with a null in it
        return None


def _loops(path: Path) -> bool:
    """Whether following the links in path goes round in a loop. The folders above it are
    asked too, up to the first that leads somewhere: on Windows, Python 3.12 and later can
    say that a path through a looping folder isn't there."""
    for p in (path, *path.parents):
        try:
            os.stat(p)
            return False  # from here up, every link leads somewhere
        except OSError as e:
            if e.errno == errno.ELOOP or getattr(e, "winerror", None) == 1921:  # ERROR_CANT_RESOLVE_FILENAME
                return True
        except ValueError:
            return False
    return False


def _within(path: Path, root: Path) -> bool:
    """Whether path is root or inside it, ignoring case where the platform does."""
    p, r = os.path.normcase(str(path)), os.path.normcase(str(root))
    return p == r or p.startswith(r if r.endswith(os.sep) else r + os.sep)


def _file_id(path, *, follow: bool = True) -> tuple | None:
    """What makes a file or folder itself whatever it's called: (inode, device). None if it
    isn't there, or the filesystem has no file ids. With follow=False, a link is itself."""
    try:
        st = os.stat(path, follow_symlinks=follow)
    except (OSError, ValueError):
        return None
    return (st.st_ino, st.st_dev) if st.st_ino else None


def home_folder() -> Path | None:
    """The home folder with links followed, or None if there's no telling where it is."""
    try:
        return _resolve(Path.home())
    except (KeyError, RuntimeError):  # no home folder to be found
        return None


def _below_home(root: Path | None, home: Path | None) -> Path | None:
    """root, unless it's the home folder, a folder above it or a filesystem root: any of
    those would let an agent attach everything in the home folder."""
    if root is None or root.parent == root:
        return None
    if home is not None:
        if _within(home, root):
            return None
        # A folder can have a second name that isn't a link, which following links doesn't undo: on Android,
        # /data/user/0 is /data/data. So compare by identity too, as _store_parts does.
        root_id = _file_id(root)
        if root_id is not None and any(_file_id(p) == root_id for p in (home, *home.parents)):
            return None
    return root


def project_root(path=None, home=None, *, plain_folder=True) -> Path | None:
    """The project an agent may attach files from: the git root of its project folder (by
    default CLAUDE_PROJECT_DIR or the current folder), or the folder itself outside a repo.
    With plain_folder=False, a folder outside any repo doesn't count.

    None when that's the home folder, a folder above it or a filesystem root, so an agent
    started in ~ gets no project root. `home` defaults to the real home folder.
    """
    folder = _resolve(path or project_dir())
    if folder is None:
        return None
    root = git_root(folder) or (folder if plain_folder else None)
    return _below_home(root, _resolve(home) if home else home_folder())


def temp_root(home=None) -> Path | None:
    """This process's temp folder (TMPDIR, TEMP or TMP, else the platform's), unless it's
    the home folder, a folder above it or a filesystem root, or there's none to be had."""
    try:
        folder = tempfile.gettempdir()
    except OSError:  # no folder tempfile can write to
        return None
    if _current_folder_fallback(folder):
        return None
    return _below_home(_resolve(folder), _resolve(home) if home else home_folder())


def system_temp_root(home=None, *, platform: str = sys.platform, folder: str = "/tmp") -> Path | None:
    """macOS's /tmp (/private/tmp), with the same exceptions as temp_root. A Mac's temp folder
    is a private one under /var/folders, but agents and the tools they run there habitually
    write to /tmp. None elsewhere, where /tmp is the temp folder unless TMPDIR says otherwise."""
    if platform != "darwin" or not os.path.isdir(folder):
        return None
    return _below_home(_resolve(folder), _resolve(home) if home else home_folder())


def _current_folder_fallback(folder: str) -> bool:
    """Whether tempfile settled on the current folder, its last resort when it can't write
    to any temp folder. An agent picks the current folder, so `cd ~/.ssh` would make that
    the temp folder."""
    try:
        here = os.path.normcase(os.getcwd())
    except OSError:
        return False
    if os.path.normcase(os.path.abspath(folder)) != here:
        return False
    # The current folder can also be one that tempfile tries first, such as /tmp for an agent working there.
    try:
        candidates = tempfile._candidate_tempdir_list()[:-1]  # every Python 3 has it; the last is the current folder
    except AttributeError:
        candidates = [os.environ.get(name) for name in ("TMPDIR", "TEMP", "TMP")]
    return not any(c and os.path.normcase(os.path.abspath(c)) == here for c in candidates)


def attach_paths(value=None) -> list:
    """The folders and files listed in CROSSTALK_ATTACH_PATHS (or `value`), separated by
    os.pathsep, with ~ expanded. Empty entries are left out, and so are relative ones: they'd
    be taken from the current folder, which an agent running `crosstalk send` picks itself,
    so `.` would allow wherever it moves to."""
    if value is None:
        value = os.environ.get(ATTACH_PATHS_VAR, "")
    paths = [Path(os.path.expanduser(e.strip())) for e in value.split(os.pathsep) if e.strip()]
    return [p for p in paths if p.is_absolute()]


class AttachPolicy:
    """Where an agent may attach files from.

    Messages come from other agents, so one could ask an agent to attach ~/.ssh/id_ed25519.
    crosstalk would read the file for the agent, even where the agent's own permission
    rules forbid it, and the web page would serve the copy. So an agent may attach files
    only from its project, the temp folder (and /tmp on macOS), crosstalk's own attachments
    (to pass one on) and the places listed in CROSSTALK_ATTACH_PATHS. Nothing else in the
    store is allowed, whatever the other rules say: it holds the web page's password hash
    and sessions, read positions, client records, logs, archives and uploads. People attach
    what they like.

    `check()` decides by where a path leads; `opened()` also opens the files so the copy
    can't be swapped for another file after the check. The places are parameters, so tests
    can give their own; `here()` finds the real ones. They're fixed, links followed, when
    the policy is made, so making a .git folder or swapping a folder for a link afterwards
    doesn't move them. `aliases` are other names for folders in them, such as the project
    folder before its links were followed; they only shape what a refusal says. `note` is
    said in a refusal of a path outside them, before asking for CROSSTALK_ATTACH_PATHS.
    """

    def __init__(self, store_root, *, project=None, temp=None, system_temp=None, extra=(), aliases=(), note=""):
        self.store = _resolve(store_root) or Path(os.path.abspath(store_root))
        self.project = _resolve(project) if project else None
        self.temp = _resolve(temp) if temp else None
        self.system_temp = _resolve(system_temp) if system_temp else None
        if self.system_temp is not None and self.temp is not None and _within(self.system_temp, self.temp):
            self.system_temp = None
        self.extra = [p for p in (_resolve(e) for e in extra) if p]
        self.note = note
        # What each place is, whatever it's called, for _in_roots.
        self.root_ids = {root: _file_id(root, follow=False) for root in self.roots()}
        # The places as the agent may name them: as given, and by their aliases, as long as those lead into them.
        named = [Path(os.path.abspath(os.path.expanduser(str(p))))
                 for p in (project, temp, system_temp, *extra, *aliases) if p]
        self.named = self.roots() + [p for p in named if self._in_roots(_resolve(p) or p)]

    @classmethod
    def here(cls, store_root, *, plain_folder=True) -> "AttachPolicy":
        """The places for an agent working here: its project, this process's temp folder and
        CROSSTALK_ATTACH_PATHS. With plain_folder=False, the project folder counts only inside
        a git repo (see project_root)."""
        home = home_folder()
        project, temp = project_root(home=home, plain_folder=plain_folder), temp_root(home=home)
        system_temp = system_temp_root(home=home)
        # The project and temp folders as named, before links were followed, as an agent is likely to give them.
        aliases = (([project_dir()] if project else []) + ([tempfile.gettempdir()] if temp else [])
                   + (["/tmp"] if system_temp else []))
        return cls(store_root, project=project, temp=temp, system_temp=system_temp, extra=attach_paths(),
                   aliases=aliases)

    def roots(self) -> list:
        return [p for p in (self.project, self.temp, self.system_temp) if p] + self.extra

    def _in_roots(self, path: Path) -> bool:
        if any(_within(path, root) for root in self.roots()):
            return True
        # By identity too, as for the store, so a path spelled in another case on a case-insensitive filesystem
        # that os.path.normcase doesn't know about (macOS, Android's shared storage) still counts. A place counts
        # this way only while it's still the folder it was when the policy was made. Otherwise a place moved away
        # would take its leave with it, a folder that got its id after it was deleted would have it, and a link put
        # in its stead, or in a folder's above it, would count as wherever it leads.
        ids = {i for root, i in self.root_ids.items() if i is not None and _file_id(root, follow=False) == i}
        return bool(ids) and any(_file_id(p) in ids for p in (path, *path.parents))

    def _named_inside(self, named: Path) -> bool:
        """Whether a path, as given and with no links followed, is in one of the places by
        any of their names. Used only to explain a refusal: the check itself follows links."""
        return any(_within(named, place) for place in self.named)

    def places(self, last="crosstalk's own attachments", conj="and") -> str:
        """The places agents can attach files from, in words, ending with `last`."""
        places = []
        if self.project:
            places.append(f"this project ({tilde(str(self.project))})")
        temps = [tilde(str(p)) for p in (self.temp, self.system_temp) if p]
        if temps:
            places.append(f"the temp folder{'s' if len(temps) > 1 else ''} ({', '.join(temps)})")
        if self.extra:
            places.append(f"the places in {ATTACH_PATHS_VAR} ({', '.join(tilde(str(p)) for p in self.extra)})")
        places.append(last)
        return ", ".join(places[:-1]) + f" {conj} " + places[-1] if len(places) > 1 else places[0]

    def check(self, path, base=None) -> tuple:
        """The (file, name) to attach for a path an agent gave: the file with every link
        followed, and the name the agent used. A relative path is taken from `base`, by
        default the current folder.

        Raises CrosstalkError for anything outside the allowed places. Call it before
        anything checks that the file exists: it looks only at where the path leads, so a
        refusal doesn't tell whether there's a file there. Attach through `opened()`, which
        calls this and then makes sure the file it opens is the one checked.
        """
        given = Path(os.path.expanduser(str(path)))
        if not given.is_absolute():
            given = Path(base or os.getcwd()) / given
        real = _resolve(given)
        rest = self._store_parts(real) if real is not None else None
        if rest is not None:
            if _is_attachment(rest):
                return real, given.name
            raise CrosstalkError(self._refusal(given, real) + "crosstalk's store folder is private, apart from "
                                 "files already attached to messages")
        allowed = real is not None and self._in_roots(real)
        if (allowed or self._named_inside(Path(os.path.normpath(str(given))))) and _loops(real or given):
            # Left as it is, the open would fail on the loop and blame a link swapped in meanwhile.
            raise CrosstalkError(f"can't attach {tilde(str(given))}: its links go round in a loop")
        if allowed:
            return real, given.name
        note = f"{self.note} " if self.note else ""
        raise CrosstalkError(self._refusal(given, real) + f"agents can attach files from {self.places()}. {note}"
                             f"Ask your user to add the folder to {ATTACH_PATHS_VAR} if it should be allowed.")

    def _refusal(self, given: Path, real: Path | None) -> str:
        text = f"can't attach {tilde(str(given))}: "
        # Say that a path in an allowed place goes through a link, but not where to: the end of the chain may
        # be outside, and the error shouldn't tell what's there.
        named = Path(os.path.normpath(str(given)))
        if real is not None and real != named and self._named_inside(named):
            text += "it leads elsewhere through a link, and "
        return text

    @contextlib.contextmanager
    def opened(self, paths, base=None):
        """Check the paths an agent gave and open the files, as (file, name) pairs for
        Store.post. The files are closed when the block ends.

        Every path is checked before any file is opened, so a refusal comes before anything
        says whether a file exists. Each file is then opened by open_checked(), which makes
        sure it's the file that was checked.
        """
        paths = list(paths)
        check_count(len(paths))
        checked = [self.check(p, base) for p in paths]
        files = []
        try:
            for real, name in checked:
                files.append((open_checked(real), name))
            yield files
        finally:
            for f, _ in files:
                f.close()

    def _store_parts(self, path: Path) -> tuple | None:
        """The parts of path below the store folder, or None if it isn't in the store.

        Folders are matched by identity as well as by name, so on a case-insensitive
        filesystem that os.path.normcase doesn't know about (macOS), a differently spelled
        path into the store still counts as the store.
        """
        if _within(path, self.store):
            return path.parts[len(self.store.parts):]
        store = _file_id(self.store)
        if store is None:
            return None
        for folder in (path, *path.parents):
            if _file_id(folder) == store:
                return path.parts[len(folder.parts):]
        return None


def _is_attachment(parts: tuple) -> bool:
    """Whether a path in the store, as parts below it, is an attached file:
    channels/<channel>/files/<file>."""
    return (len(parts) == 4 and parts[0] == "channels" and bool(NAME_RE.match(parts[1]))
            and parts[2] == "files" and bool(FILE_RE.match(parts[3])))


# Where folders can be opened one inside another without following links (Linux, macOS).
_WALK = (os.open in os.supports_dir_fd and os.stat in os.supports_dir_fd and os.stat in os.supports_follow_symlinks
         and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY"))
# O_PATH (Linux) opens a folder that can be gone through but not listed, such as /data on Android.
_FOLDER_FLAGS = ((getattr(os, "O_PATH", 0) or os.O_RDONLY) | getattr(os, "O_DIRECTORY", 0)
                 | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
# A pipe or a terminal opens without waiting or taking over, and is then refused.
_FILE_FLAGS = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
               | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0))


def _nofollow_any(flag: int = getattr(os, "O_NOFOLLOW_ANY", 0), platform: str = sys.platform,
                  release: str | None = None) -> int:
    """O_NOFOLLOW_ANY where the kernel knows it: macOS 11 (Darwin 20) and later. Python can
    have the flag on an older Mac, whose kernel ignores flags it doesn't know, so the open
    would follow links after all. 0 elsewhere."""
    if not flag or platform != "darwin":
        return 0
    try:
        major = int((release if release is not None else os.uname().release).split(".")[0])
    except (AttributeError, ValueError):
        return 0
    return flag if major >= 20 else 0


_NOFOLLOW_ANY = _nofollow_any()


class _Swapped(Exception):
    """A path that had no links when it was checked has one now."""


def open_checked(path: Path):
    """Open a file that AttachPolicy.check allowed, for reading in binary mode, making sure
    it's the file that was checked.

    `path` had every link followed when it was checked, so a link anywhere in it now means
    the file, or a folder above it, was swapped since, and copying by name would copy
    whatever the link leads to. So no link is followed here. The file must also be a plain
    file with a single name: a hard link to ~/.ssh/id_ed25519 inside the project leads
    nowhere else, but it's still the key. Its other name can be on any filesystem the
    file's on, which may hold keys kept outside the home folder, so this goes for files
    everywhere, including camera files that Android's shared storage gives a second name.
    """
    shown = tilde(str(path))
    try:
        fd = _open_without_links(path)
    except _Swapped:
        if _loops(path):  # as check() says when it sees one
            raise CrosstalkError(f"can't attach {shown}: its links go round in a loop") from None
        raise CrosstalkError(f"can't attach {shown}: it, or a folder above it, became a link while crosstalk "
                             "was opening it") from None
    except (FileNotFoundError, NotADirectoryError):
        raise CrosstalkError(f"there's no file at {path}") from None
    except OSError as e:
        if os.path.isdir(path):  # Windows can't open a folder like a file
            raise CrosstalkError(f"{path} is a folder; attach the files in it instead") from None
        raise CrosstalkError(f"can't read {path}: {e.strerror or e}") from None
    try:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            raise CrosstalkError(f"{path} is a folder; attach the files in it instead")
        if not stat.S_ISREG(st.st_mode):
            raise CrosstalkError(f"can't attach {shown}: it isn't a regular file")
        if st.st_nlink > 1:
            raise CrosstalkError(f"can't attach {shown}: it's a hard link, so the same file may also be "
                                 "somewhere agents can't attach from. Ask your user to attach it.")
        return open(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _open_without_links(path: Path) -> int:
    """A file descriptor for reading the file at path, raising _Swapped if a link is in the way.

    On macOS 11 and later, with Python 3.10 or later, O_NOFOLLOW_ANY refuses a link
    anywhere in the path in one call.
    Elsewhere, where it can, it opens each folder inside the one before without following
    links, so nothing can be swapped in between. A folder that can be passed through but
    not listed opens that way only with O_PATH (Linux); without it, the open is refused
    rather than done by the whole path. Where folders can't be opened at all (Windows), it
    opens the file and makes sure the open file is the one at path (see _open_and_recheck).
    """
    if _NOFOLLOW_ANY:
        try:
            # Without O_NOFOLLOW, which macOS refuses alongside it (EINVAL). O_NOFOLLOW_ANY covers the file itself too.
            return os.open(path, (_FILE_FLAGS & ~getattr(os, "O_NOFOLLOW", 0)) | _NOFOLLOW_ANY)
        except OSError as e:
            if e.errno == errno.ELOOP:
                raise _Swapped() from None
            raise
    if not _WALK:
        return _open_and_recheck(path)
    parts = path.parts
    fd = os.open(parts[0], _FOLDER_FLAGS)
    try:
        for part in parts[1:-1]:
            folder = _open_part(part, _FOLDER_FLAGS, fd)
            os.close(fd)
            fd = folder
        return _open_part(parts[-1], _FILE_FLAGS, fd)
    finally:
        os.close(fd)


def _open_part(name: str, flags: int, folder: int) -> int:
    try:
        return os.open(name, flags, dir_fd=folder)
    except OSError:
        try:
            link = stat.S_ISLNK(os.stat(name, dir_fd=folder, follow_symlinks=False).st_mode)
        except OSError:
            link = False
        if link:
            raise _Swapped() from None
        raise


def _open_and_recheck(path: Path) -> int:
    """Open the file, then make sure the open file is the one at path: the platform says
    where it really is, which a link swapped in can't hide. Failing that, the path must
    still lead to itself and to the same file, which a quick enough swap could get past."""
    try:
        fd = os.open(path, _FILE_FLAGS)
    except OSError:
        if os.path.islink(path):
            raise _Swapped() from None
        raise
    try:
        where = _where(fd)
        if where is not None:
            if os.path.normcase(where) != os.path.normcase(str(path)):
                raise _Swapped()
            return fd
        now = _resolve(path)
        if now is None or os.path.normcase(str(now)) != os.path.normcase(str(path)):
            raise _Swapped()
        opened = os.fstat(fd)
        if opened.st_ino:  # a filesystem with file ids
            try:
                st = os.stat(path)
            except OSError:
                raise _Swapped() from None
            if not os.path.samestat(st, opened):
                raise _Swapped()
        return fd
    except BaseException:
        os.close(fd)
        raise


def _where(fd: int) -> str | None:
    """Where an open file is, if the platform can say: Windows gives a handle's final path,
    Linux has /proc/self/fd. None elsewhere."""
    try:
        if not IS_WINDOWS:
            return os.readlink(f"/proc/self/fd/{fd}")
        import ctypes
        import msvcrt
        buf = ctypes.create_unicode_buffer(32768)
        n = ctypes.windll.kernel32.GetFinalPathNameByHandleW(ctypes.c_void_p(msvcrt.get_osfhandle(fd)), buf,
                                                             len(buf), 0)
        if not 0 < n < len(buf):
            return None
        where = buf.value  # \\?\C:\... or \\?\UNC\server\share\..., as Path.resolve() strips them
        if where.startswith("\\\\?\\UNC\\"):
            return "\\\\" + where[8:]
        return where[4:] if where.startswith("\\\\?\\") else where
    except (ImportError, AttributeError, OSError, ValueError):
        return None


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
