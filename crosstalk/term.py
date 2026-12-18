"""Terminal title handling: names the terminal session and shows an unseen-message count.

On POSIX terminals (including Termux and tmux) the title is set with the xterm OSC 0
sequence. The previous title is saved on the terminal's title stack (CSI 22 t) and
restored on exit (CSI 23 t); terminals without a title stack ignore those. On Windows
the console title API is used, which works in both the classic console and Windows
Terminal. Set CROSSTALK_TITLE=0 to leave the title alone.
"""

from __future__ import annotations

import os
import re
import sys
import threading

from .util import IS_WINDOWS


def counted(base: str, unseen: int = 0, mentioned: bool = False) -> str:
    """A title with the unseen-message count in front, and "@" if one of them is for you."""
    if unseen <= 0:
        return base
    return f"({unseen}) " + ("@ " if mentioned else "") + base


def chat_title(channel: str, unseen: int = 0, mentioned: bool = False) -> str:
    return counted(f"crosstalk #{channel}", unseen, mentioned)


WEB_TITLE = "crosstalk web"


def _clean(text: str) -> str:
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", "", text)[:120]


def _win_get_title() -> str | None:
    try:
        import ctypes

        buf = ctypes.create_unicode_buffer(1024)
        n = ctypes.windll.kernel32.GetConsoleTitleW(buf, 1024)
        return buf.value if n else ""
    except Exception:
        return None


def _win_set_title(text: str) -> None:
    try:
        import ctypes

        ctypes.windll.kernel32.SetConsoleTitleW(text)
    except Exception:
        pass


class TerminalTitle:
    def __init__(self, stream=None, lock: threading.Lock | None = None):
        self.stream = stream or sys.stdout
        self.lock = lock or threading.Lock()
        try:
            tty = self.stream.isatty()
        except (AttributeError, ValueError):
            tty = False
        self.tty = tty
        self.enabled = tty and os.environ.get("CROSSTALK_TITLE", "1").strip().lower() not in ("0", "off", "no", "false")
        self.current: str | None = None
        self.saved: str | None = None
        self.started = False

    def _write(self, data: str) -> None:
        with self.lock:
            try:
                self.stream.write(data)
                self.stream.flush()
            except (OSError, ValueError):
                pass

    def set(self, text: str) -> None:
        if not self.enabled:
            return
        if not self.started:
            self.started = True
            if IS_WINDOWS:
                self.saved = _win_get_title()
            else:
                self._write("\x1b[22;0t")  # push the current title
        text = _clean(text)
        if text == self.current:
            return
        self.current = text
        if IS_WINDOWS:
            _win_set_title(text)
        else:
            self._write(f"\x1b]0;{text}\x07")

    def bell(self) -> None:
        """Ring the terminal bell (Termux vibrates, tmux flags the window)."""
        if self.tty:
            self._write("\a")

    def restore(self) -> None:
        if not (self.enabled and self.started):
            return
        self.started = False
        self.current = None
        if IS_WINDOWS:
            if self.saved is not None:
                _win_set_title(self.saved)
        else:
            self._write("\x1b[23;0t")  # pop the title saved at start
