"""Agent drive sessions: let an external agent drive a profile's browser.

A drive session owns one launched browser inside a dedicated thread (the
Playwright sync API is thread-bound, and the dashboard's own launches live
in their launch threads too — see ``src/gui/server._launch_worker`` and
``src/rpa/manager``). HTTP handlers never touch the page directly; they
enqueue a command and wait for the owning thread to execute it.

Commands (dicts with an ``action`` key):
    goto        {url, timeout_ms?}          -> {url, title}
    click       {selector, timeout_ms?}     -> {url}
    fill        {selector, text}            -> {url}
    type        {selector, text, delay_ms?} -> {url}   (real keystrokes)
    press       {key}                       -> {url}
    wait_for    {selector, timeout_ms?}     -> {url}
    wait        {ms}                        -> {url}
    screenshot  {full_page?}                -> {screenshot_b64, url}
    content     {}                          -> {url, title, text}
    eval        {script}                    -> {result}
    close       {}                          -> session ends

Every result dict carries ``ok`` (bool) and, on failure, ``error``.
"""

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import base64
import queue
import threading

_CMD_TIMEOUT_S = 90
_TEXT_LIMIT = 20000


class DriveError(Exception):
    """Raised for session-level problems (no session, closed, timeout)."""


class DriveSession:
    """One agent-controlled browser, owned by its dedicated thread."""

    def __init__(self, persona, launch_fn):
        """``launch_fn(persona)`` must return a LaunchedProfile-like object
        with ``.page`` and ``.close()`` (see src.browser.launcher)."""
        self._persona = persona
        self._launch_fn = launch_fn
        self.name = persona.get("name")
        self._queue: queue.Queue = queue.Queue()
        self._ready = threading.Event()
        self._launch_error = None
        self._launched = None
        self._closed = False
        self._thread = threading.Thread(
            target=self._run, name="drive-%s" % self.name, daemon=True)

    # -- lifecycle ------------------------------------------------------

    def start(self, timeout=_CMD_TIMEOUT_S):
        """Start the owner thread and wait for the browser to come up."""
        self._thread.start()
        if not self._ready.wait(timeout=timeout):
            raise DriveError("drive session launch timed out")
        if self._launch_error is not None:
            raise DriveError("drive launch failed: %s" % self._launch_error)
        return self

    @property
    def active(self) -> bool:
        return not self._closed and self._thread.is_alive()

    def execute(self, cmd: dict, timeout=_CMD_TIMEOUT_S) -> dict:
        """Run one command on the owner thread; returns its result dict."""
        if self._closed or not self._thread.is_alive():
            raise DriveError("drive session for '%s' is closed" % self.name)
        if not isinstance(cmd, dict) or not cmd.get("action"):
            raise DriveError("command must be a dict with an 'action'")
        reply: queue.Queue = queue.Queue(maxsize=1)
        self._queue.put((cmd, reply))
        try:
            return reply.get(timeout=timeout)
        except queue.Empty:
            raise DriveError(
                "drive command %r timed out after %ss"
                % (cmd.get("action"), timeout))

    def close(self):
        """Ask the owner thread to close the browser and end."""
        if self._closed:
            return
        try:
            self.execute({"action": "close"}, timeout=30)
        except DriveError:
            pass
        self._closed = True

    # -- owner thread ---------------------------------------------------

    def _run(self):
        try:
            self._launched = self._launch_fn(self._persona)
        except Exception as exc:  # launch failed: report via start()
            self._launch_error = str(exc)[:500]
            self._ready.set()
            return
        self._ready.set()
        while True:
            item = self._queue.get()
            if item is None:
                break
            cmd, reply = item
            action = cmd.get("action")
            try:
                result = self._dispatch(cmd)
            except Exception as exc:
                result = {"ok": False,
                          "error": "%s: %s" % (type(exc).__name__, exc)}
            reply.put(result)
            if action == "close":
                break
        self._closed = True
        try:
            self._launched.close()
        except Exception:
            pass

    # -- command implementations (owner thread only) --------------------

    def _dispatch(self, cmd: dict) -> dict:
        page = self._launched.page
        action = cmd.get("action")
        timeout = int(cmd.get("timeout_ms") or 30000)

        if action == "goto":
            page.goto(cmd["url"], wait_until="domcontentloaded",
                      timeout=timeout)
            return {"ok": True, "url": page.url, "title": page.title()}
        if action == "click":
            page.click(cmd["selector"], timeout=timeout)
            return {"ok": True, "url": page.url}
        if action == "fill":
            page.fill(cmd["selector"], cmd.get("text", ""), timeout=timeout)
            return {"ok": True, "url": page.url}
        if action == "type":
            page.press_sequentially(cmd["selector"], cmd.get("text", ""),
                                    delay=int(cmd.get("delay_ms") or 40),
                                    timeout=timeout)
            return {"ok": True, "url": page.url}
        if action == "press":
            page.keyboard.press(cmd["key"])
            return {"ok": True, "url": page.url}
        if action == "wait_for":
            page.wait_for_selector(cmd["selector"], timeout=timeout)
            return {"ok": True, "url": page.url}
        if action == "wait":
            page.wait_for_timeout(int(cmd.get("ms") or 1000))
            return {"ok": True, "url": page.url}
        if action == "screenshot":
            raw = page.screenshot(full_page=bool(cmd.get("full_page")))
            return {"ok": True, "url": page.url,
                    "screenshot_b64": base64.b64encode(raw).decode()}
        if action == "content":
            try:
                text = page.inner_text("body")
            except Exception:
                text = ""
            return {"ok": True, "url": page.url, "title": page.title(),
                    "text": (text or "")[:_TEXT_LIMIT]}
        if action == "eval":
            result = page.evaluate(cmd["script"])
            try:
                import json
                json.dumps(result)
            except (TypeError, ValueError):
                result = str(result)
            return {"ok": True, "result": result}
        if action == "close":
            return {"ok": True, "closed": True}
        return {"ok": False, "error": "unknown action %r" % action}


class DriveRegistry:
    """All live drive sessions, keyed by profile name."""

    def __init__(self):
        self._sessions: dict = {}
        self._lock = threading.Lock()

    def open(self, persona, launch_fn) -> DriveSession:
        name = persona.get("name")
        with self._lock:
            existing = self._sessions.get(name)
            if existing is not None and existing.active:
                raise DriveError(
                    "profile '%s' already has an active drive session" % name)
            session = DriveSession(persona, launch_fn)
            self._sessions[name] = session
        try:
            session.start()
        except Exception:
            with self._lock:
                self._sessions.pop(name, None)
            raise
        return session

    def get(self, name) -> DriveSession:
        with self._lock:
            session = self._sessions.get(name)
        if session is None or not session.active:
            raise DriveError("no active drive session for '%s'" % name)
        return session

    def is_active(self, name) -> bool:
        with self._lock:
            session = self._sessions.get(name)
        return session is not None and session.active

    def close(self, name):
        with self._lock:
            session = self._sessions.pop(name, None)
        if session is not None:
            session.close()

    def names(self) -> list:
        with self._lock:
            return [n for n, s in self._sessions.items() if s.active]
