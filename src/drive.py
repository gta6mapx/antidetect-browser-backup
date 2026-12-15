"""Agent drive sessions: let an external agent drive a profile's browser.

A drive session owns one launched browser inside a dedicated thread (the
Playwright sync API is thread-bound, and the dashboard's own launches live
in their launch threads too — see ``src/gui/server._launch_worker`` and
``src/rpa/manager``). HTTP handlers never touch the page directly; they
enqueue a command and wait for the owning thread to execute it.

Commands (dicts with an ``action`` key):
    goto        {url, timeout_ms?}          -> {url, title}
    back/forward {}                         -> {url, title}
    click       {selector, timeout_ms?}     -> {url}
    fill        {selector, text}            -> {url}   (instant, fast path)
    type        {selector, text, delay_ms?} -> {url}   (humanized keystrokes)
    press       {key}                       -> {url}
    hover       {selector}                  -> {url}
    select      {selector, value|label|index} -> {url}
    upload      {selector, files:[paths]}   -> {url}   (paths on THIS machine)
    scroll      {dy?, dx?, selector?}       -> {url}   (humanized wheel)
    wait_for    {selector, timeout_ms?}     -> {url}
    wait        {ms}                        -> {url}
    tabs        {}                          -> {tabs:[{index,url,title,active}]}
    tab_new     {url?}                      -> {tabs, url}
    tab_select  {index}                     -> {url, title}
    tab_close   {index?}                    -> {tabs, url}
    snapshot    {}                          -> {snapshot, elements, url, title}
        Accessibility snapshot (role/name tree) for selector picking;
        falls back to a DOM walk when the driver has no a11y tree.
        ``elements`` is the compact DOM list with stable refs
        (``e1``, ``e2``, ...) usable as selectors in click/fill/type/
        hover/select/upload/drag/fill_form until the next snapshot.
    reload      {}                          -> {url, title}
    drag        {selector, target}          -> {url}
    keyboard_type {text, delay_ms?}         -> {url}  (focused element)
    click_at    {x, y}                      -> {url}
    fill_form   {fields:[{selector,text}]}  -> {url, filled, errors}
    console_logs {limit?}                   -> {entries, total}
    network_log {limit?}                    -> {entries, total}
        (URLs are query-stripped: tokens in query strings never log)
    get_storage {kind?}                     -> {kind, items, count}
    set_storage {kind?, items|key+value, clear?} -> {kind, count}
    check_fingerprint {}                    -> {status, items, webrtc, probe}
        Live leak probe in a background about:blank tab, assessed
        against the persona (src/health/probe.py).
    screenshot  {full_page?}                -> {screenshot_b64, url}
    content     {}                          -> {url, title, text}
    cookies     {urls?}                     -> {cookies, count}
        Cookies from the running context. Values are credentials:
        only the AdsPower-compat facade (loopback + opt-in toggle)
        calls this; it is not exposed on the v1 drive command body.
    eval        {script}                    -> {result}
    request_human {reason}                  -> {request_id, status}
        Non-blocking operator handoff: registers a pending human request
        (captcha / phone verification / ...). The operator answers via
        the v1 human-answer endpoint; the agent polls human_status.
    human_status {}                         -> {status, answer?}
    close       {}                          -> session ends

Every result dict carries ``ok`` (bool) and, on failure, ``error``.
Successful results also carry ``challenge`` (None, or the human-check
kind — cloudflare/turnstile/recaptcha/... — detected from title +
frame URLs with zero page JS; see src/browser/challenge.py) so an
agent calls request_human instead of clicking at a captcha. Page
actions accept ``{"changes": true}`` to attach a compact
added/removed element diff (by role/name/selector) to the result.

Agent security (src/agent_guard.py): ``goto``/``tab_new`` URLs are
scheme-guarded (http/https/about:blank unless the operator widened
ANTIDETECT_AGENT_ALLOW_SCHEMES) and ``upload`` files must live under
the operator's upload allowlist directories with allowed extensions —
an agent can never upload ``~/.ssh`` keys or profile-store files.

Humanization (improvement #14): ``click`` routes through the behavior
library's ``ghost_click``, ``type`` through ``human_type`` and ``scroll``
through ``human_scroll``, seeded per profile (stable hash of the profile
name + an action counter) so each profile behaves as one consistent
person across sessions. Opt-outs, in order: per-command
``{"humanize": false}``, an explicit ``delay_ms`` on ``type`` (exact
cadence requested), persona ``"humanize": false``, or session
``humanize=False``. ``fill`` stays instant by design (documented fast
path). Pages without a locator API (test fakes) fall back to the plain
Playwright calls, keeping the old contract.
"""

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import base64
import collections
import hashlib
import queue
import re
import threading
import time
import uuid
from urllib.parse import urlsplit

_CMD_TIMEOUT_S = 90

#: Actions an agent drive key (profiles:drive) may run (Phase 1/D1).
#: This is the MCP-tool action set. ``cookies`` is deliberately NOT
#: here: cookie values (incl. httpOnly) are credentials, export is
#: write-scoped, and only the loopback AdsPower-compat facade may
#: read them from a running context. ``close`` is also excluded —
#: closing goes through the dedicated close endpoint/registry so the
#: session entry is cleaned up, not left as a zombie.
PUBLIC_DRIVE_ACTIONS = frozenset({
    "goto", "back", "forward", "click", "fill", "type", "press",
    "hover", "select", "upload", "scroll", "wait_for", "wait",
    "tabs", "tab_new", "tab_select", "tab_close", "snapshot",
    "reload", "drag", "keyboard_type", "click_at", "fill_form",
    "console_logs", "network_log", "get_storage", "set_storage",
    "check_fingerprint", "screenshot", "content", "eval",
    "request_human", "human_status",
})

#: Actions only the AdsPower-compat facade caller may run.
FACADE_ONLY_ACTIONS = frozenset({"cookies"})
_TEXT_LIMIT = 20000
_SNAPSHOT_LIMIT = 60000

# DOM-walk fallback when page.accessibility is unavailable: interactive
# elements with role/label/selector hints an agent can act on.
_SNAPSHOT_JS = """() => {
  const out = [];
  const els = document.querySelectorAll(
    'a,button,input,select,textarea,[role],[contenteditable]');
  for (const el of els) {
    if (out.length >= 300) break;
    const r = el.getBoundingClientRect();
    if (r.width === 0 && r.height === 0) continue;
    out.push({
      tag: el.tagName.toLowerCase(),
      role: el.getAttribute('role') || '',
      name: (el.getAttribute('aria-label') || el.innerText ||
             el.placeholder ||
             ((el.type || '').toLowerCase() === 'password'
                ? '' : (el.value || ''))).trim().slice(0, 120),
      id: el.id || '',
      type: el.getAttribute('type') || '',
      selector: el.id ? '#' + el.id :
        el.tagName.toLowerCase() +
        (el.getAttribute('name') ? '[name="' + el.getAttribute('name') + '"]' : '')
    });
  }
  return out;
}"""


_STORAGE_GET_JS = """(kind) => {
  const store = kind === 'session' ? sessionStorage : localStorage;
  const out = {};
  for (let i = 0; i < store.length && i < 200; i++) {
    const k = store.key(i);
    out[k] = String(store.getItem(k) || '').slice(0, 2000);
  }
  return out;
}"""

_STORAGE_SET_JS = """(arg) => {
  const store = arg.kind === 'session' ? sessionStorage : localStorage;
  if (arg.clear) store.clear();
  let n = 0;
  for (const [k, v] of Object.entries(arg.items || {})) {
    if (v === null) store.removeItem(k);
    else store.setItem(k, String(v));
    n++;
  }
  return n;
}"""

_REF_RE = re.compile(r"^(?:ref=)?(e\d+)$")


def _strip_query(url) -> str:
    """Origin+path only — query strings and userinfo can carry
    tokens/passwords; never log them (D12)."""
    try:
        parts = urlsplit(str(url or ""))
        if parts.scheme and parts.netloc:
            host = parts.hostname or ""
            if parts.port:
                host = "%s:%d" % (host, parts.port)
            return "%s://%s%s" % (parts.scheme, host, parts.path)
    except ValueError:
        pass
    return str(url or "").split("?")[0].split("#")[0][:300]


class DriveError(Exception):
    """Raised for session-level problems (no session, closed, timeout)."""


def profile_seed(name) -> int:
    """Stable per-profile behavior seed (same person every session)."""
    digest = hashlib.sha256(str(name or "").encode("utf-8")).hexdigest()
    return int(digest[:8], 16)


def _assess_persona(persona):
    """Effective persona merged with pin display for assess_probe."""
    try:
        from src.fingerprint.effective import resolve_effective_persona
        eff = resolve_effective_persona(persona)
    except Exception:
        eff = dict(persona or {})
    try:
        from src import paths as _paths
        from src.fingerprints.pinned import pin_gate_persona
        if eff.get("name"):
            eff = pin_gate_persona(
                eff, _paths.profile_dir(eff["name"]))
    except Exception:
        pass
    return eff


class DriveSession:
    """One agent-controlled browser, owned by its dedicated thread."""

    def __init__(self, persona, launch_fn, humanize=None):
        """``launch_fn(persona)`` must return a LaunchedProfile-like object
        with ``.page`` and ``.close()`` (see src.browser.launcher).
        ``humanize``: None = persona's ``humanize`` flag (default True)."""
        self._persona = persona
        self._launch_fn = launch_fn
        self.name = persona.get("name")
        if humanize is None:
            humanize = persona.get("humanize", True)
        self.humanize = bool(humanize)
        # Lane8 L1: per-session variation — deterministic per
        # profile+session, not identical motor patterns every
        # session (a cross-session fingerprint).
        import secrets as _secrets
        self._session_salt = _secrets.token_hex(8)
        self._seed_base = profile_seed(
            "%s:%s" % (self.name, self._session_salt))
        self._action_counter = 0
        self._queue: queue.Queue = queue.Queue(maxsize=16)
        self._ready = threading.Event()
        self._launch_error = None
        self._launched = None
        self._current_page = None  # tab_select override
        self._closed = False
        self._close_pending = False
        self._abandoned = False
        self._dead = False  # browser died externally (H2)
        self._started = False
        self._exec_lock = threading.Lock()
        self.close_reason = None
        self.proxy_status = None
        self.proxy_error = None
        self._pending_reply = None
        # Operator handoff (request_human): set/answered off the owner
        # thread so the session stays responsive while waiting.
        self._human_lock = threading.Lock()
        self._human_request = None
        # Compact snapshot refs (e1, e2, ...) -> selector, from the
        # last snapshot; resolved in selector-taking actions.
        self._refs: dict = {}
        # Console/network ring buffers (console_logs/network_log).
        self._console_log = collections.deque(maxlen=300)
        self._network_log = collections.deque(maxlen=500)
        self._log_lock = threading.Lock()
        self._thread = threading.Thread(
            target=self._run, name="drive-%s" % self.name, daemon=True)

    # -- lifecycle ------------------------------------------------------

    def start(self, timeout=_CMD_TIMEOUT_S):
        """Start the owner thread and wait for the browser to come up.

        D10: on timeout the session is marked abandoned — the owner
        thread closes the browser as soon as launch returns instead
        of leaving an orphan nobody owns, and the registry keeps it
        visible (blocking reopen) until the thread exits.
        """
        self._started = True
        self._thread_started = True
        self._thread.start()
        if not self._ready.wait(timeout=timeout):
            self._abandoned = True
            self._close_pending = True
            self.close_reason = (
                "launch timed out; browser will close as soon as "
                "the launch returns")
            raise DriveError(
                "drive session launch timed out (session abandoned; "
                "browser closes when launch returns)")
        if self._launch_error is not None:
            raise DriveError("drive launch failed: %s" % self._launch_error)
        return self

    @property
    def active(self) -> bool:
        # H3: active until the owner thread ACTUALLY exits — a
        # browser still closing must block reopen (double-launch
        # on the same profile dir), so _closed alone never flips
        # this while teardown is in flight.
        return self._thread.is_alive() or (
            self._started and not self._closed
            and self._launch_error is None)

    def status(self) -> dict:
        """Honest session status for dashboard/status surfaces."""
        thread_done = self._started and not self._thread.is_alive()
        return {
            "name": self.name,
            "active": self.active,
            "closed": self._closed or thread_done,
            "browser_dead": self._dead,
            "close_pending": self._close_pending,
            "abandoned": self._abandoned,
            "close_reason": self.close_reason,
            "proxy_status": self.proxy_status,
            "proxy_error": self.proxy_error,
        }

    def execute(self, cmd: dict, timeout=_CMD_TIMEOUT_S,
                caller="agent") -> dict:
        """Run one command on the owner thread; returns its result dict.

        ``caller`` is the trust tag (Phase 1 / D1): ``"agent"`` (the
        default — v1 drive/cmd + MCP) may run only
        :data:`PUBLIC_DRIVE_ACTIONS`; ``"facade"`` (the loopback
        AdsPower-compat layer, after its own gate) may additionally
        run :data:`FACADE_ONLY_ACTIONS`; ``"internal"`` (server code
        closing its own session) may additionally run ``close``.
        Anything else is refused before it reaches the browser.
        """
        if self._closed or self._dead or not self._thread.is_alive():
            raise DriveError(
                "drive session for '%s' is closed%s"
                % (self.name,
                   " (%s)" % self.close_reason if self.close_reason
                   else ""))
        if not isinstance(cmd, dict) or not cmd.get("action"):
            raise DriveError("command must be a dict with an 'action'")
        action = cmd.get("action")
        allowed = PUBLIC_DRIVE_ACTIONS
        if caller == "facade":
            allowed = allowed | FACADE_ONLY_ACTIONS
        elif caller == "internal":
            allowed = allowed | {"close"}
        if action not in allowed:
            return {"ok": False,
                    "error": "unknown action %r (not available to "
                             "this caller)" % (action,)}
        # Phase 3 / B10 + M13: a timed-out command keeps running;
        # refuse new commands until it finishes. The check+enqueue
        # is locked — concurrent execute() calls used to race it.
        with self._exec_lock:
            pending = self._pending_reply
            if pending is not None:
                try:
                    pending.get_nowait()
                    self._pending_reply = None
                except queue.Empty:
                    if action != "close":
                        raise DriveError(
                            "previous drive command is still "
                            "running on the owner thread; retry "
                            "when it finishes")
            reply: queue.Queue = queue.Queue(maxsize=1)
            try:
                self._queue.put_nowait(
                    (cmd, reply, time.time() + timeout))
            except queue.Full:
                raise DriveError(
                    "drive command queue full (16); session is behind")
        try:
            return reply.get(timeout=timeout)
        except queue.Empty:
            self._pending_reply = reply
            raise DriveError(
                "drive command %r timed out after %ss (still "
                "running; session marked busy)"
                % (cmd.get("action"), timeout))

    def close(self):
        """Ask the owner thread to close the browser and end.

        Phase 3 / B10: returns True only when the owner thread has
        actually exited; on timeout the session stays active with
        ``close_pending`` (registry keeps it, UI says closing) —
        the old code marked closed while the browser lived.
        """
        if self._started and not self._thread.is_alive():
            self._closed = True
            self._close_pending = False
            return True
        try:
            self.execute({"action": "close"}, timeout=30,
                         caller="internal")
        except DriveError:
            pass
        self._thread.join(timeout=5.0)
        if self._thread.is_alive() and self._launched is not None:
            # M13: wedged owner (hung eval/page) — graduated
            # process-tree termination of the OWNED browser as the
            # force-kill fallback, descendants first so the driver
            # can observe the close and teardown can return.
            try:
                from src.profiles.lifecycle import capture_process_tree
                tree = capture_process_tree(self._launched)
                if not tree.uncertain:
                    try:
                        tree.finish_descendants(grace_s=2.0)
                    except Exception:
                        pass
                    self._thread.join(timeout=5.0)
                    if self._thread.is_alive():
                        try:
                            tree.finish(grace_s=2.0)
                        except Exception:
                            pass
                        self._thread.join(timeout=5.0)
            except Exception:
                pass
        if self._thread.is_alive():
            self._close_pending = True
            return False
        self._closed = True
        self._close_pending = False
        return True

    # -- operator handoff (any thread) -----------------------------------

    def request_human(self, reason: str) -> dict:
        """Register a pending human request; returns its shaped view."""
        with self._human_lock:
            self._human_request = {
                "request_id": uuid.uuid4().hex[:12],
                "reason": str(reason or "")[:500],
                "status": "pending",
                "answer": None,
                "requested_at": time.time(),
            }
            return dict(self._human_request, answer=None)

    def human_status(self) -> dict:
        with self._human_lock:
            if self._human_request is None:
                return {"status": "none"}
            return dict(self._human_request)

    def answer_human(self, answer: str) -> bool:
        """Operator answer. False when nothing is pending."""
        with self._human_lock:
            if (self._human_request is None
                    or self._human_request["status"] != "pending"):
                return False
            self._human_request["status"] = "answered"
            self._human_request["answer"] = str(answer)[:2000]
            return True

    # -- owner thread ---------------------------------------------------

    def _browser_dead(self) -> bool:
        """True when the launched browser is provably gone (H2)."""
        launched = self._launched
        if launched is None:
            return False
        if getattr(launched, "_closed", False):
            return True
        context = getattr(launched, "browser", None)
        if context is not None and hasattr(context, "is_connected"):
            try:
                if not context.is_connected():
                    return True
            except Exception:
                pass
        pages = getattr(context, "pages", None)
        if pages is not None:
            try:
                pages = list(pages)
            except Exception:
                return True
            if not pages:
                return True
            def _closed(page):
                try:
                    return bool(page.is_closed())
                except Exception:
                    return bool(getattr(page, "closed", False))
            if all(_closed(page) for page in pages):
                return True
            # SIGKILL leaves a stale pages list (is_closed False,
            # title cached) — only a protocol round-trip proves
            # death (H2, proven live). cookies() runs no page JS.
            # Throttled to 1/s; fakes without cookies skip it.
            if context is not None and hasattr(context, "cookies"):
                now = time.monotonic()
                if now - getattr(self, "_last_dead_probe", 0) >= 1.0:
                    self._last_dead_probe = now
                    try:
                        context.cookies()
                    except Exception as exc:
                        text = "%s %s" % (type(exc).__name__, exc)
                        if "TargetClosed" in text or \
                                "has been closed" in text or \
                                "disconnected" in text.lower():
                            return True
            return False
        page = getattr(launched, "page", None)
        if page is not None:
            try:
                return bool(page.is_closed())
            except Exception:
                return bool(getattr(page, "closed", False))
        return False

    def _install_private_route_guard(self):
        """Lane7 F2: request-level interception.

        Landed-URL checks cannot stop async eval fetch/iframe/
        timer/window.open reaching private hosts between commands.
        A context route aborts every request to a private host
        (unless ANTIDETECT_AGENT_ALLOW_PRIVATE / settings allow).
        Eval itself stays full — only its network reach is bounded.
        """
        try:
            from src.agent_guard import _allow_private, is_private_host
            if _allow_private():
                return
            context = getattr(self._launched, "browser", None)
            if context is None or not hasattr(context, "route"):
                return
            def _handler(route):
                try:
                    url = route.request.url
                    host = urlsplit(url).hostname or ""
                    scheme = urlsplit(url).scheme.lower()
                    if scheme in ("http", "https", "ws", "wss") \
                            and is_private_host(host):
                        print("[DRIVE] '%s': blocked request to "
                              "private host %s" % (self.name, host),
                              flush=True)
                        route.abort("blockedbyclient")
                        return
                except Exception:
                    pass
                try:
                    route.continue_()
                except Exception:
                    pass
            context.route("**/*", _handler)
            self._route_guard_installed = True
        except Exception as exc:
            print("[DRIVE] '%s': private-route guard install "
                  "failed: %s" % (self.name, exc), flush=True)

    def _run(self):
        # F12: finally teardown — an owner-thread exception must
        # never orphan the browser with _closed False.
        try:
            self._run_inner()
        except Exception as exc:
            print("[DRIVE] '%s': owner thread crashed: %s: %s; "
                  "closing browser"
                  % (self.name, type(exc).__name__, exc), flush=True)
            self.close_reason = self.close_reason or \
                "drive owner error: %s" % exc
            if self._launch_error is None and self._launched is None:
                self._launch_error = str(exc)[:500]
            self._ready.set()
        finally:
            if self._launched is not None and not self._closed:
                self._close_pending = True
                try:
                    self._launched.close()
                except Exception:
                    pass
                self._closed = True
                self._close_pending = False

    def _run_inner(self):
        try:
            self._launched = self._launch_fn(self._persona)
        except Exception as exc:  # launch failed: report via start()
            self._launch_error = str(exc)[:500]
            self._closed = True
            self._ready.set()
            return
        self._install_private_route_guard()
        if self._abandoned:
            # D10: start() timed out while launching — close the
            # browser immediately, never serve commands.
            print("[DRIVE] '%s': closing browser (session "
                  "abandoned during launch)" % self.name, flush=True)
            self._ready.set()
            # H3: _closed only AFTER close returns; until then the
            # session stays active/close_pending and blocks reopen.
            self._close_pending = True
            try:
                self._launched.close()
            except Exception:
                pass
            self._closed = True
            self._close_pending = False
            return
        self._attach_listeners()
        # GUI/drive owner loops close on their own thread; the
        # relay monitor only marks (Phase 3 / B3).
        try:
            self._launched._owner_watchdog = True
        except Exception:
            pass
        self._ready.set()
        from src.proxy.relay import RelayDeathWatchdog
        relay_watchdog = RelayDeathWatchdog()
        relay_suspect_logged = False

        def _poll_watchdog():
            """True when confirmed relay death ends the session.

            Phase 3 / B3: polled on EVERY loop iteration (before
            dispatch and on idle), not only on queue-empty — an
            agent issuing commands faster than the idle timeout
            used to starve the watchdog indefinitely. Upstream
            death is surfaced on the session (proxy_status) while
            browsing stays fail-closed.
            """
            nonlocal relay_suspect_logged
            relay = getattr(self._launched, "_relay", None)
            self.proxy_status = getattr(
                self._launched, "proxy_status", None)
            self.proxy_error = getattr(
                self._launched, "proxy_error", None)
            try:
                verdict = relay_watchdog.poll(relay)
            except Exception as exc:
                print("[DRIVE] '%s': relay watchdog poll failed: %s"
                      % (self.name, exc), flush=True)
                return False
            if verdict == "suspect" and not relay_suspect_logged:
                relay_suspect_logged = True
                print("[RELAY] drive '%s': relay not alive %s; "
                      "confirming before fail-closed close"
                      % (self.name, relay.death_state()),
                      flush=True)
            elif verdict == "ok":
                relay_suspect_logged = False
            if verdict == "dead":
                self.close_reason = (
                    "proxy relay died; browser closed to avoid "
                    "direct browsing (real IP leak protection)")
                self.proxy_status = "proxy dead"
                self.proxy_error = self.close_reason
                print("[RELAY] watchdog closed drive '%s': "
                      "relay confirmed dead %s (fail-closed)"
                      % (self.name, relay.death_state()),
                      flush=True)
                return True
            return False

        while True:
            try:
                item = self._queue.get(timeout=0.5)
            except queue.Empty:
                if self._browser_dead():
                    self._dead = True
                    if not self.close_reason:
                        self.close_reason = (
                            "browser closed externally "
                            "(window closed or process killed)")
                    print("[DRIVE] '%s': browser died externally; "
                          "ending session" % self.name, flush=True)
                    break
                if _poll_watchdog():
                    break
                continue
            if item is None:
                break
            try:
                _dead_now = self._browser_dead()
            except Exception as exc:
                print("[DRIVE] '%s': browser-dead probe failed: %s"
                      % (self.name, exc), flush=True)
                _dead_now = False
            if _dead_now and item[0].get("action") != "close":
                self._dead = True
                if not self.close_reason:
                    self.close_reason = (
                        "browser closed externally "
                        "(window closed or process killed)")
                item[1].put({"ok": False,
                             "error": self.close_reason,
                             "browser_dead": True})
                break
            if _poll_watchdog():
                # Answer the queued command honestly, then close.
                _cmd, _reply = item[0], item[1]
                _reply.put({"ok": False,
                            "error": self.close_reason,
                            "proxy_status": "proxy dead"})
                break
            cmd, reply = item[0], item[1]
            deadline = item[2] if len(item) > 2 else None
            if (deadline is not None and time.time() > deadline
                    and cmd.get("action") != "close"):
                # D10: caller already timed out — do not execute
                # the stale command later as a surprise side effect.
                reply.put({"ok": False,
                           "error": "command expired before dispatch; "
                                    "not executed"})
                continue
            action = cmd.get("action")
            try:
                result = self._dispatch(cmd)
            except Exception as exc:
                result = {"ok": False,
                          "error": "%s: %s" % (type(exc).__name__, exc)}
            if result.get("ok") and action != "close":
                try:
                    self._attach_challenge(result)
                except Exception as exc:
                    print("[DRIVE] '%s': challenge attach failed: "
                          "%s" % (self.name, exc), flush=True)
            # Upstream-death surfacing on every result (B3).
            self.proxy_status = getattr(
                self._launched, "proxy_status", None)
            self.proxy_error = getattr(
                self._launched, "proxy_error", None)
            if self.proxy_status:
                result.setdefault("proxy_status", self.proxy_status)
            if self.proxy_error:
                result.setdefault("proxy_error", self.proxy_error)
            reply.put(result)
            if not result.get("ok") and (
                    "TargetClosed" in str(result.get("error"))
                    or "has been closed" in str(result.get("error"))):
                self._dead = True
                if not self.close_reason:
                    self.close_reason = (
                        "browser closed externally "
                        "(window closed or process killed)")
                break
            if action == "close":
                print("[DRIVE] '%s': closing browser (close "
                      "command)" % self.name, flush=True)
                break
            if _poll_watchdog():
                break
        # H3: closed only after teardown actually returns.
        self._close_pending = True
        try:
            if self._launched.close() is False:
                self.close_reason = self.close_reason or \
                    "browser exit unconfirmed"
                print("[DRIVE] '%s': close unconfirmed"
                      % self.name, flush=True)
        except Exception as exc:
            print("[DRIVE] '%s': close raised %s"
                  % (self.name, exc), flush=True)
        self._closed = True
        self._close_pending = False

    # -- console/network listeners (owner thread) -------------------------

    def _attach_listeners(self):
        """Best-effort console/network capture on current+future pages.

        Pages without an ``on`` API (test fakes) simply capture
        nothing. Entries never carry query strings (token hygiene).
        """
        try:
            page = self._launched.page
        except Exception:
            return
        self._attach_page_listeners(page)
        context = getattr(self._launched, "browser", None) \
            or getattr(page, "context", None)
        if context is not None and hasattr(context, "on"):
            try:
                context.on("page", self._attach_page_listeners)
            except Exception:
                pass

    def _attach_page_listeners(self, page):
        if page is None or not hasattr(page, "on"):
            return

        def _console(msg):
            try:
                text = msg.text
                if callable(text):
                    text = text()
                entry = {"type": str(getattr(msg, "type", "log")),
                         "text": str(text)[:500],
                         "url": _strip_query(getattr(page, "url", ""))}
            except Exception:
                return
            with self._log_lock:
                self._console_log.append(entry)

        def _response(resp):
            try:
                req = resp.request
                entry = {"method": str(getattr(req, "method", "GET")),
                         "url": _strip_query(resp.url),
                         "status": getattr(resp, "status", None),
                         "resource_type": str(
                             getattr(req, "resource_type", "") or "")}
            except Exception:
                return
            with self._log_lock:
                self._network_log.append(entry)

        def _failed(req):
            try:
                failure = req.failure
                if callable(failure):
                    failure = failure()
                entry = {"method": str(getattr(req, "method", "GET")),
                         "url": _strip_query(req.url),
                         "status": None,
                         "error": str(failure or "request failed")[:200]}
            except Exception:
                return
            with self._log_lock:
                self._network_log.append(entry)

        for event, handler in (("console", _console),
                               ("response", _response),
                               ("requestfailed", _failed)):
            try:
                page.on(event, handler)
            except Exception:
                pass

    def _attach_challenge(self, result):
        """Add the human-check verdict to a successful result."""
        try:
            from src.browser.challenge import HINT, detect
            page = self._page()
            title = result.get("title")
            if title is None:
                try:
                    title = page.title()
                except Exception:
                    title = ""
            frame_urls = []
            for frame in getattr(page, "frames", None) or []:
                try:
                    frame_urls.append(frame.url)
                except Exception:
                    pass
            kind = detect(result.get("url") or getattr(page, "url", ""),
                          title, frame_urls)
            result["challenge"] = kind
            # Phase 3 / B14: challenge=None means "none detected by
            # heuristics", never proof of no captcha.
            result["challenge_checked"] = True
            if kind:
                result["challenge_hint"] = HINT
        except Exception:
            result.setdefault("challenge", None)
            result.setdefault("challenge_checked", False)

    # -- helpers (owner thread only) --------------------------------------

    def _page(self):
        # Phase 3 / B14: fall back to a live tab when the selected
        # tab was X-closed instead of failing target-closed.
        page = self._current_page or self._launched.page
        try:
            closed = page is not None and hasattr(page, "is_closed") \
                and page.is_closed()
        except Exception:
            closed = False
        if closed:
            live = self._pages()
            if live:
                self._current_page = live[0]
                return live[0]
        return page

    def _next_seed(self) -> int:
        self._action_counter += 1
        return self._seed_base + self._action_counter

    def _humanize_for(self, cmd) -> bool:
        if cmd.get("humanize") is not None:
            return bool(cmd["humanize"])
        return self.humanize

    def _pages(self):
        page = self._current_page or self._launched.page
        context = getattr(self._launched, "browser", None)
        pages = getattr(context, "pages", None)
        if not pages:
            ctx = getattr(page, "context", None)
            pages = getattr(ctx, "pages", None)
        pages = [p for p in (pages or [])
                 if not (hasattr(p, "is_closed") and p.is_closed())
                 and not getattr(p, "closed", False)]
        if pages:
            return pages
        # H2: no live pages = dead browser. The old [page] fallback
        # reported dead tabs as ok. A page with no context/pages
        # surface (test fakes) is still returned when not closed.
        context_pages = getattr(
            getattr(self._launched, "browser", None), "pages", None)
        if context_pages is not None:
            return []
        if page is not None and not getattr(page, "closed", False):
            return [page]
        return []

    def _tabs_view(self):
        current = self._page()
        out = []
        for i, p in enumerate(self._pages()):
            try:
                title = p.title()
            except Exception:
                title = ""
            out.append({"index": i, "url": getattr(p, "url", ""),
                        "title": title, "active": p is current})
        return out

    def _resolve(self, selector):
        """Resolve a snapshot ref (``e12``/``ref=e12``) to its selector.

        Anything else passes through unchanged (plain CSS selectors,
        including a literal ``e12`` custom-element tag that was never
        issued as a ref)."""
        if isinstance(selector, str):
            match = _REF_RE.match(selector.strip())
            if match and match.group(1) in self._refs:
                return self._refs[match.group(1)]
        return selector

    def _elements(self, page):
        """Compact interactive-element list via the DOM walk, or None."""
        try:
            elements = page.evaluate(_SNAPSHOT_JS)
        except Exception:
            return None
        if not isinstance(elements, list):
            return None
        return [e for e in elements if isinstance(e, dict)]

    @staticmethod
    def _element_key(el):
        return (el.get("role") or el.get("tag") or "",
                el.get("name") or "", el.get("selector") or "")

    def _changes_diff(self, before, after):
        if before is None or after is None:
            return None
        before_keys = {self._element_key(e) for e in before}
        after_keys = {self._element_key(e) for e in after}
        added = [e for e in after
                 if self._element_key(e) not in before_keys][:50]
        removed = [e for e in before
                   if self._element_key(e) not in after_keys][:50]
        return {"added": added, "removed": removed}

    # -- command implementations (owner thread only) --------------------

    def _dispatch(self, cmd: dict) -> dict:
        from src.agent_guard import GuardError
        page = self._page()
        want_changes = bool(cmd.get("changes")) and cmd.get("action") in (
            "goto", "back", "forward", "reload", "click", "fill",
            "type", "press", "hover", "select", "fill_form",
            "keyboard_type", "click_at", "drag", "tab_new")
        before = self._elements(page) if want_changes else None

        def _guard_landed():
            """Refusal dict when current page is somewhere agents may
            not be (file://, loopback/private, internal); parks it."""
            try:
                from src.agent_guard import check_landed_url
                check_landed_url(self._page().url)
            except GuardError as exc:
                try:
                    self._page().goto("about:blank", timeout=5000)
                except Exception:
                    pass
                return {"ok": False,
                        "error": "navigation blocked: %s" % exc}
            except Exception:
                pass
            return None

        # Pre-check: a page may have self-navigated (JS timer /
        # redirect chain) since the last command — read actions
        # (content/screenshot/snapshot/storage/tabs) must not read
        # a forbidden landed page. Navigation actions that move
        # AWAY are exempt pre-check (their target is checked).
        if cmd.get("action") not in (
                "goto", "back", "forward", "reload", "tab_new",
                "tab_select", "request_human", "human_status"):
            refused = _guard_landed()
            if refused is not None:
                return refused
        try:
            result = self._dispatch_inner(cmd)
        except GuardError as exc:
            return {"ok": False, "error": str(exc)}
        # D3 landed-URL guard after EVERY action (incl. goto itself:
        # a public URL 302-ing to loopback must not land readable;
        # fill/select/hover/upload/set_storage/wait can navigate too).
        if cmd.get("action") not in ("request_human", "human_status"):
            refused = _guard_landed()
            if refused is not None:
                return refused
        if want_changes and result.get("ok"):
            result["changes"] = self._changes_diff(
                before, self._elements(self._page()))
        return result

    def _dispatch_inner(self, cmd: dict) -> dict:
        page = self._page()
        action = cmd.get("action")
        try:
            timeout = int(cmd.get("timeout_ms") or 30000)
        except (TypeError, ValueError):
            timeout = 30000
        timeout = max(1000, min(timeout, 120000))  # M13 bound
        humanize = self._humanize_for(cmd)

        if action == "goto":
            from src.agent_guard import check_url
            page.goto(check_url(cmd.get("url")),
                      wait_until="domcontentloaded", timeout=timeout)
            return {"ok": True, "url": page.url, "title": page.title()}
        if action in ("back", "forward"):
            nav = page.go_back if action == "back" else page.go_forward
            nav(timeout=timeout)
            return {"ok": True, "url": page.url, "title": page.title()}
        if action == "click":
            selector = self._resolve(cmd["selector"])
            if humanize and hasattr(page, "locator"):
                page.locator(selector).first.wait_for(
                    state="visible", timeout=timeout)
                from src.behavior import human as _human
                if _human.ghost_click(page, selector,
                                      seed=self._next_seed()):
                    return {"ok": True, "url": page.url,
                            "humanized": True}
                # E15: humanized path failed — plain click fallback,
                # reported as such instead of fake success.
                page.click(selector, timeout=timeout)
                return {"ok": True, "url": page.url,
                        "humanized": False,
                        "humanize_fallback": "plain click after "
                                             "humanized click failed"}
            page.click(selector, timeout=timeout)
            return {"ok": True, "url": page.url, "humanized": False}
        if action == "fill":
            page.fill(self._resolve(cmd["selector"]),
                      cmd.get("text", ""), timeout=timeout)
            return {"ok": True, "url": page.url}
        if action == "type":
            selector = self._resolve(cmd["selector"])
            text = cmd.get("text", "")
            if cmd.get("delay_ms") is not None:
                # Explicit cadence requested: exact old behavior.
                page.press_sequentially(
                    selector, text, delay=int(cmd["delay_ms"]),
                    timeout=timeout)
            elif humanize and hasattr(page, "locator"):
                page.locator(selector).first.wait_for(
                    state="visible", timeout=timeout)
                from src.behavior import human as _human
                typed = _human.human_type(
                    page, selector, text, seed=self._next_seed())
                # Verify post-state when the field exposes a value:
                # typo injection must end corrected, and a swallowed
                # failure must not report success (E15).
                verified = None
                try:
                    value = page.locator(selector).first.input_value(
                        timeout=2000)
                    verified = (value == text)
                except Exception:
                    verified = None
                if typed and verified is not False:
                    return {"ok": True, "url": page.url,
                            "humanized": True, "verified": verified,
                            "note": "humanized typing may include "
                                    "typo+backspace corrections"}
                page.fill(selector, text, timeout=timeout)
                return {"ok": True, "url": page.url,
                        "humanized": False,
                        "humanize_fallback": "fill after humanized "
                                             "typing failed/unverified"}
            page.press_sequentially(selector, text, delay=40,
                                    timeout=timeout)
            return {"ok": True, "url": page.url, "humanized": False}
        if action == "press":
            page.keyboard.press(cmd["key"])
            return {"ok": True, "url": page.url}
        if action == "hover":
            selector = self._resolve(cmd["selector"])
            if hasattr(page, "locator"):
                page.locator(selector).first.hover(timeout=timeout)
            else:
                page.hover(selector, timeout=timeout)
            return {"ok": True, "url": page.url}
        if action == "select":
            loc = page.locator(self._resolve(cmd["selector"])).first
            if cmd.get("value") is not None:
                loc.select_option(value=str(cmd["value"]), timeout=timeout)
            elif cmd.get("label") is not None:
                loc.select_option(label=str(cmd["label"]), timeout=timeout)
            elif cmd.get("index") is not None:
                loc.select_option(index=int(cmd["index"]), timeout=timeout)
            else:
                return {"ok": False,
                        "error": "select needs value, label or index"}
            return {"ok": True, "url": page.url}
        if action == "upload":
            files = cmd.get("files") or (
                [cmd["file"]] if cmd.get("file") else [])
            if not files:
                return {"ok": False, "error": "upload needs files:[paths]"}
            from src.agent_guard import check_upload_files
            files = check_upload_files(files)
            page.locator(self._resolve(cmd["selector"])).first \
                .set_input_files(files, timeout=timeout)
            return {"ok": True, "url": page.url, "files": len(files)}
        if action == "scroll":
            selector = cmd.get("selector")
            if selector:
                page.locator(self._resolve(selector)).first \
                    .scroll_into_view_if_needed(
                    timeout=timeout)
            elif humanize and hasattr(page, "mouse"):
                from src.behavior import human as _human
                if _human.human_scroll(
                        page, distance=float(cmd.get("dy") or 600),
                        seed=self._next_seed()):
                    return {"ok": True, "url": page.url,
                            "humanized": True}
                page.mouse.wheel(float(cmd.get("dx") or 0),
                                 float(cmd.get("dy") or 600))
                return {"ok": True, "url": page.url,
                        "humanized": False,
                        "humanize_fallback": "plain wheel after "
                                             "humanized scroll failed"}
            page.mouse.wheel(float(cmd.get("dx") or 0),
                             float(cmd.get("dy") or 600))
            return {"ok": True, "url": page.url, "humanized": False}
        if action == "wait_for":
            page.wait_for_selector(self._resolve(cmd["selector"]),
                                   timeout=timeout)
            return {"ok": True, "url": page.url}
        if action == "wait":
            try:
                wait_ms = int(cmd.get("ms") or 1000)
            except (TypeError, ValueError):
                wait_ms = 1000
            page.wait_for_timeout(max(0, min(wait_ms, 60000)))
            return {"ok": True, "url": page.url}
        if action == "tabs":
            tabs = self._tabs_view()
            if not tabs:
                return {"ok": False, "browser_dead": True,
                        "error": "browser closed externally; "
                                 "no live tabs"}
            return {"ok": True, "url": page.url, "tabs": tabs}
        if action == "tab_new":
            context = getattr(self._launched, "browser", None) \
                or getattr(page, "context", None)
            if context is None or not hasattr(context, "new_page"):
                return {"ok": False, "error": "tab_new unavailable"}
            new_page = context.new_page()
            self._current_page = new_page
            if cmd.get("url"):
                from src.agent_guard import check_url
                new_page.goto(check_url(cmd["url"]),
                              wait_until="domcontentloaded",
                              timeout=timeout)
            return {"ok": True, "url": new_page.url,
                    "tabs": self._tabs_view()}
        if action == "tab_select":
            pages = self._pages()
            index = int(cmd.get("index") or 0)
            if not (0 <= index < len(pages)):
                return {"ok": False,
                        "error": "tab index %d out of range (%d tabs)"
                                 % (index, len(pages))}
            self._current_page = pages[index]
            try:
                pages[index].bring_to_front()
            except Exception:
                pass
            return {"ok": True, "url": pages[index].url,
                    "title": pages[index].title(),
                    "tabs": self._tabs_view()}
        if action == "tab_close":
            pages = self._pages()
            index = cmd.get("index")
            if index is not None:
                try:
                    index = int(index)
                except (TypeError, ValueError):
                    return {"ok": False,
                            "error": "tab index must be an integer"}
                if not (0 <= index < len(pages)):
                    return {"ok": False,
                            "error": "tab index %d out of range "
                                     "(%d tabs)" % (index, len(pages))}
                target = pages[index]
            else:
                target = page
            if len(pages) <= 1:
                return {"ok": False,
                        "error": "cannot close the only tab; "
                                 "close the drive session instead"}
            target.close()
            remaining = [p for p in pages if p is not target]
            if self._current_page is target or page is target:
                self._current_page = remaining[-1]
            return {"ok": True, "url": self._page().url,
                    "tabs": self._tabs_view()}
        if action == "snapshot":
            snapshot = None
            a11y = getattr(page, "accessibility", None)
            if a11y is not None and hasattr(a11y, "snapshot"):
                try:
                    snapshot = a11y.snapshot()
                except Exception:
                    snapshot = None
            elements = self._elements(page)
            if snapshot is None:
                snapshot = elements
            # Compact refs: e1..eN over the DOM element list, usable
            # as selectors until the next snapshot replaces them.
            refs = {}
            compact = []
            for i, el in enumerate(elements or [], 1):
                ref = "e%d" % i
                if el.get("selector"):
                    refs[ref] = el["selector"]
                compact.append(dict(el, ref=ref))
            self._refs = refs
            import json
            if len(json.dumps(snapshot, default=str)) > _SNAPSHOT_LIMIT:
                snapshot = {"truncated": True,
                            "note": "snapshot too large; use content/eval"}
            return {"ok": True, "url": page.url, "title": page.title(),
                    "snapshot": snapshot, "elements": compact}
        if action == "reload":
            if not hasattr(page, "reload"):
                return {"ok": False, "error": "reload unavailable"}
            page.reload(wait_until="domcontentloaded", timeout=timeout)
            return {"ok": True, "url": page.url, "title": page.title()}
        if action == "drag":
            source = self._resolve(cmd["selector"])
            target = self._resolve(cmd.get("target") or "")
            if not target:
                return {"ok": False, "error": "drag needs target selector"}
            if hasattr(page, "locator"):
                page.locator(source).first.drag_to(
                    page.locator(target).first, timeout=timeout)
            else:
                page.drag_and_drop(source, target, timeout=timeout)
            return {"ok": True, "url": page.url}
        if action == "keyboard_type":
            text = cmd.get("text", "")
            delay = cmd.get("delay_ms")
            page.keyboard.type(
                text, delay=int(delay) if delay is not None else 40)
            return {"ok": True, "url": page.url}
        if action == "click_at":
            try:
                x, y = float(cmd["x"]), float(cmd["y"])
            except (KeyError, TypeError, ValueError):
                return {"ok": False, "error": "click_at needs numeric x, y"}
            page.mouse.click(x, y)
            return {"ok": True, "url": page.url}
        if action == "fill_form":
            fields = cmd.get("fields")
            if isinstance(fields, dict):
                fields = [{"selector": k, "text": v}
                          for k, v in fields.items()]
            if not isinstance(fields, list) or not fields:
                return {"ok": False,
                        "error": "fill_form needs fields:[{selector,text}]"}
            if len(fields) > 50:
                return {"ok": False, "error": "fill_form capped at 50 fields"}
            filled, errors = 0, []
            for field in fields:
                if not isinstance(field, dict) or not field.get("selector"):
                    errors.append({"selector": None,
                                   "error": "field needs a selector"})
                    continue
                selector = self._resolve(field["selector"])
                text = field.get("text", field.get("value", ""))
                try:
                    page.fill(selector, str(text), timeout=timeout)
                    filled += 1
                except Exception as exc:
                    errors.append({"selector": field["selector"],
                                   "error": str(exc)[:200]})
            # ok=True even on partial failure: filled/errors carry the
            # per-field verdict (a False here would collapse to a bare
            # 422 in v1 and lose which fields failed).
            return {"ok": True, "url": page.url,
                    "filled": filled, "errors": errors}
        if action in ("console_logs", "network_log"):
            try:
                limit = int(cmd.get("limit") or 100)
            except (TypeError, ValueError):
                limit = 100
            limit = max(1, min(limit, 500))
            buffer = (self._console_log if action == "console_logs"
                      else self._network_log)
            with self._log_lock:
                entries = list(buffer)
            return {"ok": True, "url": page.url,
                    "entries": entries[-limit:], "total": len(entries)}
        if action == "get_storage":
            kind = cmd.get("kind") or "local"
            if kind not in ("local", "session"):
                return {"ok": False,
                        "error": "kind must be 'local' or 'session'"}
            items = page.evaluate(_STORAGE_GET_JS, kind)
            if not isinstance(items, dict):
                items = {}
            return {"ok": True, "url": page.url, "kind": kind,
                    "items": items, "count": len(items)}
        if action == "set_storage":
            kind = cmd.get("kind") or "local"
            if kind not in ("local", "session"):
                return {"ok": False,
                        "error": "kind must be 'local' or 'session'"}
            items = cmd.get("items")
            if items is None and cmd.get("key") is not None:
                items = {cmd["key"]: cmd.get("value")}
            if not isinstance(items, dict):
                return {"ok": False,
                        "error": "set_storage needs items:{k:v} or key+value"}
            if len(items) > 200:
                return {"ok": False,
                        "error": "set_storage capped at 200 items"}
            count = page.evaluate(_STORAGE_SET_JS, {
                "kind": kind, "items": items,
                "clear": bool(cmd.get("clear"))})
            return {"ok": True, "url": page.url, "kind": kind,
                    "count": int(count or 0)}
        if action == "check_fingerprint":
            from src.health.probe import PROBE_JS, assess_probe
            probe, probe_tab = None, "current"
            context = getattr(self._launched, "browser", None) \
                or getattr(page, "context", None)
            if context is not None and hasattr(context, "new_page"):
                probe_page = context.new_page()
                try:
                    # Lane3: probe on an https origin (about:blank
                    # reads differ: DNT/languages/WebGL secure-
                    # context surface). Fall back to about:blank
                    # when the https origin is unreachable.
                    try:
                        probe_page.goto(
                            "https://example.com/",
                            wait_until="domcontentloaded",
                            timeout=min(timeout, 15000))
                        probe_tab = "background-https"
                    except Exception:
                        probe_page.goto(
                            "about:blank",
                            wait_until="domcontentloaded",
                            timeout=timeout)
                        probe_tab = "background"
                    probe = probe_page.evaluate(PROBE_JS)
                finally:
                    try:
                        probe_page.close()
                    except Exception:
                        pass
            else:
                probe = page.evaluate(PROBE_JS)
            if not isinstance(probe, dict):
                return {"ok": False,
                        "error": "fingerprint probe returned no data"}
            # Lane3: assess against effective persona + pin display.
            verdict = assess_probe(
                probe, _assess_persona(self._persona))
            return {"ok": True, "url": page.url, "probe_tab": probe_tab,
                    **verdict}
        if action == "request_human":
            view = self.request_human(cmd.get("reason", ""))
            return {"ok": True, "url": page.url, **view}
        if action == "human_status":
            return {"ok": True, "url": page.url, **self.human_status()}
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
            script = cmd.get("script") or ""
            if not isinstance(script, str) or len(script) > 100000:
                return {"ok": False,
                        "error": "eval script must be a string "
                                 "of at most 100000 chars"}
            # NOTE: Playwright evaluate has no timeout; a hung
            # script wedges the owner thread until close()'s
            # process-tree force-kill fallback (M13).
            result = page.evaluate(script)
            try:
                import json
                json.dumps(result)
            except (TypeError, ValueError):
                result = str(result)
            return {"ok": True, "result": result}
        if action == "cookies":
            context = getattr(self._launched, "browser", None) \
                or getattr(page, "context", None)
            if context is None or not hasattr(context, "cookies"):
                return {"ok": False, "error": "cookies unavailable"}
            urls = cmd.get("urls") or None
            cookies = context.cookies(urls) if urls else context.cookies()
            return {"ok": True, "url": page.url,
                    "cookies": list(cookies), "count": len(cookies)}
        if action == "close":
            return {"ok": True, "closed": True}
        return {"ok": False, "error": "unknown action %r" % action}


class DriveRegistry:
    """All live drive sessions, keyed by profile name."""

    def __init__(self):
        self._sessions: dict = {}
        self._lock = threading.Lock()

    def open(self, persona, launch_fn, humanize=None) -> DriveSession:
        name = persona.get("name")
        with self._lock:
            # L10: prune sessions whose owner thread has exited.
            for key in [k for k, s in self._sessions.items()
                        if getattr(s, "_thread_started", False)
                        and not s._thread.is_alive()]:
                self._sessions.pop(key, None)
            existing = self._sessions.get(name)
            if existing is not None and (
                    existing.active or existing._thread.is_alive()):
                raise DriveError(
                    "profile '%s' already has an active drive session" % name)
            session = DriveSession(persona, launch_fn, humanize=humanize)
            # F12: mark started under the registry lock so a
            # concurrent open() sees it active (thread.is_alive()
            # was False pre-start and both opens launched).
            session._started = True
            self._sessions[name] = session
        try:
            session.start()
        except Exception:
            # D10: keep an abandoned-but-alive session registered
            # so reopen is blocked and status stays visible until
            # its thread exits and closes the browser.
            if not session.active:
                with self._lock:
                    # F12: pop only if WE are the registered object
                    # (loser used to pop the winner's entry).
                    if self._sessions.get(name) is session:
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

    def status(self, name):
        with self._lock:
            session = self._sessions.get(name)
        return session.status() if session is not None else None

    def close(self, name):
        """Close a session; keep it registered while close is
        pending (Phase 3 / B10 — UI must not say closed while the
        owner thread/browser may still be alive). Returns True
        when fully closed/gone."""
        with self._lock:
            session = self._sessions.get(name)
        if session is None:
            return True
        if session.close():
            with self._lock:
                self._sessions.pop(name, None)
            return True
        return False

    def names(self) -> list:
        with self._lock:
            for key in [k for k, s in self._sessions.items()
                        if getattr(s, "_thread_started", False)
                        and not s._thread.is_alive()]:
                self._sessions.pop(key, None)
            return [n for n, s in self._sessions.items() if s.active]
