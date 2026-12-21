"""Master-follower action synchronizer.

A sync session launches one **master** profile and N **follower** profiles,
same-engine only (improvement #21). Camoufox sessions share one entered
``sync_playwright()`` on the session thread
(:func:`src.browser.launcher.launch_profile_on`). Patchright sessions
cannot do that — verified experimentally: a second ``sync_playwright()``
start on one thread raises "Sync API inside the asyncio loop", and the
Patchright engine (not editable from here) owns its Playwright instance
inside ``launch_profile``. So each Patchright follower gets its own
owner thread that launches via the engine's public ``launch_profile``
(identical identity path to a normal launch — no forked launch logic)
and replays its queue there; Playwright objects stay thread-affine.
A small
capture script installed in the master's pages reports clicks, keystrokes and
wheel ticks through a neutral ``expose_binding`` channel (``__nse_ev``); the
session's pump thread replays each gesture on every follower's page.

Anti-farm-signal measures (the whole point of this module):

* **Per-window motor profile** — every follower gets its own fixed click
  offset (1–3 px in a random direction) and wheel scale (0.88–1.12), so no
  two windows land or scroll identically.
* **Per-window random delays** — 20–80 ms before a mirrored click/scroll,
  10–70 ms before a mirrored keystroke (typists are faster than clickers).
* **Ordered per-follower queues** — each follower has its own FIFO queue
  drained in order, so "hello" can never arrive as "oelhl", and one slow
  follower never blocks the others.
* **No echo path** — capture is installed only on the master, so
  follower reactions cannot be re-captured. (Phase 5 / E10 removed
  the dead "echo mute" that was set per follower but only checked
  against the master name.)
* **Element re-location** — clicks are replayed by finding the element via
  the captured selector in the follower's own DOM and clicking its centre
  (+ offset), falling back to the master's coordinates when the element is
  absent.
* **Real per-key replay** — keystrokes are replayed as genuine key events
  (``keyboard.type`` / ``keyboard.press``), never by appending to an
  input's ``value``. A typing toggle lets an operator mirror navigation
  while entering different credentials per window.
* **Staggered fan-out** — followers are driven sequentially with a small
  stagger, so two followers never act at identical timestamps.

A single follower failure never raises: it is logged, the follower is marked
degraded, and the pump continues with the rest.

Design lineage: the architecture follows the vendored nazak synchronizer
(``vendor/nazak-sync/``, MIT — reference copy, not imported), adapted from
its Chromium-CDP attachments to our launcher's Playwright page objects; the
anti-detection measures above are ideas ported from the fury-antidetect
``mirror.rs`` design spec (AGPL-3.0 — design only, no code copied). See
``src/sync/README.md``.
"""

import src._vendor  # noqa: F401  (must be first: enables vendored imports)

import json
import logging
import math
import hashlib
import hmac
import queue
import random
import secrets
import threading
import time
import uuid

logger = logging.getLogger(__name__)

#: Neutral name of the page->python binding channel (matches the nazak
#: convention; the name itself reveals nothing about the product).
BINDING_NAME = "__nse_ev"

#: Max pending master gestures per follower queue (bounded: a dead/slow
#: follower must not grow memory without limit).
MAX_QUEUE_EVENTS = 2000

#: Echo-guard mute window after dispatching an action to a follower.
#: Consecutive dispatch failures before a follower is marked degraded.
DEGRADED_AFTER_FAILURES = 5

#: Consecutive failures before a follower stops receiving events
#: entirely (E10: degraded followers used to receive forever).
FAILED_AFTER_FAILURES = 25

#: Element re-location lookup budget. 1500 ms on the shared Camoufox
#: pump stalled replay for ALL followers on one absent element (E10).
LOCATE_TIMEOUT_MS = 400

#: Keys that may be replayed via keyboard.press (printable single chars go
#: through keyboard.type instead).
_SPECIAL_KEYS = {
    "Enter", "Tab", "Backspace", "Delete", "Escape",
    "ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown",
    "Home", "End", "PageUp", "PageDown",
    "Shift", "Control", "Alt", "Meta", " ",
}

#: Capture script installed in the master's pages. Reports only trusted
#: (real-user) gestures; the idem-potence flag is non-enumerable so casual
#: page scripts cannot spot it by enumeration. The selector path uses ids
#: and tag positions only — class names churn between sessions on most
#: sites, structure less so.
#:
#: Lane D: the binding (``window.__nse_ev``) is callable by ANY page
#: script, so ``isTrusted`` alone never authenticated an event — page
#: JS could forge goto/paste/click events straight into every
#: follower. Each session therefore bakes a random nonce into its
#: copy of this script (closure-only; the idempotence flag holds
#: only the nonce's SHA-256, so reading it does not reveal the
#: nonce, and page JS cannot fake the flag value either) and the
#: binding handler verifies it before queueing. The
#: ``__ADSB_NONCE__`` / ``__ADSB_FLAG__`` placeholders are replaced
#: per session by :func:`_capture_js`; the raw template must never
#: be installed as-is.
CAPTURE_JS = """(() => {
  const FLAG = '__adsb_sync_on';
  const FLAGVAL = '__ADSB_FLAG__';
  const NONCE = '__ADSB_NONCE__';
  if (window[FLAG] === FLAGVAL) return;
  try {
    Object.defineProperty(window, FLAG, {value: FLAGVAL, enumerable: false, configurable: false});
  } catch (e) {}
  const BIND = '__nse_ev';
  const send = (o) => {
    o.n = NONCE;
    try { if (typeof window[BIND] === 'function') window[BIND](JSON.stringify(o)); } catch (e) {}
  };
  const selPath = (el) => {
    const parts = [];
    while (el && el.nodeType === 1 && parts.length < 8) {
      if (el.id && /^[A-Za-z][\\w-]*$/.test(el.id)) { parts.unshift('#' + el.id); break; }
      let i = 1, s = el;
      while ((s = s.previousElementSibling)) { if (s.tagName === el.tagName) i++; }
      parts.unshift(el.tagName.toLowerCase() + ':nth-of-type(' + i + ')');
      el = el.parentElement;
    }
    return parts.join('>');
  };
  addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    send({t: 'click', x: e.clientX, y: e.clientY,
          button: e.button === 2 ? 'right' : (e.button === 1 ? 'middle' : 'left'),
          sel: selPath(e.target)});
  }, true);
  addEventListener('dblclick', (e) => {
    if (!e.isTrusted) return;
    send({t: 'dblclick', x: e.clientX, y: e.clientY, sel: selPath(e.target)});
  }, true);
  addEventListener('paste', (e) => {
    if (!e.isTrusted) return;
    const text = (e.clipboardData && e.clipboardData.getData('text')) || '';
    if (text) send({t: 'paste', text: text.slice(0, 10000)});
  }, true);
  addEventListener('keydown', (e) => {
    if (!e.isTrusted) return;
    const text = (e.key && e.key.length === 1 && !e.ctrlKey && !e.metaKey) ? e.key : '';
    const mods = [];
    if (e.ctrlKey) mods.push('Control');
    if (e.metaKey) mods.push('Meta');
    if (e.altKey) mods.push('Alt');
    if (e.shiftKey && e.key && e.key.length > 1) mods.push('Shift');
    send({t: 'key', key: e.key || '', text: text, mods: mods});
  }, true);
  let lastWheel = 0, acc = {dx: 0, dy: 0, x: 0, y: 0};
  addEventListener('wheel', (e) => {
    if (!e.isTrusted) return;
    acc.dx += e.deltaX; acc.dy += e.deltaY; acc.x = e.clientX; acc.y = e.clientY;
    const now = Date.now();
    if (now - lastWheel > 120) {
      lastWheel = now;
      send({t: 'wheel', x: acc.x, y: acc.y, dx: acc.dx, dy: acc.dy});
      acc.dx = 0; acc.dy = 0;
    }
  }, {capture: true, passive: true});
})();"""


def _valid_event(event):
    """Return True if ``event`` is a well-formed gesture dict we can replay."""
    if not isinstance(event, dict):
        return False
    etype = event.get("t")
    if etype == "click":
        return isinstance(event.get("x"), (int, float)) and isinstance(event.get("y"), (int, float))
    if etype == "key":
        return isinstance(event.get("key"), str) and bool(event.get("key"))
    if etype == "wheel":
        return isinstance(event.get("dx"), (int, float)) and isinstance(event.get("dy"), (int, float))
    if etype == "dblclick":
        return isinstance(event.get("x"), (int, float)) and isinstance(event.get("y"), (int, float))
    if etype == "paste":
        return isinstance(event.get("text"), str) and bool(event.get("text"))
    if etype == "goto":
        url = event.get("url")
        return isinstance(url, str) and url.startswith(
            ("http://", "https://"))
    return False


def _capture_js(nonce):
    """CAPTURE_JS with this session's nonce + flag hash baked in."""
    flag = hashlib.sha256(nonce.encode()).hexdigest()
    return CAPTURE_JS.replace("__ADSB_NONCE__", nonce).replace(
        "__ADSB_FLAG__", flag)


def _valid_binding_event(event, nonce):
    """Authenticate one event arriving over the page binding.

    Lane D: the binding is reachable by any master-page script, so
    an event is trusted only if it carries this session's nonce
    (known solely to the capture script's closure). ``goto`` is
    rejected unconditionally here — navigation is queued only by
    internal paths (framenavigated mirror, ``navigate()``), never
    by page JS, nonce or not. Returns the event with the nonce
    stripped, or None.
    """
    if not isinstance(event, dict) or event.get("t") == "goto":
        return None
    supplied = event.get("n")
    if not isinstance(supplied, str) or not hmac.compare_digest(
            supplied, nonce):
        return None
    event = {k: v for k, v in event.items() if k != "n"}
    return event if _valid_event(event) else None


class _Follower:
    """Runtime state for one follower inside a session."""

    def __init__(self, name, rng):
        self.name = name
        self.launched = None
        self.state = "launching"  # launching -> ready | failed ; ready -> degraded
        self.queue = queue.Queue(maxsize=MAX_QUEUE_EVENTS)
        self.mirrored = 0
        self.dropped = 0
        self.failures = 0
        # Per-window motor profile (drawn once per session).
        angle = rng.uniform(0, 2 * math.pi)
        radius = rng.uniform(1.0, 3.0)
        self.offset = (radius * math.cos(angle), radius * math.sin(angle))
        self.wheel_scale = rng.uniform(0.88, 1.12)

    def enqueue(self, event):
        """Append a gesture to this follower's ordered queue (never raises)."""
        try:
            self.queue.put_nowait(event)
            return True
        except queue.Full:
            self.dropped += 1
            if self.dropped % 100 == 1:
                logger.warning("sync: follower %s queue full; dropped %d events so far",
                               self.name, self.dropped)
            return False


class _SyncSession(threading.Thread):
    """One sync session: owns its thread, browsers, queues and pump loop.

    Everything Playwright touches (launch, capture install, replay) happens
    on this thread: Playwright objects are thread-affine, so creating and
    driving them on one thread avoids cross-thread greenlet errors.
    """

    def __init__(self, manager, session_id, master_name, follower_names,
                 headless=True, typing_enabled=True, engine="camoufox",
                 lock_map=None):
        super().__init__(name="SyncSession-%s" % session_id[:8], daemon=True)
        self.manager = manager
        self.session_id = session_id
        self.master_name = master_name
        self.follower_names = list(follower_names)
        self.headless = headless
        self.typing_enabled = typing_enabled
        self.engine = engine
        # Lane D: profile locks are THIS session's snapshot, taken
        # synchronously in create(). Reading the manager-global map
        # at launch time let a second session's start overwrite the
        # first session's locks before its browsers launched.
        self.lock_map = dict(lock_map or {})
        # Lane D: per-session binding nonce (see CAPTURE_JS note).
        self._binding_nonce = secrets.token_hex(16)
        self._capture_js = _capture_js(self._binding_nonce)
        self._capture_flag = hashlib.sha256(
            self._binding_nonce.encode()).hexdigest()
        self._follower_threads = {}
        self.started_at = time.time()
        self.rng = random.Random()
        self.inbound = queue.Queue(maxsize=MAX_QUEUE_EVENTS)
        self.followers = {n: _Follower(n, self.rng) for n in self.follower_names}
        self.master_launched = None
        self.master_ready = False
        # H1 capture honesty: ready | degraded | failed | pending.
        # Patchright drops add_init_script, so capture is
        # re-injected + verified on navigation (see _ensure_capture);
        # status must never claim ready while capture is absent.
        self.capture_state = "pending"
        self.capture_error = None
        self._last_capture_check = 0.0
        self._capture_pages = set()
        self.mirrored_total = 0
        self.dropped_total = 0
        self.last_error = None
        self._stop_event = threading.Event()
        self._last_nav = (None, 0.0)  # (url, monotonic) nav-mirror dedupe
        self._lock = threading.Lock()
        # Drive commands: (callable, done_event, result_box). Lets other
        # threads run callables against the master's page ON this thread
        # (Playwright objects are thread-affine). Serviced each pump turn.
        self._drive = queue.Queue()
        # One shared Playwright for every browser in this session. Entering a
        # second sync_playwright()/Camoufox() on one thread while the first is
        # still open raises "Sync API inside the asyncio loop", so all of the
        # session's browsers share a single entered instance (see
        # src.browser.launcher.launch_profile_on).
        self._pw_manager = None

    # ------------------------------------------------------------ lifecycle
    def run(self):
        """Launch browsers, install capture, pump until stopped.

        H4: a session whose master never came up (or whose capture
        cannot install) ends immediately instead of pumping forever
        as a zombie that strands its profiles; _close_all in the
        finally tears down anything that did launch, and the
        manager prunes the dead session on the next create.
        """
        try:
            self._launch_all()
            if not self.master_ready:
                for follower in self.followers.values():
                    if follower.state == "launching":
                        follower.state = "failed"
                if not self.last_error:
                    self.last_error = "master did not launch"
                logger.warning(
                    "sync session %s ending: %s",
                    self.session_id, self.last_error)
                return
            self._install_capture()
            if self.capture_state == "failed":
                logger.warning(
                    "sync session %s ending: capture failed: %s",
                    self.session_id, self.capture_error)
                return
            self._pump_loop()
        except Exception as exc:  # defensive: a dead pump must be visible
            logger.warning("sync session %s pump stopped: %s", self.session_id, exc)
            self.last_error = str(exc)[:500]
        finally:
            self._close_all()

    def _any_alive(self):
        return self.is_alive() or any(
            t.is_alive() for t in self._follower_threads.values())

    def request_stop(self, timeout=None):
        """Signal stop and wait (never raises).

        M1: the old 10s join was shorter than _close_all's own
        sequential follower joins, so healthy stops reported
        exit_unconfirmed. Default budget now covers the close path.
        """
        if timeout is None:
            timeout = 25.0 + 5.0 * len(self.follower_names)
        self._stop_event.set()
        if self.is_alive():
            self.join(timeout=timeout)

    def _persona(self, name):
        persona = dict(self.manager.persona_getter(name))
        # Lane D: this session's lock snapshot only — never the
        # manager-global map another session may have overwritten.
        lock = self.lock_map.get(name)
        if lock is not None:
            persona["_profile_lock"] = lock
        return persona

    # -------------------------------------------------------------- launching
    def _launch_all(self):
        """Launch master + followers (best effort each).

        Camoufox: all browsers share one entered ``sync_playwright()`` —
        see :func:`src.browser.launcher.launch_profile_on` for why.
        Patchright: master launches on this thread via the engine's
        ``launch_profile``; each follower launches on its own owner
        thread (see module docstring) and replays from there.
        """
        if self.engine == "patchright":
            self._launch_all_patchright()
            return
        from playwright.sync_api import sync_playwright

        launch_on = self.manager.launchers.get("camoufox_on")
        if launch_on is None:
            from src.browser.launcher import launch_profile_on
            launch_on = launch_profile_on
        try:
            self._pw_manager = sync_playwright()
            pw = self._pw_manager.__enter__()
        except Exception as exc:
            self.last_error = "playwright start failed: %s" % exc
            logger.warning("sync session %s: %s", self.session_id, self.last_error)
            for follower in self.followers.values():
                follower.state = "failed"
            return
        try:
            persona = self._persona(self.master_name)
        except Exception as exc:
            self.last_error = "master persona not found: %s" % exc
            logger.warning("sync session %s: %s", self.session_id, self.last_error)
            for follower in self.followers.values():
                follower.state = "failed"
            return
        try:
            self.master_launched = launch_on(pw, persona, headless=self.headless)
            self.master_ready = True
        except Exception as exc:
            self.last_error = "master launch failed: %s" % exc
            logger.warning("sync session %s: %s", self.session_id, self.last_error)
        if not self.master_ready:
            # H4: never launch followers to mirror a dead master.
            for follower in self.followers.values():
                follower.state = "failed"
            return
        for name, follower in self.followers.items():
            if self._stop_event.is_set():
                follower.state = "failed"
                continue
            try:
                persona = self._persona(name)
            except Exception as exc:
                follower.state = "failed"
                logger.warning("sync session %s: follower %s persona not found: %s",
                               self.session_id, name, exc)
                continue
            try:
                follower.launched = launch_on(pw, persona, headless=self.headless)
                follower.state = "ready"
            except Exception as exc:
                follower.state = "failed"
                logger.warning("sync session %s: follower %s launch failed: %s",
                               self.session_id, name, exc)

    def _patchright_launcher(self):
        fn = self.manager.launchers.get("patchright")
        if fn is not None:
            return fn
        from src.engines import get_engine
        return get_engine("patchright").launch_profile

    def _launch_all_patchright(self):
        launch = self._patchright_launcher()
        try:
            persona = self._persona(self.master_name)
        except Exception as exc:
            self.last_error = "master persona not found: %s" % exc
            logger.warning("sync session %s: %s", self.session_id, self.last_error)
            for follower in self.followers.values():
                follower.state = "failed"
            return
        try:
            self.master_launched = launch(persona, headless=self.headless)
            self.master_ready = True
        except Exception as exc:
            self.last_error = "master launch failed: %s" % exc
            logger.warning("sync session %s: %s", self.session_id, self.last_error)
            for follower in self.followers.values():
                follower.state = "failed"
            return
        for name, follower in self.followers.items():
            thread = threading.Thread(
                target=self._follower_worker, args=(name, follower),
                name="SyncFollower-%s" % name, daemon=True)
            self._follower_threads[name] = thread
            thread.start()

    def _follower_worker(self, name, follower):
        """Patchright follower owner thread: launch, replay queue, close.

        Everything Playwright touches for this follower happens here.
        """
        launch = self._patchright_launcher()
        try:
            persona = self._persona(name)
            follower.launched = launch(persona, headless=self.headless)
            follower.state = "ready"
        except Exception as exc:
            follower.state = "failed"
            logger.warning("sync session %s: follower %s launch failed: %s",
                           self.session_id, name, exc)
            return
        try:
            while not self._stop_event.is_set():
                if getattr(follower.launched,
                           "relay_dead_reason", None):
                    follower.state = "degraded"
                    break
                if self._launched_dead(follower.launched):
                    follower.state = "failed"
                    logger.warning(
                        "sync: follower %s browser died; stopping "
                        "its replay thread", name)
                    break
                try:
                    action = follower.queue.get(timeout=0.05)
                except queue.Empty:
                    continue
                if action.get("t") == "goto":
                    try:
                        follower.launched.page.goto(
                            action.get("url", ""), timeout=30000,
                            wait_until="domcontentloaded")
                        follower.mirrored += 1
                        follower.failures = 0
                        self.mirrored_total += 1
                    except Exception as exc:
                        follower.failures += 1
                        logger.warning("sync: follower %s goto failed: %s",
                                       name, exc)
                    continue
                self._dispatch(name, follower, action)
        finally:
            # F11/F19: close-and-confirm (tree-dead skip, finish
            # survivors); lock release stays with server reaper.
            try:
                from src.profiles.lifecycle import close_and_confirm
                if not close_and_confirm(
                        follower.launched,
                        label="sync follower '%s'" % name):
                    follower.state = "failed"
                    self.last_error = (
                        "sync follower %s exit unconfirmed" % name)
            except Exception:
                pass
            follower.launched = None

    @staticmethod
    def _launched_dead(launched):
        """True when a launched browser is provably gone (H2/H4)."""
        if launched is None:
            return True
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
            # SIGKILL leaves stale pages; protocol probe (no page
            # JS), throttled per launched browser to 1/s.
            if context is not None and hasattr(context, "cookies"):
                now = time.monotonic()
                if now - getattr(launched, "_last_dead_probe", 0) >= 1.0:
                    try:
                        launched._last_dead_probe = now
                    except Exception:
                        pass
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

    def _inject_capture(self, page):
        """Ensure this session's capture script is live in ``page``.

        Lane D: the flag must equal the nonce hash — a page that
        pre-sets ``__adsb_sync_on`` (truthy) no longer suppresses
        injection or fakes capture-ready.
        """
        try:
            if page.evaluate(
                    "() => window.__adsb_sync_on") == self._capture_flag:
                return True
            page.evaluate(self._capture_js)
            return page.evaluate(
                "() => window.__adsb_sync_on") == self._capture_flag
        except Exception:
            return False

    def _ensure_capture(self, force=False):
        """Re-inject capture into master pages that lost it (H1).

        Patchright silently drops ``add_init_script`` (documented in
        the engine), so after any master navigation the capture
        script is gone while status said ready. The pump re-checks
        every 250ms on the master owner thread and re-injects;
        CAPTURE_JS is idempotent, so this is a no-op when present.
        Failure on every live page degrades capture_state honestly.
        """
        now = time.monotonic()
        if not force and now - self._last_capture_check < 0.25:
            return
        self._last_capture_check = now
        if self.master_launched is None or self._launched_dead(
                self.master_launched):
            return
        context = getattr(self.master_launched, "browser", None)
        pages = getattr(context, "pages", None)
        if not pages:
            pages = [self.master_launched.page]
        ok_any = False
        for page in list(pages):
            try:
                if hasattr(page, "is_closed") and page.is_closed():
                    continue
            except Exception:
                continue
            if self._inject_capture(page):
                ok_any = True
        if ok_any:
            if self.capture_state != "ready":
                self.capture_state = "ready"
                self.capture_error = None
        elif self.capture_state == "ready":
            self.capture_state = "degraded"
            self.capture_error = (
                "capture script could not be (re)injected into "
                "any master page")

    def _install_capture(self):
        """Install the gesture-capture binding + script in the master.

        Binding first (failure = capture failed, session ends: a
        sync that cannot capture must not report ready). The init
        script is kept for Camoufox; Patchright drops it, so
        navigation/load handlers plus the pump's _ensure_capture
        re-inject after every document change (H1).
        """
        launched = self.master_launched
        context = getattr(launched, "browser", None)
        if context is None or not hasattr(context, "expose_binding"):
            self.capture_state = "failed"
            self.capture_error = "master has no browser context"
            self.last_error = "capture install failed: %s" % (
                self.capture_error,)
            return

        def _on_binding(source, payload):
            # Lane D: authenticate before queueing — any master-page
            # script can call this binding. Nonce required, goto
            # rejected (internal nav paths queue it directly), and
            # payload size capped (paste text is capped at 10k in
            # the capture script; allow JSON overhead only).
            if not isinstance(payload, str) or len(payload) > 20000:
                return
            try:
                event = json.loads(payload)
            except (ValueError, TypeError):
                return
            event = _valid_binding_event(event, self._binding_nonce)
            if event is None:
                return
            try:
                self.inbound.put_nowait(event)
            except queue.Full:
                self.dropped_total += 1

        def _on_nav(frame):
            try:
                page = frame.page
                if frame is not page.main_frame:
                    return
                url = frame.url or ""
            except Exception:
                return
            # New document: capture died with the old one (H1).
            # Patchright only: Camoufox's add_init_script survives
            # navigation, and evaluating inside this handler wedges
            # the Camoufox driver during a follower goto (proven
            # live: follower load timeout). The pump re-verifies
            # capture on both engines every 250ms regardless.
            if self.engine == "patchright":
                self._inject_capture(page)
            if not url or url == "about:blank":
                return
            now = time.monotonic()
            if self._last_nav[0] == url and now - self._last_nav[1] < 2.0:
                return
            self._last_nav = (url, now)
            try:
                self.inbound.put_nowait({"t": "goto", "url": url})
            except queue.Full:
                self.dropped_total += 1

        def _attach(page):
            if id(page) in self._capture_pages:
                return
            self._capture_pages.add(id(page))
            if hasattr(page, "on"):
                for event in ("framenavigated",):
                    try:
                        page.on(event, _on_nav)
                    except Exception:
                        pass
                if self.engine == "patchright":
                    for event in ("domcontentloaded", "load"):
                        try:
                            page.on(
                                event,
                                lambda _p=page: self._inject_capture(_p))
                        except Exception:
                            pass
            self._inject_capture(page)

        try:
            context.expose_binding(BINDING_NAME, _on_binding)
        except Exception as exc:
            self.capture_state = "failed"
            self.capture_error = str(exc)[:300]
            self.last_error = "capture install failed: %s" % exc
            logger.warning("sync session %s: %s",
                           self.session_id, self.last_error)
            return
        try:
            context.add_init_script(self._capture_js)
        except Exception:
            pass  # re-injection below is the real mechanism
        _attach(launched.page)
        for page in list(getattr(context, "pages", []) or []):
            _attach(page)
        if hasattr(context, "on"):
            try:
                context.on("page", _attach)
            except Exception:
                pass
        self._ensure_capture(force=True)
        if self.capture_state == "pending":
            self.capture_state = "degraded"
            self.capture_error = (
                "capture injection not yet confirmed on master page")

    # ------------------------------------------------------------ pump loop
    def _check_relay_states(self):
        """Surface monitor verdicts (Phase 3 / B3): a follower whose
        relay died is degraded with the reason; master relay death
        becomes the session error. The monitor already terminated
        the browser fail-closed."""
        master_reason = getattr(self.master_launched,
                                "relay_dead_reason", None)
        if master_reason and not self.last_error:
            self.last_error = master_reason
        for name, follower in self.followers.items():
            reason = getattr(follower.launched,
                             "relay_dead_reason", None)
            if reason and follower.state in ("ready", "degraded"):
                follower.state = "degraded"
                logger.warning(
                    "sync: follower %s relay dead: %s", name, reason)

    def _pump_loop(self):
        """Fan master gestures out to per-follower queues, then replay them
        round-robin — one action per follower per turn, staggered, so two
        followers never act at identical timestamps."""
        while not self._stop_event.is_set():
            self._check_relay_states()
            if self.master_ready and self._launched_dead(
                    self.master_launched):
                # H4/H2: master X-closed/killed — end the session
                # and free the profiles instead of zombie-pumping.
                self.master_ready = False
                self.capture_state = "failed"
                self.capture_error = "master browser closed"
                if not self.last_error:
                    self.last_error = "master browser closed"
                logger.warning("sync session %s: master died; "
                               "ending session", self.session_id)
                break
            if getattr(self.master_launched,
                       "relay_dead_reason", None):
                if not self.last_error:
                    self.last_error = \
                        self.master_launched.relay_dead_reason
                break
            # Patchright only: its add_init_script is dropped, so
            # capture must be re-verified/re-injected. Camoufox's
            # init script survives navigation (verified at install),
            # and periodic master evaluate in the pump wedges
            # follower goto replay on the shared driver (proven
            # live: load timeout with no request reaching server).
            if self.engine == "patchright":
                self._ensure_capture()
            self._drain_drive()
            self._drain_inbound()
            acted = False
            if self.engine == "patchright":
                # Follower owner threads drain their own queues.
                time.sleep(0.02)
                continue
            for name in self.follower_names:
                follower = self.followers[name]
                if follower.state not in ("ready", "degraded"):
                    continue
                if self._launched_dead(follower.launched):
                    follower.state = "failed"
                    continue
                try:
                    action = follower.queue.get_nowait()
                except queue.Empty:
                    continue
                self._dispatch(name, follower, action)
                acted = True
                # Stagger: followers never fire at identical timestamps.
                time.sleep(self.rng.uniform(0.005, 0.025))
            if not acted:
                time.sleep(0.02)

    def _drain_drive(self):
        """Run queued drive commands on this thread (Playwright is
        thread-affine). Each item is (fn, done_event, result_box)."""
        while True:
            try:
                item = self._drive.get_nowait()
            except queue.Empty:
                return
            fn, done, box = item[0], item[1], item[2]
            deadline = item[3] if len(item) > 3 else None
            if deadline is not None and time.monotonic() > deadline:
                # L9: caller timed out — never execute stale later.
                box["error"] = TimeoutError(
                    "drive command expired before dispatch")
                done.set()
                continue
            try:
                box["result"] = fn(self)
            except Exception as exc:  # noqa: BLE001 - reported to caller
                box["error"] = exc
            finally:
                done.set()

    def drive(self, fn, timeout=30.0):
        """Run ``fn(session)`` on the session thread and return its result.

        Lets other threads drive the master's page (Playwright objects must
        be touched on the thread that created them). Raises the callable's
        exception, or ``TimeoutError`` if the pump doesn't pick it up.
        """
        done = threading.Event()
        box = {}
        self._drive.put((fn, done, box, time.monotonic() + timeout))
        if not done.wait(timeout):
            raise TimeoutError("drive command not serviced within %.1fs" % timeout)
        if "error" in box:
            raise box["error"]
        return box.get("result")

    def _drain_inbound(self):
        """Move master gestures into each ready follower's ordered queue."""
        while True:
            try:
                event = self.inbound.get_nowait()
            except queue.Empty:
                return
            if event.get("t") in ("key", "paste") \
                    and not self.typing_enabled:
                continue  # typing toggle: mirror clicks/scrolls only
            for follower in self.followers.values():
                if follower.state not in ("ready", "degraded"):
                    continue
                if not follower.enqueue(dict(event)):
                    self.dropped_total += 1

    # -------------------------------------------------------------- dispatch
    def _dispatch(self, name, follower, event):
        """Replay one gesture on one follower (never raises)."""
        page = follower.launched.page if follower.launched else None
        if page is None:
            return
        # Per-window delay before the mirrored action (keys are quicker).
        if event.get("t") == "key":
            time.sleep(self.rng.uniform(0.010, 0.070))
        else:
            time.sleep(self.rng.uniform(0.020, 0.080))
        try:
            ok = self._replay(page, follower, event)
        except Exception as exc:
            ok = False
            logger.warning("sync: replay %s failed on %s: %s",
                           event.get("t"), name, exc)
        if ok == "ignored":
            return  # L9: unknown key / zero wheel is not a failure
        if ok:
            follower.mirrored += 1
            follower.failures = 0
            self.mirrored_total += 1
        else:
            follower.failures += 1
            if follower.failures >= FAILED_AFTER_FAILURES:
                follower.state = "failed"
                logger.warning(
                    "sync: follower %s marked failed after %d "
                    "consecutive failures; events stop", name,
                    follower.failures)
            elif (follower.failures >= DEGRADED_AFTER_FAILURES
                    and follower.state == "ready"):
                follower.state = "degraded"
                logger.warning("sync: follower %s marked degraded after %d failures",
                               name, follower.failures)

    def _replay(self, page, follower, event):
        """Replay one gesture; returns True on success (never raises)."""
        etype = event.get("t")
        try:
            if etype == "click":
                return self._replay_click(page, follower, event)
            if etype == "key":
                return self._replay_key(page, event)
            if etype == "wheel":
                return self._replay_wheel(page, follower, event)
            if etype == "dblclick":
                center = self._locate_center(page, event.get("sel") or "")
                if center is None:
                    center = (float(event.get("x", 0)),
                              float(event.get("y", 0)))
                page.mouse.dblclick(center[0] + follower.offset[0],
                                    center[1] + follower.offset[1])
                return True
            if etype == "paste":
                # Real key events, not value assignment. Clipboard
                # contents themselves are never read on followers.
                page.keyboard.type(str(event.get("text") or "")[:10000])
                return True
            if etype == "goto":
                page.goto(event.get("url") or "", timeout=30000,
                      wait_until="domcontentloaded")
                return True
        except Exception as exc:
            logger.warning("sync: replay %s failed: %s", etype, exc)
        return False

    def _locate_center(self, page, selector):
        """Centre of the element ``selector`` names in this page's own DOM.

        Returns None when the element cannot be found (caller falls back
        to coordinates). Uses a short timeout — this is a lookup, not a
        wait; the pump must never block on an absent element.
        """
        if not selector:
            return None
        try:
            box = page.locator(selector).first.bounding_box(timeout=LOCATE_TIMEOUT_MS)
        except Exception:
            return None
        if not box or box.get("width", 0) <= 0 or box.get("height", 0) <= 0:
            return None
        return (box["x"] + box["width"] / 2.0, box["y"] + box["height"] / 2.0)

    def _replay_click(self, page, follower, event):
        # Element re-location first: click the element's own centre in the
        # follower's layout; fall back to the master's coordinates.
        center = self._locate_center(page, event.get("sel") or "")
        if center is None:
            center = (float(event.get("x", 0)), float(event.get("y", 0)))
        dx, dy = follower.offset
        px, py = center[0] + dx, center[1] + dy
        button = event.get("button") or "left"
        if button not in ("left", "right", "middle"):
            button = "left"
        page.mouse.move(px, py)
        page.mouse.down(button=button)
        time.sleep(self.rng.uniform(0.04, 0.11))
        page.mouse.up(button=button)
        return True

    def _replay_key(self, page, event):
        text = event.get("text") or ""
        key = event.get("key") or ""
        mods = [m for m in (event.get("mods") or [])
                if m in ("Control", "Meta", "Alt", "Shift")]
        if mods and key and key not in ("Control", "Meta", "Alt",
                                        "Shift"):
            # Shortcut replay (Ctrl/Cmd/Alt combos, E10). Paste is
            # mirrored via the paste event with its text, so a bare
            # Ctrl+V here would paste the FOLLOWER's clipboard —
            # skip it; the paste event carries the content.
            if key.lower() == "v" and ("Control" in mods
                                       or "Meta" in mods):
                return "ignored"
            combo = "+".join(mods + [key if len(key) > 1
                                     else key.lower()])
            page.keyboard.press(combo)
            return True
        if text:
            # Real key events per character (keydown/keypress/keyup) —
            # never value assignment.
            page.keyboard.type(text)
            return True
        if key in _SPECIAL_KEYS:
            page.keyboard.press("Space" if key == " " else key)
            return True
        return "ignored"  # unknown key: skip, not a follower failure

    def _replay_wheel(self, page, follower, event):
        dx = max(-2000.0, min(2000.0, float(event.get("dx", 0))))
        dy = max(-2000.0, min(2000.0, float(event.get("dy", 0))))
        if dx == 0 and dy == 0:
            return "ignored"
        # Move the cursor near the gesture point first, like a real wheel user.
        try:
            page.mouse.move(float(event.get("x", 0)) + follower.offset[0],
                            float(event.get("y", 0)) + follower.offset[1])
        except Exception:
            pass
        page.mouse.wheel(dx * follower.wheel_scale, dy * follower.wheel_scale)
        return True

    # --------------------------------------------------------------- teardown
    def _close_all(self):
        """Close every browser this session launched (never raises).

        F8: set _stop_event FIRST — natural session end (master
        X-close / capture fail) never set it, so patchright
        follower workers looped forever with browsers open.
        Survivors after the join deadline get tree finish.
        """
        self._stop_event.set()
        if self.engine == "patchright":
            # M1: join follower threads against ONE deadline, not
            # 10s each sequentially.
            deadline = time.monotonic() + 12.0
            for thread in list(self._follower_threads.values()):
                thread.join(timeout=max(
                    0.0, deadline - time.monotonic()))
            survivors = {
                n: t for n, t in self._follower_threads.items()
                if t.is_alive()}
            for name in survivors:
                follower = self.followers.get(name)
                launched = getattr(follower, "launched", None)
                tree = getattr(launched, "_process_tree", None)
                if tree is not None and not tree.uncertain:
                    try:
                        tree.finish(grace_s=2.0)
                    except Exception:
                        pass
                if follower is not None:
                    follower.state = "failed"
                self.last_error = (
                    "sync follower %s exit unconfirmed" % name)
            for thread in survivors.values():
                thread.join(timeout=3.0)
            self._follower_threads = {
                n: t for n, t in self._follower_threads.items()
                if t.is_alive()}
            if self.master_launched is not None:
                try:
                    from src.profiles.lifecycle import (
                        close_and_confirm)
                    if not close_and_confirm(
                            self.master_launched,
                            label="sync master '%s'"
                            % self.master_name) \
                            and not self.last_error:
                        self.last_error = (
                            "sync master exit unconfirmed")
                except Exception:
                    pass
                self.master_launched = None
            return
        launched = [self.master_launched] + [f.launched for f in self.followers.values()]
        for item in launched:
            if item is None:
                continue
            try:
                from src.profiles.lifecycle import close_and_confirm
                if not close_and_confirm(
                        item, label="sync browser") \
                        and not self.last_error:
                    self.last_error = "a session browser close " \
                        "was not confirmed"
            except Exception:
                pass
        self.master_launched = None
        for follower in self.followers.values():
            follower.launched = None
        if self._pw_manager is not None:
            try:
                self._pw_manager.__exit__(None, None, None)
            except Exception:
                pass
            self._pw_manager = None

    # ----------------------------------------------------------------- status
    def status_dict(self):
        """Snapshot of this session's state (safe to call from any thread)."""
        with self._lock:
            followers = {
                name: {
                    "state": f.state,
                    "queue_depth": f.queue.qsize(),
                    "mirrored": f.mirrored,
                    "dropped": f.dropped,
                    # Phase 3 / B3: relay/upstream state per window.
                    "proxy_status": getattr(f.launched,
                                            "proxy_status", None),
                    "proxy_error": getattr(f.launched,
                                           "proxy_error", None),
                    "relay_dead_reason": getattr(
                        f.launched, "relay_dead_reason", None),
                }
                for name, f in self.followers.items()
            }
            return {
                "session_id": self.session_id,
                "master": self.master_name,
                "followers": followers,
                "master_ready": self.master_ready,
                "capture_state": self.capture_state,
                "capture_error": self.capture_error,
                "state": ("stopped" if not self._any_alive() else
                          "stopping" if self._stop_event.is_set() else
                          "ready" if self.master_ready
                          and self.capture_state == "ready" else
                          "degraded" if self.master_ready else
                          "launching"),
                "master_proxy_status": getattr(
                    self.master_launched, "proxy_status", None),
                "master_proxy_error": getattr(
                    self.master_launched, "proxy_error", None),
                "master_relay_dead_reason": getattr(
                    self.master_launched, "relay_dead_reason", None),
                "engine": self.engine,
                "headless": self.headless,
                "typing_enabled": self.typing_enabled,
                "queue_depth": self.inbound.qsize(),
                "mirrored_total": self.mirrored_total,
                "dropped_total": self.dropped_total,
                "alive": self._any_alive(),
                "started_at": self.started_at,
                "last_error": self.last_error,
                "limitations": (
                    "mirrors clicks/keys/paste/shortcuts/wheel/"
                    "double-click and main-frame navigation; not "
                    "mirrored: drag, text selection, IME, file "
                    "dialogs, tab switching. Followers click near "
                    "the element centre with a small per-window "
                    "offset and 20-80ms delay — timing/position "
                    "correlation across windows remains possible."),
            }


class SyncManager:
    """Owns sync sessions: create/stop/status plus a typing toggle.

    Args:
        persona_getter: Callable ``(name) -> persona dict`` used to resolve
            profile names. Defaults to a fresh
            :class:`src.profiles.manager.ProfileManager` ``get``.
    """

    def __init__(self, persona_getter=None, launchers=None):
        """``launchers``: optional test overrides —
        ``{"camoufox_on": fn(pw, persona, headless), "patchright":
        fn(persona, headless)}``; defaults are the real engine paths."""
        if persona_getter is None:
            from src.profiles.manager import ProfileManager
            persona_getter = ProfileManager().get
        self.persona_getter = persona_getter
        self.launchers = dict(launchers or {})
        # name -> ProfileLock (server sync_start): personas handed
        # to engines carry _profile_lock so browser identities are
        # recorded in the lock at launch (F10). Lane D: legacy
        # hand-off only — create() snapshots it per session, so a
        # later overwrite cannot retarget a live session's locks.
        # Prefer passing lock_map= to create() directly.
        self.lock_map = {}
        self._sessions = {}
        self._lock = threading.Lock()

    def create(self, master_name, follower_names, headless=True,
               typing_enabled=True, lock_map=None):
        """Start a sync session mirroring ``master_name`` onto ``follower_names``.

        Browsers are launched on the session's own thread (headless by
        default; pass ``headless=False`` for visible windows). Capture is
        installed on the master; the pump thread replays gestures on each
        follower with its own motor profile and delays.

        Args:
            master_name: Profile whose actions drive the session.
            follower_names: Profiles that mirror the master (must not
                include the master).
            headless: Launch browsers headless (default True, for servers).
            typing_enabled: Mirror keystrokes too (default True).
            lock_map: Optional ``{profile_name: ProfileLock}`` for
                this session only (Lane D). When omitted, the
                manager-global ``lock_map`` is snapshotted at
                create time for backwards compatibility.

        Returns:
            The new ``session_id`` (str).

        Raises:
            ValueError: On unknown profile names, an empty follower list,
                the master listed as a follower, or a profile already in an
                active session.
        """
        followers = list(dict.fromkeys(follower_names or []))
        if not master_name:
            raise ValueError("master_name is required")
        if not followers:
            raise ValueError("at least one follower is required")
        if master_name in followers:
            raise ValueError("master %r cannot also be a follower" % master_name)
        # Resolve personas up front so bad names fail fast, before launch.
        # Same-engine sessions only (#21): master and followers must all
        # be Camoufox or all Patchright — capture/replay semantics and
        # identity paths differ per engine.
        def _engine_of(persona):
            engine = (persona.get("engine") or "camoufox").strip().lower()
            return {"chromium": "patchright", "chrome": "patchright",
                    "firefox": "camoufox"}.get(engine, engine)

        try:
            master_persona = self.persona_getter(master_name)
        except Exception as exc:
            raise ValueError("unknown master profile %r: %s" % (master_name, exc))
        engine = _engine_of(master_persona)
        if engine not in ("camoufox", "patchright"):
            raise ValueError(
                "sync supports camoufox/patchright; master %r uses engine %r"
                % (master_name, master_persona.get("engine")))
        for name in followers:
            try:
                persona = self.persona_getter(name)
            except Exception as exc:
                raise ValueError("unknown follower profile %r: %s" % (name, exc))
            if _engine_of(persona) != engine:
                raise ValueError(
                    "sync is same-engine only; master %r is %s but "
                    "follower %r is %s"
                    % (master_name, engine, name, _engine_of(persona)))
        with self._lock:
            # M2: dead sessions never strand their profiles.
            for sid in [sid for sid, s in self._sessions.items()
                        if s.ident is not None and not s._any_alive()]:
                self._sessions.pop(sid, None)
            busy = {s.master_name for s in self._sessions.values()}
            busy.update(n for s in self._sessions.values() for n in s.follower_names)
            clash = [n for n in [master_name, *followers] if n in busy]
            if clash:
                raise ValueError("profiles already in a sync session: %s" % ", ".join(clash))
            session_id = uuid.uuid4().hex[:12]
            # Lane D: snapshot this session's locks NOW, filtered
            # to its participants — the session thread launches
            # asynchronously and must never observe a later
            # session's lock_map overwrite.
            source_locks = lock_map if lock_map is not None \
                else self.lock_map
            session_locks = {
                n: source_locks[n]
                for n in [master_name, *followers]
                if n in (source_locks or {})}
            session = _SyncSession(self, session_id, master_name, followers,
                                   headless=headless,
                                   typing_enabled=typing_enabled,
                                   engine=engine,
                                   lock_map=session_locks)
            self._sessions[session_id] = session
        session.start()
        logger.info("sync session %s started: master=%s followers=%s",
                    session_id, master_name, followers)
        return session_id

    def stop(self, session_id):
        """Stop a session: halts the pump and closes every browser the
        session launched. Profile data dirs are never touched.

        Returns:
            The session's final status dict.

        Raises:
            KeyError: If no session has ``session_id``.
        """
        with self._lock:
            session = self._sessions.get(session_id)
        if session is None:
            raise KeyError("no sync session %r" % session_id)
        session.request_stop()
        final = session.status_dict()
        # Honest exit state (Lane F): a wedged session thread means
        # its browsers are not proven dead — retain the session so
        # Stop can be retried and callers keep profile locks held.
        final["alive"] = session._any_alive()
        final["exit_unconfirmed"] = session._any_alive()
        if not session._any_alive():
            with self._lock:
                self._sessions.pop(session_id, None)
        logger.info("sync session %s stopped (mirrored=%d)",
                    session_id, final["mirrored_total"])
        return final

    def set_typing(self, session_id, enabled):
        """Enable/disable keystroke mirroring for a running session.

        Useful when followers must enter different credentials: leave
        clicks/scrolls mirroring on, turn typing off.

        Raises:
            KeyError: If no session has ``session_id``.
        """
        with self._lock:
            session = self._sessions.get(session_id)
        if session is None:
            raise KeyError("no sync session %r" % session_id)
        session.typing_enabled = bool(enabled)
        return session.status_dict()

    def navigate(self, session_id, url, timeout=60.0):
        """Navigate master AND followers to ``url`` (mirrored navigation).

        Programmatic navigation (``page.goto``) dispatches no DOM events, so
        the gesture-capture binding can never see it — navigation is
        therefore an explicit mirrored action, not a captured one (same as
        nazak's ``mirror_navigation``). Followers navigate with a small
        stagger so they don't hit the server at the identical millisecond.

        Raises:
            KeyError: If ``session_id`` names no active session.
        """
        def _go(session):
            if not session.master_ready or session.master_launched is None:
                raise RuntimeError(
                    "sync master is not ready: %s"
                    % (session.last_error or session.capture_error
                       or "not launched"))
            # Dedupe the framenavigated nav-mirror for this goto,
            # then queue follower gotos through their ordered
            # queues (both engines). Direct follower goto inside
            # this drive call wedged the shared Camoufox driver
            # (load timeout, request never reached the server;
            # proven live), and queueing keeps navigate from
            # blocking the pump on follower loads (M1). Mirrored
            # counts land when the replay actually runs.
            session._last_nav = (url, time.monotonic())
            session.master_launched.page.goto(
                url, timeout=30000, wait_until="domcontentloaded")
            errors = []
            for name in session.follower_names:
                follower = session.followers[name]
                if follower.state not in ("ready", "degraded"):
                    errors.append("%s: follower %s" % (name,
                                                       follower.state))
                    continue
                if not follower.enqueue({"t": "goto", "url": url}):
                    errors.append("%s: queue full" % name)
            if errors:
                # L9: master moved but followers did not all follow —
                # say so instead of returning plain success.
                session.last_error = "navigate partial failure: %s" % (
                    "; ".join(errors))[:500]
                raise RuntimeError(session.last_error)
            return url
        return self.drive_master(session_id, _go, timeout=timeout)

    def drive_master(self, session_id, fn, timeout=30.0):
        """Run ``fn(session)`` on the session's thread and return its result.

        The session owns its Playwright objects (thread-affine); this is the
        supported way to drive the master's page programmatically, e.g.
        ``mgr.drive_master(sid, lambda s: s.master_launched.page.goto(url))``.

        Raises:
            KeyError: If ``session_id`` names no active session.
            TimeoutError: If the pump doesn't service the command in time.
        """
        with self._lock:
            session = self._sessions.get(session_id)
        if session is None:
            raise KeyError("no sync session %r" % session_id)
        return session.drive(fn, timeout=timeout)

    def status(self, session_id=None):
        """Return status for one session, or all sessions.

        Args:
            session_id: Optional; when omitted, returns
                ``{"sessions": [...]}``.

        Raises:
            KeyError: If ``session_id`` names no active session.
        """
        with self._lock:
            if session_id is not None:
                session = self._sessions.get(session_id)
                if session is None:
                    raise KeyError("no sync session %r" % session_id)
                return session.status_dict()
            return {"sessions": [s.status_dict() for s in self._sessions.values()]}
