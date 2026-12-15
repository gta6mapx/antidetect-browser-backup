"""Human-like interaction primitives.

Behavioral model
----------------
Bot detectors score *how* a page is driven, not just *what* the fingerprint
says. The classic tells are:

* **Instant actions** — ``fill()``/``click()`` with zero delay between
  focus, typing, and submit. Real users focus a field, hesitate, then type
  unevenly.
* **Linear mouse paths** — programmatic ``mouse.move`` traces a perfect
  straight line at constant velocity; human hands move in gentle curves
  with acceleration/deceleration, and routinely *overshoot* a target and
  correct back onto it.
* **Uniform typing cadence** — real keystroke intervals follow a skewed,
  wpm-dependent distribution with occasional long pauses (word boundaries,
  thinking) and rare typo/backspace corrections.
* **Mechanical scrolling** — one big ``window.scrollBy`` jump versus
  several uneven wheel notches with pauses while the user reads.

Each primitive below reproduces one of those irregularities using
:mod:`random` only, is seedable via :func:`new_rng`, and **never raises**:
every public function returns ``True`` only when the action verifiably
landed (enabled/visible gate, value readback, scroll delta) and ``False`` on any failure, so callers can fall back to a
plain Playwright action (the drive layer does exactly that).

The functions operate on a Playwright ``Page`` (as exposed on
``LaunchedProfile.page``); they are synchronous to match the rest of the
codebase's Camoufox ``sync_api`` usage.
"""

import src._vendor  # noqa: F401  (must be first: enables vendored imports)

import math
import random
import time
import weakref
from collections import OrderedDict

__all__ = [
    "new_rng",
    "human_type",
    "human_click",
    "human_scroll",
    "ghost_click",
]

# --------------------------------------------------------------------------
# Constants (F7/C1: these were referenced but never defined, so every
# humanized click/type raised NameError instead of degrading gracefully).
# --------------------------------------------------------------------------

#: Probability that a typed character is first mistyped as an adjacent
#: key, then corrected with Backspace. Never applied to password fields.
_TYPO_PROBABILITY = 0.02

#: QWERTY adjacency map (lowercase keys; case is re-applied to the typo).
#: Covers letters, digits and common punctuation.
_ADJACENT_KEYS = {
    "q": "wa12", "w": "qeas23", "e": "wrds34", "r": "etdf45",
    "t": "ryfg56", "y": "tugh67", "u": "yijh78", "i": "uojk89",
    "o": "ipkl90", "p": "ol[-", "a": "qwsz", "s": "awedxz",
    "d": "serfcx", "f": "drtgvc", "g": "ftyhbv", "h": "gyujnb",
    "j": "huiknm", "k": "jiolm,", "l": "kop;.", "z": "asx",
    "x": "zsdc", "c": "xdfv", "v": "cfgb", "b": "vghn",
    "n": "bhjm", "m": "njk,", "1": "2q", "2": "13qw", "3": "24we",
    "4": "35er", "5": "46rt", "6": "57ty", "7": "68yu", "8": "79ui",
    "9": "80io", "0": "9op-", "-": "0p[=", "=": "-[", "[": "p];",
    "]": "[\\'", ";": "l'p/", "'": ";[]", ",": "km.", ".": ",l/",
    "/": ".;'",
}

#: Last known mouse position per page, so consecutive clicks start where
#: the previous one ended instead of teleporting. Bounded (LRU, 32 pages)
#: and keyed by id(page) with a weakref guard where the page object
#: supports one, so a recycled id never inherits a dead page's position.
_last_mouse: "OrderedDict[int, tuple]" = OrderedDict()
_LAST_MOUSE_MAX = 32


def _remember_mouse(page, pos):
    try:
        ref = weakref.ref(page)
    except TypeError:
        ref = None
    _last_mouse[id(page)] = (pos, ref)
    _last_mouse.move_to_end(id(page))
    while len(_last_mouse) > _LAST_MOUSE_MAX:
        _last_mouse.popitem(last=False)


def _recall_mouse(page):
    entry = _last_mouse.get(id(page))
    if entry is None:
        return None
    pos, ref = entry
    if ref is not None and ref() is not page:
        _last_mouse.pop(id(page), None)
        return None
    _last_mouse.move_to_end(id(page))
    return pos


def new_rng(seed=None):
    """Return a ``random.Random`` seeded with ``seed`` (or unseeded)."""
    return random.Random(seed) if seed is not None else random.Random()


def _sleep(rng, lo, hi):
    """Sleep a random number of seconds in ``[lo, hi]``."""
    time.sleep(rng.uniform(lo, hi))


def _viewport_size(page):
    """Best-effort viewport size; falls back to a common 1366x768."""
    try:
        vp = page.viewport_size
        if vp and vp.get("width") and vp.get("height"):
            return int(vp["width"]), int(vp["height"])
    except Exception:
        pass
    return 1366, 768


def _typo_char(rng, ch):
    """Return a plausible mistyped neighbor of ``ch`` (same case)."""
    pool = _ADJACENT_KEYS.get(ch.lower())
    if not pool:
        return None
    wrong = rng.choice(pool)
    return wrong.upper() if ch.isupper() else wrong


def _typing_interval(rng, base_ms):
    """One keystroke interval in seconds, lognormal around ``base_ms``.

    Mean ≈ base (the -sigma²/2 term recentres the lognormal), median a
    little below it, with a right tail of thinking pauses and a floor so
    intervals never collapse to ~0 (F7/M1: the old uniform-from-zero draw
    averaged base/2, i.e. ~2x the target wpm).
    """
    sigma = 0.35
    factor = math.exp(rng.gauss(-(sigma ** 2) / 2.0, sigma))
    ms = base_ms * factor
    return max(0.03, min(ms, base_ms * 4.0)) / 1000.0


def _bezier_point(p0, p1, p2, p3, t):
    """Evaluate a cubic bezier curve at parameter ``t`` in ``[0, 1]``."""
    mt = 1.0 - t
    x = (mt ** 3 * p0[0] + 3 * mt ** 2 * t * p1[0]
         + 3 * mt * t ** 2 * p2[0] + t ** 3 * p3[0])
    y = (mt ** 3 * p0[1] + 3 * mt ** 2 * t * p1[1]
         + 3 * mt * t ** 2 * p2[1] + t ** 3 * p3[1])
    return x, y


def _ghost_cursor(page, start=None):
    """Build a python_ghost_cursor cursor (MIT) for the page.

    Returns None if the library is unavailable — callers fall back to
    the built-in bezier implementation.
    """
    try:
        from python_ghost_cursor.playwright_sync import create_cursor
    except Exception:
        return None
    try:
        if start is not None:
            return create_cursor(page, {"x": start[0], "y": start[1]})
        return create_cursor(page)
    except Exception:
        return None


def ghost_click(page, selector, seed=None):
    """Click via python_ghost_cursor (MIT, Xetera/ghost-cursor port).

    Bezier path + overshoot + settle, driven by the real OSS library
    instead of our hand-rolled curve. Falls back to :func:`human_click`
    if the library is missing or fails. Never raises; returns True when
    a click was actually dispatched, False when every path failed.
    """
    try:
        return _ghost_click_impl(page, selector, seed=seed)
    except Exception:
        try:
            return human_click(page, selector, seed=seed)
        except Exception:
            return False


def _target_point(page, selector, rng):
    """Scroll the element into view and pick a landing point inside it.

    Returns (locator, tx, ty) or (locator, None, None) when there is no
    usable in-viewport bounding box (caller falls back to locator.click).
    """
    locator = page.locator(selector)
    try:
        locator.scroll_into_view_if_needed(timeout=3000)
    except Exception:
        pass
    try:
        box = locator.bounding_box()
    except Exception:
        box = None
    if not box or not box.get("width") or not box.get("height"):
        return locator, None, None
    width, height = _viewport_size(page)
    cx = box["x"] + box["width"] / 2.0
    cy = box["y"] + box["height"] / 2.0
    if not (0 <= cx <= width and 0 <= cy <= height):
        # Still off-viewport after scrolling: a mouse click here would
        # land outside the window and silently do nothing.
        return locator, None, None
    margin_x = min(box["width"] * 0.15, 8.0)
    margin_y = min(box["height"] * 0.15, 8.0)
    if box["width"] <= 2 * margin_x or box["height"] <= 2 * margin_y:
        return locator, cx, cy
    tx = rng.uniform(box["x"] + margin_x, box["x"] + box["width"] - margin_x)
    ty = rng.uniform(box["y"] + margin_y, box["y"] + box["height"] - margin_y)
    return locator, tx, ty


def _point_hits_target(page, selector, tx, ty):
    """Best-effort check that (tx, ty) is over the target element.

    Returns True/False when the page can answer, None when it cannot
    (fake pages, evaluate unavailable) — unknown never blocks a click.
    """
    try:
        result = page.evaluate(
            """([sel, x, y]) => {
              const el = document.elementFromPoint(x, y);
              if (!el) return false;
              try {
                const target = document.querySelector(sel);
                if (!target) return null;
                return el === target || target.contains(el)
                       || el.contains(target);
              } catch (e) { return null; }
            }""", [selector, tx, ty])
    except Exception:
        return None
    return result if isinstance(result, bool) else None



_STATE_JS = """(sel) => {
  let el = null;
  try { el = document.querySelector(sel); } catch (e) { return null; }
  if (!el) return {exists: false};
  const r = el.getClientRects();
  const style = getComputedStyle(el);
  return {
    exists: true,
    visible: r.length > 0 && style.visibility !== 'hidden'
             && style.display !== 'none',
    disabled: Boolean(el.disabled)
              || el.getAttribute('aria-disabled') === 'true',
    readonly: Boolean(el.readOnly),
    tag: (el.tagName || '').toLowerCase(),
    type: (el.getAttribute('type') || '').toLowerCase(),
    value: (typeof el.value === 'string') ? el.value : null,
    text: el.isContentEditable ? (el.textContent || '') : null,
    content_editable: Boolean(el.isContentEditable),
    maxlength: (typeof el.maxLength === 'number' && el.maxLength >= 0)
               ? el.maxLength : null,
    pattern: el.getAttribute('pattern'),
    list: el.getAttribute('list'),
    autocomplete: el.getAttribute('autocomplete'),
    inputmode: el.getAttribute('inputmode'),
    masked: el.hasAttribute('data-mask') || el.hasAttribute('data-inputmask')
  };
}"""


def _element_state(page, selector):
    """Best-effort element state dict, or None when the page cannot say.

    Unknown (fake pages, non-CSS selectors Playwright resolves itself)
    never blocks an action; a *known* disabled/readonly/hidden element
    must not report a successful click/type (lane8 H5).
    """
    try:
        result = page.evaluate(_STATE_JS, selector)
    except Exception:
        result = None
    if isinstance(result, dict) and "exists" in result:
        return result
    # Locator fallback for selectors querySelector cannot parse.
    state = {}
    try:
        loc = page.locator(selector).first
    except Exception:
        return None
    for key, fn_name in (("visible", "is_visible"),
                         ("enabled", "is_enabled")):
        fn = getattr(loc, fn_name, None)
        if fn is None:
            continue
        try:
            state[key] = bool(fn())
        except Exception:
            pass
    if not state:
        return None
    if "enabled" in state:
        state["disabled"] = not state.pop("enabled")
    state["exists"] = True
    return state


def _clickable_state(page, selector, wait=False):
    """False only when the element is *known* unclickable (H5).

    With ``wait`` the element gets a bounded chance to appear/enable
    (slow render) before the verdict — a plain Playwright click would
    have waited too; reporting False instantly would regress that.
    """
    attempts = 30 if wait else 1
    for attempt in range(attempts):
        state = _element_state(page, selector)
        if state is None:
            return True
        if state.get("exists") is not False \
                and not state.get("disabled") \
                and state.get("visible") is not False:
            return True
        if attempt + 1 < attempts:
            time.sleep(0.1)
    return False


def _read_value(page, selector, state=None):
    """Current field value/text, or None when it cannot be read back."""
    if state is not None:
        if state.get("value") is not None:
            return state["value"]
        if state.get("text") is not None:
            return state["text"]
    try:
        return page.locator(selector).first.input_value(timeout=2000)
    except Exception:
        return None


def _plain_click(page, selector, rng):
    """Fallback: delayed plain locator click. Never raises."""
    if not _clickable_state(page, selector):
        return False
    _sleep(rng, 0.05, 0.30)
    try:
        page.locator(selector).click(timeout=5000)
        return True
    except Exception:
        return False


def _ghost_click_impl(page, selector, seed=None):
    rng = new_rng(seed)
    if not _clickable_state(page, selector, wait=True):
        return False
    cursor = _ghost_cursor(page, start=_recall_mouse(page))
    if cursor is None:
        return human_click(page, selector, seed=seed)
    try:
        _locator, tx, ty = _target_point(page, selector, rng)
        if tx is None:
            return human_click(page, selector, seed=seed)
        if _point_hits_target(page, selector, tx, ty) is False:
            return _plain_click(page, selector, rng)
        if not _clickable_state(page, selector):
            return False
        cursor.click({"x": tx, "y": ty})
    except Exception:
        return human_click(page, selector, seed=seed)
    _remember_mouse(page, (tx, ty))
    return True


# --------------------------------------------------------------------------
# typing
# --------------------------------------------------------------------------

def human_type(page, selector, text, wpm=(40, 80), seed=None, typos=True):
    """Click a field and type ``text`` like a person.

    Per-keystroke delay: a target words-per-minute is sampled from
    ``wpm`` for the whole string, converted to ms/char
    (``12000 / wpm``), then each interval is drawn lognormally around
    it (mean ≈ target, right-skewed) — cadence is uneven, not
    metronomic and not 2x too fast. Word boundaries get an extra
    thinking pause. About 2% of characters are mistyped as an adjacent
    key, followed by a pause, a Backspace, and the correct character —
    except in password fields (detected via the element's ``type`` or a
    password-ish selector) or when ``typos=False``, where credentials
    are typed exactly.

    Never raises; returns True when every character was typed,
    False on the first failure.
    """
    try:
        return _human_type_impl(page, selector, text, wpm, seed, typos)
    except Exception:
        return False


def _is_password_field(page, selector):
    sel = str(selector).lower()
    if "password" in sel or "passwd" in sel or 'type="password"' in sel \
            or "type='password'" in sel:
        return True
    try:
        return (page.locator(selector).get_attribute("type") or "") \
            .lower() == "password"
    except Exception:
        return False


def _typos_allowed(page, selector, state, typos):
    """Typos only where a wrong char is harmless (lane8 L2): never in
    password/search/masked/pattern/autocomplete/structured fields,
    where wrong-char+backspace fires suggestion fetches or corrupts
    masked input."""
    if not typos or _is_password_field(page, selector):
        return False
    if state:
        if state.get("masked") or state.get("pattern") or state.get("list"):
            return False
        if state.get("type") in ("search", "tel", "number", "date",
                                 "time", "month", "week", "url",
                                 "email", "password"):
            return False
        ac = str(state.get("autocomplete") or "").lower()
        if ac and ac not in ("off", "on"):
            return False
        if state.get("maxlength") is not None and state["maxlength"] <= 8:
            return False
    return True


def _human_type_impl(page, selector, text, wpm, seed, typos):
    rng = new_rng(seed)
    text = "" if text is None else str(text)

    # Honest gates (lane8 H5): readonly/disabled/hidden fields and
    # text that cannot fit maxlength fail BEFORE typing a truncated
    # or swallowed value and reporting success.
    state = _element_state(page, selector)
    if state is not None:
        if state.get("exists") is False or state.get("disabled") \
                or state.get("readonly") \
                or state.get("visible") is False:
            # Bounded chance to appear/enable, then re-check once.
            if not _clickable_state(page, selector, wait=True):
                return False
            state = _element_state(page, selector)
            if state is not None and (state.get("readonly")
                                      or state.get("disabled")):
                return False
        if state is not None and state.get("maxlength") is not None \
                and len(text) > state["maxlength"]:
            return False

    # Focus like a person (curved mouse path), plain click as fallback.
    if not human_click(page, selector, seed=seed):
        try:
            page.locator(selector).click(timeout=5000)
        except Exception:
            return False
    _sleep(rng, 0.08, 0.35)

    # Exact-value semantics (drive layer verifies value == text):
    # a prefilled field is cleared first, never silently appended to.
    initial = _read_value(page, selector, state)
    if initial:
        try:
            page.keyboard.press("Control+A")
            page.keyboard.press("Backspace")
        except Exception:
            return False
        _sleep(rng, 0.05, 0.20)
        cleared = _read_value(page, selector)
        if cleared:
            return False

    if not text:
        final = _read_value(page, selector)
        return final is None or final == ""

    allow_typos = _typos_allowed(page, selector, state, typos)
    # Per-session typo rate around the 2% mean (lane8 L2: a fixed rate
    # across every field/session is itself a signature).
    typo_rate = _TYPO_PROBABILITY * rng.uniform(0.25, 1.75)
    target_wpm = rng.uniform(float(wpm[0]), float(wpm[1]))
    base_ms = 12000.0 / max(target_wpm, 1.0)

    for ch in text:
        time.sleep(_typing_interval(rng, base_ms))
        if ch == " " and rng.random() < 0.25:
            _sleep(rng, 0.25, 1.1)
        if allow_typos:
            wrong = _typo_char(rng, ch)
            if wrong is not None and rng.random() < typo_rate:
                try:
                    page.keyboard.type(wrong)
                except Exception:
                    return False
                _sleep(rng, 0.12, 0.40)
                try:
                    page.keyboard.press("Backspace")
                except Exception:
                    return False
                _sleep(rng, 0.05, 0.20)
        try:
            page.keyboard.type(ch)
        except Exception:
            return False

    # Readback (H5): truncated/swallowed typing is a failure, not True.
    # Unknown readback (fake page / value-less element) does not block.
    final = _read_value(page, selector)
    if final is not None and final != text:
        return False
    return True


# --------------------------------------------------------------------------
# clicking
# --------------------------------------------------------------------------

def human_click(page, selector, seed=None):
    """Move the mouse to a random point in the element and click it.

    The element is scrolled into view first; the cursor travels along a
    cubic bezier curve with eased (accelerate-then-decelerate) steps,
    overshoots the target by a few pixels, corrects back onto it, then
    presses with a short random hold. If the element has no usable
    in-viewport box, or the landing point is covered by another element,
    falls back to a plain ``locator.click()`` after a random delay.

    Never raises; returns True only when a click was dispatched.
    """
    try:
        return _human_click_impl(page, selector, seed)
    except Exception:
        return False


def _human_click_impl(page, selector, seed):
    rng = new_rng(seed)
    if not _clickable_state(page, selector, wait=True):
        return False
    _locator, tx, ty = _target_point(page, selector, rng)
    if tx is None:
        return _plain_click(page, selector, rng)
    if _point_hits_target(page, selector, tx, ty) is False:
        return _plain_click(page, selector, rng)

    width, height = _viewport_size(page)
    start = _recall_mouse(page)
    if start is None:
        start = (rng.uniform(0, width), rng.uniform(0, height))

    bend = rng.uniform(-120, 120)
    p1 = (start[0] + (tx - start[0]) * rng.uniform(0.2, 0.45) + bend,
          start[1] + (ty - start[1]) * rng.uniform(0.2, 0.45) - bend)
    p2 = (start[0] + (tx - start[0]) * rng.uniform(0.55, 0.85) - bend,
          start[1] + (ty - start[1]) * rng.uniform(0.55, 0.85) + bend)

    # Steps scale with distance and vary per click (lane8 L2: fixed
    # 12-24 smoothstep steps + overshoot on EVERY click is learnable).
    dist = math.hypot(tx - start[0], ty - start[1])
    steps = max(6, min(34, int(dist / rng.uniform(28, 60)) + rng.randint(4, 10)))
    try:
        for i in range(1, steps + 1):
            t = i / steps
            eased = t * t * (3 - 2 * t)
            x, y = _bezier_point(start, p1, p2, (tx, ty), eased)
            if i < steps:  # hand tremor, never on the landing point
                x += rng.gauss(0, 0.7)
                y += rng.gauss(0, 0.7)
            page.mouse.move(x, y)
            time.sleep(rng.uniform(0.003, 0.016))
            if rng.random() < 0.06:  # occasional mid-path hesitation
                _sleep(rng, 0.05, 0.28)

        # Overshoot-and-correct on roughly half of clicks, not all.
        if rng.random() < 0.55:
            angle = rng.uniform(0, 2 * math.pi)
            over = rng.uniform(3, 16)
            ox, oy = tx + math.cos(angle) * over, ty + math.sin(angle) * over
            ox = min(max(ox, 0), width)
            oy = min(max(oy, 0), height)
            n_over = rng.randint(2, 4)
            for i in range(1, n_over + 1):
                page.mouse.move(tx + (ox - tx) * i / n_over,
                                ty + (oy - ty) * i / n_over)
                _sleep(rng, 0.006, 0.030)
            for i in range(1, n_over + 1):
                page.mouse.move(ox + (tx - ox) * i / n_over,
                                oy + (ty - oy) * i / n_over)
                _sleep(rng, 0.006, 0.030)

        # Re-verify immediately before mouse-down (H5): an overlay or
        # a disable that landed during the mouse path must not turn
        # into a click on the wrong element reported as success.
        if _point_hits_target(page, selector, tx, ty) is False:
            return _plain_click(page, selector, rng)
        if not _clickable_state(page, selector):
            return False
        page.mouse.down()
        _sleep(rng, 0.04, 0.12)
        page.mouse.up()
    except Exception:
        return _plain_click(page, selector, rng)

    _remember_mouse(page, (tx, ty))
    return True


# --------------------------------------------------------------------------
# scrolling
# --------------------------------------------------------------------------

_SCROLL_JS = """() => {
  const doc = document.documentElement;
  const maxY = Math.max(0, doc.scrollHeight - window.innerHeight);
  let innerTop = 0, innerMax = 0;
  let el = document.elementFromPoint(window.innerWidth / 2,
                                     window.innerHeight / 2);
  while (el && el !== doc && el !== document.body) {
    if (el.scrollHeight > el.clientHeight + 1) {
      innerTop = el.scrollTop;
      innerMax = el.scrollHeight - el.clientHeight;
      break;
    }
    el = el.parentElement;
  }
  return {y: window.scrollY, max_y: maxY,
          inner_top: innerTop, inner_max: innerMax};
}"""


def _scroll_metrics(page):
    """Scroll position dict, or None when the page cannot answer."""
    try:
        result = page.evaluate(_SCROLL_JS)
    except Exception:
        return None
    if isinstance(result, dict) and "y" in result and "max_y" in result:
        return result
    return None


def human_scroll(page, distance=None, seed=None):
    """Scroll vertically in uneven chunks with random pauses between them.

    ``distance`` in pixels (negative scrolls up); when ``None`` a random
    300–900 px with random sign is used. The mouse is moved to the
    viewport centre first (wheel over a sticky header / at 0,0 often
    scrolls nothing), and success requires an actual scroll-position
    change in the requested direction when the page can report one —
    a short page or already-at-the-limit page is an honest False
    (lane8 M3), not a dispatched-wheel True. Never raises.
    """
    try:
        if page is None:
            return False
        rng = new_rng(seed)
        if distance is None:
            distance = rng.choice((-1, 1)) * rng.uniform(300, 900)
        distance = float(distance)
        if distance == 0:
            return False
        before = _scroll_metrics(page)
        if before is not None:
            room_down = (before["max_y"] - before["y"]) \
                + (before.get("inner_max", 0) - before.get("inner_top", 0))
            room_up = before["y"] + before.get("inner_top", 0)
            if distance > 0 and room_down <= 0:
                return False
            if distance < 0 and room_up <= 0:
                return False
        width, height = _viewport_size(page)
        try:
            page.mouse.move(width / 2 + rng.uniform(-60, 60),
                            height / 2 + rng.uniform(-60, 60))
        except Exception:
            pass  # wheel may still work (fake pages); verified below
        chunks = rng.randint(2, 5)
        remaining = float(distance)
        for i in range(chunks):
            if i == chunks - 1:
                delta = int(round(remaining))
            else:
                delta = int(round(remaining * rng.uniform(0.15, 0.55)))
            remaining -= delta
            page.mouse.wheel(0, delta)
            if i < chunks - 1:
                _sleep(rng, 0.06, 0.30)
        _sleep(rng, 0.08, 0.30)
        after = _scroll_metrics(page)
        if before is not None and after is not None:
            moved = (after["y"] - before["y"]) + (
                after.get("inner_top", 0) - before.get("inner_top", 0))
            if distance > 0 and moved <= 0:
                return False
            if distance < 0 and moved >= 0:
                return False
        return True
    except Exception:
        return False
