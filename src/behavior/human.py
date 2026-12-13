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
every public function returns ``True`` only when the action was actually
dispatched and ``False`` on any failure, so callers can fall back to a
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


def _plain_click(page, selector, rng):
    """Fallback: delayed plain locator click. Never raises."""
    _sleep(rng, 0.05, 0.30)
    try:
        page.locator(selector).click()
        return True
    except Exception:
        return False


def _ghost_click_impl(page, selector, seed=None):
    rng = new_rng(seed)
    cursor = _ghost_cursor(page, start=_recall_mouse(page))
    if cursor is None:
        return human_click(page, selector, seed=seed)
    try:
        _locator, tx, ty = _target_point(page, selector, rng)
        if tx is None:
            return human_click(page, selector, seed=seed)
        if _point_hits_target(page, selector, tx, ty) is False:
            return _plain_click(page, selector, rng)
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


def _human_type_impl(page, selector, text, wpm, seed, typos):
    rng = new_rng(seed)
    text = "" if text is None else str(text)

    # Focus like a person (curved mouse path), plain click as fallback.
    if not human_click(page, selector, seed=seed):
        try:
            page.locator(selector).click()
        except Exception:
            return False
    _sleep(rng, 0.08, 0.35)

    if not text:
        return True

    allow_typos = bool(typos) and not _is_password_field(page, selector)
    target_wpm = rng.uniform(float(wpm[0]), float(wpm[1]))
    base_ms = 12000.0 / max(target_wpm, 1.0)

    for ch in text:
        time.sleep(_typing_interval(rng, base_ms))
        if ch == " " and rng.random() < 0.25:
            _sleep(rng, 0.25, 1.1)
        if allow_typos:
            wrong = _typo_char(rng, ch)
            if wrong is not None and rng.random() < _TYPO_PROBABILITY:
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
    _locator, tx, ty = _target_point(page, selector, rng)
    if tx is None:
        return _plain_click(page, selector, rng)
    if _point_hits_target(page, selector, tx, ty) is False:
        return _plain_click(page, selector, rng)

    width, height = _viewport_size(page)
    start = _recall_mouse(page)
    if start is None:
        start = (rng.uniform(0, width), rng.uniform(0, height))

    mx, my = (start[0] + tx) / 2.0, (start[1] + ty) / 2.0
    bend = rng.uniform(-120, 120)
    p1 = (start[0] + (tx - start[0]) * 0.3 + bend,
          start[1] + (ty - start[1]) * 0.3 - bend)
    p2 = (start[0] + (tx - start[0]) * 0.7 - bend,
          start[1] + (ty - start[1]) * 0.7 + bend)
    _ = (mx, my)

    steps = rng.randint(12, 24)
    try:
        for i in range(1, steps + 1):
            # Smoothstep easing: slow start, fast middle, slow arrival.
            t = i / steps
            eased = t * t * (3 - 2 * t)
            x, y = _bezier_point(start, p1, p2, (tx, ty), eased)
            page.mouse.move(x, y)
            # Later (slower) steps also pause a little longer.
            time.sleep(rng.uniform(0.004, 0.010) + 0.010 * t)

        # Overshoot: actually travel past the target, then correct back.
        angle = rng.uniform(0, 2 * math.pi)
        over = rng.uniform(4, 14)
        ox, oy = tx + math.cos(angle) * over, ty + math.sin(angle) * over
        ox = min(max(ox, 0), width)
        oy = min(max(oy, 0), height)
        for i in range(1, 4):
            x = tx + (ox - tx) * i / 3
            y = ty + (oy - ty) * i / 3
            page.mouse.move(x, y)
            _sleep(rng, 0.008, 0.025)
        for i in range(1, 4):
            x = ox + (tx - ox) * i / 3
            y = oy + (ty - oy) * i / 3
            page.mouse.move(x, y)
            _sleep(rng, 0.008, 0.025)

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

def human_scroll(page, distance=None, seed=None):
    """Scroll vertically in uneven chunks with random pauses between them.

    ``distance`` in pixels (negative scrolls up); when ``None`` a random
    300–900 px with random sign is used. Scrolls 2–5 chunks via
    ``mouse.wheel`` with variable per-chunk speed and short pauses while
    the "user" reads, ending with a micro pause.

    Never raises; returns True when wheel events dispatched.
    """
    try:
        rng = new_rng(seed)
        if distance is None:
            distance = rng.choice((-1, 1)) * rng.uniform(300, 900)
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
        return True
    except Exception:
        return False
