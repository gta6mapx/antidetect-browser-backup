"""Sync warm-up scenario executor (Phase 6).

Scenario machinery adapted from nazak-browser-studio ``nazak/core/warmup_engine.py``
(MIT; see ``vendor/nazak-warmup/ATTRIBUTION.md``) for our stack:

* The dataclasses ``ScenarioStep`` / ``WarmupScenario`` (incl. their JSON
  round-trip shape) are kept wire-compatible with upstream, so a JSON
  scenario file accepted by upstream ``--scenario-file`` loads here too.
* Page acquisition changed: upstream attaches over CDP to Chromium
  (``chromium.connect_over_cdp``). We take an **already-open sync
  Playwright page** from ``src.browser.launcher.launch_profile`` — no CDP,
  no ``browser_launcher`` coupling.
* Sync (not asyncio): our Camoufox launcher is sync; the executor uses the
  same sync Playwright page.
* Scroll steps delegate to ``src.behavior.human.human_scroll`` instead of
  duplicating the scroll logic.
* Navigation targets are sanitized (http/https/about only); ``google_search``
  builds its URL from a ``search_url_template`` param (default Google) so
  tests can re-point it at a local server.

Step actions: ``open_url``, ``google_search``, ``human_scroll``, ``dwell``,
``watch_youtube``, ``accept_cookie_dialog``. Unknown actions return False.
"""

import src._vendor  # noqa: F401  (must be first: enables vendored imports)

import logging
import random
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import quote_plus, urlparse

from src.behavior.human import human_scroll, new_rng

logger = logging.getLogger(__name__)

# Consent probe (lane8 M1): READ-ONLY. Returns where a consent button
# is; the executor clicks it with the real mouse (trusted events) and
# re-probes to verify the dialog actually went away. Text-label matches
# only count inside a visible consent container — a bare "Accept"
# button on a page with no cookie dialog is not consent. Known
# consent-vendor selectors are specific enough to stand alone.
COOKIE_CONSENT_JS = """
() => {
  const visible = (el) => {
    if (!el || el.disabled) return false;
    const r = el.getBoundingClientRect();
    if (!r.width || !r.height) return false;
    const st = getComputedStyle(el);
    return st.visibility !== 'hidden' && st.display !== 'none'
           && st.opacity !== '0';
  };
  const containers = Array.from(document.querySelectorAll(
    '[id*="cookie" i], [class*="cookie" i], [id*="consent" i],'
    + ' [class*="consent" i], [id*="gdpr" i], [class*="gdpr" i],'
    + ' [role="dialog"], [role="alertdialog"]'))
    .filter(c => visible(c) && /cookie|consent|privacy|gdpr/i
                 .test(c.textContent || ''));
  const inConsent = (el) => containers.some(c => c.contains(el));
  const known = [
    '#onetrust-accept-btn-handler', '#sp-cc-accept', 'button#L2AGLb',
    'button[jsname="b3VHJd"]', '[data-testid="cookie-accept"]',
    '[data-cy="cookieAccept"]'
  ];
  const words = ['accept all', 'accept cookies', 'accept', 'i agree',
                 'agree to cookies', 'allow all', 'allow cookies',
                 'got it', 'allow'];
  const labelled = [
    'button[aria-label="Accept" i]', 'button[aria-label="Accept all" i]',
    'button[aria-label="Accept cookies" i]',
    'button[aria-label="I agree" i]'
  ];
  const centre = (el, how) => {
    const r = el.getBoundingClientRect();
    return {state: 'button', x: r.x + r.width / 2,
            y: r.y + r.height / 2, how: how,
            dialog_present: containers.length > 0};
  };
  for (const sel of known) {
    const el = document.querySelector(sel);
    if (visible(el)) return centre(el, sel);
  }
  for (const sel of labelled) {
    for (const el of document.querySelectorAll(sel)) {
      if (visible(el) && inConsent(el)) return centre(el, sel);
    }
  }
  const candidates = document.querySelectorAll(
    'button, a[role="button"], div[role="button"], input[type="submit"]');
  for (const b of Array.from(candidates)) {
    const t = ((b.textContent || b.value || '')).trim().toLowerCase();
    if (t && words.includes(t) && visible(b) && inConsent(b)) {
      return centre(b, 'text:' + t);
    }
  }
  if (containers.length) return {state: 'dialog', dialog_present: true};
  return {state: 'none', dialog_present: false};
}
"""

# Video probe/play helpers for watch_youtube (F7/H5: the step must find
# and actually play a <video>, or fail — sleeping on a SERP is not watching).
VIDEO_PLAY_JS = """
async () => {
  const v = document.querySelector('video');
  if (!v) return {ok: false, reason: 'no-video'};
  try { await v.play(); } catch (e) {
    try { v.muted = true; await v.play(); } catch (e2) { /* checked below */ }
  }
  if (!v.paused && v.muted) { try { v.muted = false; } catch (e) {} }
  return {ok: !v.paused, paused: v.paused, ended: v.ended,
          readyState: v.readyState, currentTime: v.currentTime,
          duration: (isFinite(v.duration) ? v.duration : null)};
}
"""
VIDEO_STATE_JS = """
() => {
  const v = document.querySelector('video');
  if (!v) return {ok: false, reason: 'no-video'};
  return {ok: !v.paused || v.ended, paused: v.paused, ended: v.ended,
          readyState: v.readyState, currentTime: v.currentTime,
          duration: (isFinite(v.duration) ? v.duration : null)};
}
"""
VIDEO_LINK_CLICK_JS = """
() => {
  const a = document.querySelector('a[href*="/watch?v="], a[href*="/shorts/"]');
  if (!a) return '';
  a.click();
  return a.href || 'clicked';
}
"""

_DEFAULT_SEARCH_URL_TEMPLATE = "https://www.google.com/search?q={q}&hl=en"

_ALLOWED_SCHEMES = {"http", "https"}

_MAX_STEP_SECONDS = 600.0

KNOWN_ACTIONS = frozenset({
    "open_url", "google_search", "human_scroll", "dwell",
    "watch_youtube", "accept_cookie_dialog",
})


def _clamped_seconds(value: Any, default: float, *, lo: float = 0.5, hi: float = _MAX_STEP_SECONDS) -> float:
    """Clamp a step duration from JSON/API params to sane finite bounds.

    Audit-hardened (upstream R3): ``min_sec``/``duration_sec`` arrived
    unvalidated, and a scenario with ``min_sec=1e12`` held its slot forever.
    NaN/inf/non-numeric values fall back to ``default``.
    """
    try:
        num = float(value)
    except (TypeError, ValueError):
        num = float(default)
    if num != num or num in (float("inf"), float("-inf")):  # NaN/inf
        num = float(default)
    return max(lo, min(hi, num))


def sanitize_url(url: str) -> str:
    """Allow only http(s) and about:blank navigation targets.

    Raises:
        ValueError: If the URL uses any other scheme (e.g. file:,
            javascript:, data:) — these are never valid warm-up targets.
    """
    if str(url).strip().lower() == "about:blank":
        return "about:blank"
    scheme = urlparse(str(url)).scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise ValueError(f"refused navigation target with scheme {scheme!r}: {url!r}")
    return str(url)


@dataclass
class ScenarioStep:
    """One warm-up action with parameters. JSON shape is upstream-compatible."""

    action: str  # "open_url", "google_search", "human_scroll", "dwell", "watch_youtube", "accept_cookie_dialog"
    params: dict = field(default_factory=dict)
    description: str = ""

    def to_dict(self) -> dict:
        """Serialize to the upstream JSON shape."""
        return {"action": self.action, "params": self.params, "description": self.description}

    @classmethod
    def from_dict(cls, data: dict) -> "ScenarioStep":
        """Deserialize from the upstream JSON shape.

        F7/L4: a missing/unknown action or non-dict params is rejected
        instead of silently navigating to Google.
        """
        if not isinstance(data, dict):
            raise ValueError("scenario step must be an object")
        action = data.get("action")
        if action not in KNOWN_ACTIONS:
            raise ValueError(
                "scenario step has missing/unknown action %r (known: %s)"
                % (action, sorted(KNOWN_ACTIONS)))
        params = data.get("params", {})
        if not isinstance(params, dict):
            raise ValueError("scenario step params must be an object")
        return cls(action=action, params=params,
                   description=data.get("description", ""))


@dataclass
class WarmupScenario:
    """An ordered list of steps. JSON shape is upstream-compatible."""

    id: str = field(default_factory=lambda: f"scen_{uuid.uuid4().hex[:8]}")
    name: str = "Custom Scenario"
    description: str = ""
    niche: str = "ecommerce"
    steps: list = field(default_factory=list)

    def to_dict(self) -> dict:
        """Serialize to the upstream JSON shape."""
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "niche": self.niche,
            "steps": [s.to_dict() for s in self.steps],
            "total_steps": len(self.steps),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "WarmupScenario":
        """Deserialize from the upstream JSON shape."""
        steps_raw = data.get("steps", [])
        steps = [ScenarioStep.from_dict(s) if isinstance(s, dict) else s for s in steps_raw]
        return cls(
            id=data.get("id", f"scen_{uuid.uuid4().hex[:8]}"),
            name=data.get("name", "Custom Scenario"),
            description=data.get("description", ""),
            niche=data.get("niche", "ecommerce"),
            steps=steps,
        )


class ScenarioExecutor:
    """Executes warm-up scenarios on an already-open Playwright page.

    Unlike upstream, this executor launches nothing and attaches to nothing:
    the caller (``src.warmup.runner.WarmupRunner``) opens the page via
    ``launch_profile`` and hands it in.
    """

    def __init__(self, seed: int | None = None):
        """Create an executor.

        Args:
            seed: Optional seed for reproducible step timing in tests.
        """
        self._rng = random.Random(seed)

    # ------------------------------------------------------------ public API
    def execute_step(self, page: Any, step: ScenarioStep) -> bool:
        """Execute a single scenario step on ``page``.

        Args:
            page: Sync Playwright ``Page`` (or a test double with the same
                surface used by the step).
            step: The step to execute.

        Returns:
            True on success, False on failure (including unknown actions).
        """
        if not isinstance(getattr(step, "params", None), dict):
            logger.warning("warmup: step params must be an object, got %r",
                           type(getattr(step, "params", None)).__name__)
            return False
        if step.action in ("open_url", "google_search"):
            return self._navigate_step(page, step)
        if step.action == "human_scroll":
            return self._scroll_step(page, step)
        if step.action == "dwell":
            return self._dwell_step(page, step)
        if step.action == "watch_youtube":
            return self._watch_step(page, step)
        if step.action == "accept_cookie_dialog":
            return self._cookie_step(page)
        logger.warning("warmup: unknown action %r", step.action)
        return False

    def execute(
        self,
        page: Any,
        scenario: WarmupScenario,
        progress_callback: Callable[[int, int, str], None] | None = None,
    ) -> dict:
        """Run every step of ``scenario`` on ``page`` sequentially.

        Args:
            page: Sync Playwright ``Page``.
            scenario: Scenario to execute.
            progress_callback: Optional ``(idx, total, label)`` reporter.

        Returns:
            Dict with ``scenario_id``, ``scenario_name``, ``total_steps``,
            ``completed_steps``, ``results`` (per-step dicts) and ``success``.
            Never raises for step failures — they are recorded.
        """
        results: list[dict] = []
        for idx, step in enumerate(scenario.steps, start=1):
            if progress_callback is not None:
                try:
                    progress_callback(idx, len(scenario.steps),
                                  getattr(step, "description", "")
                                  or getattr(step, "action", "?"))
                except Exception:
                    pass
            try:
                ok = self.execute_step(page, step)
            except Exception as exc:  # malformed step shape etc.
                logger.warning("warmup step %d crashed: %s", idx, exc)
                ok = False
            results.append({"step": idx,
                            "action": getattr(step, "action", "?"),
                            "success": ok})
            if idx < len(scenario.steps):
                # Randomized inter-step pause (was a fixed 0.5s after
                # every step including the last — a timing tell).
                time.sleep(self._rng.uniform(0.2, 0.9))
        completed = sum(1 for r in results if r["success"])
        return {
            "scenario_id": scenario.id,
            "scenario_name": scenario.name,
            "total_steps": len(scenario.steps),
            # completed = steps that actually succeeded (F7/H5: this
            # used to equal the total even when steps failed).
            "completed_steps": completed,
            "executed_steps": len(results),
            "results": results,
            # An empty scenario did nothing: not a success.
            "success": bool(results) and completed == len(results),
        }

    # ------------------------------------------------------------ step logic
    def _navigate_step(self, page: Any, step: ScenarioStep) -> bool:
        if page is None:
            return False
        if step.action == "open_url":
            url = step.params.get("url")
            if not url:
                logger.warning("warmup: open_url step has no url")
                return False
            # Lane B: one blocked/down site (Amazon 503/captcha,
            # CoinMarketCap 403) used to fail this step AND the
            # dependent scroll/dwell/cookie steps after it — the
            # 2/7 partial. Alternate real sites from the variant
            # pool keep the browsing going; only tried on failure.
            return self._navigate_with_fallbacks(
                page, url, step.params.get("fallback_urls"))
        else:  # google_search — URL template is configurable for tests
            query = step.params.get("query")
            if not query:
                logger.warning("warmup: google_search step has no query")
                return False
            template = str(step.params.get(
                "search_url_template", _DEFAULT_SEARCH_URL_TEMPLATE))
            if "{q}" not in template:
                logger.warning(
                    "warmup: search_url_template %r has no {q} placeholder; "
                    "the query would be silently discarded", template)
                return False
            url = template.replace("{q}", quote_plus(str(query)))
            # Default Google template: type the query like a person
            # (lane8 L4: URL-direct search with hl=en on every profile
            # is a farm signature). Any failure falls back to the
            # direct URL, reported by the navigation result itself.
            if template == _DEFAULT_SEARCH_URL_TEMPLATE \
                    and self._typed_google_search(page, str(query)):
                return True
        return self._navigate(page, url)

    def _typed_google_search(self, page, query) -> bool:
        try:
            if not self._navigate(page, "https://www.google.com/"):
                return False
            # Lane B: EU exit IPs get Google's consent dialog over
            # the search box; the probe already knows Google's accept
            # selector but nothing invoked it here, so the typed
            # search always timed out into a consent-page fallback.
            # Best-effort: no dialog is the common case, and an
            # unmatched dialog still falls through to the URL search.
            self._cookie_step(page)
            box = page.locator(
                'textarea[name="q"], input[name="q"]').first
            box.click(timeout=5000)
            from src.behavior.human import human_type
            # human_type needs a selector; the box is focused, type
            # via keyboard with human cadence through the primitive
            # on the same selector when possible.
            if not human_type(page, 'textarea[name="q"], input[name="q"]',
                              query):
                box.fill(query, timeout=5000)
            page.keyboard.press("Enter")
            page.wait_for_load_state("domcontentloaded", timeout=15000)
            return "/search" in str(getattr(page, "url", ""))
        except Exception as exc:
            logger.debug("warmup typed search fell back to URL: %s", exc)
            return False

    def _navigate_with_fallbacks(self, page: Any, url: str,
                                 fallback_urls: Any) -> bool:
        """Navigate to ``url``; on failure try each fallback site once.

        Fallbacks come from the scenario/variant pool (same niche,
        different site). Unsafe schemes are refused by ``_navigate``
        itself, duplicates of the primary are skipped, and a
        non-list param is ignored rather than crashing the step.
        """
        if self._navigate(page, url):
            return True
        if not isinstance(fallback_urls, (list, tuple)):
            return False
        # Bounded: at most two fallback sites, single attempt each
        # (they are the retry) — a dead proxy must not turn one
        # step into 8 x 45s of timeouts.
        tried = 0
        for fallback in fallback_urls:
            if tried >= 2:
                break
            if not fallback or str(fallback) == str(url):
                continue
            tried += 1
            logger.info("warmup: %s failed, trying fallback %s",
                        url, fallback)
            if self._navigate(page, str(fallback), retry=False):
                return True
        return False

    @staticmethod
    def _page_loaded_at(page: Any, url: str) -> bool:
        """True when ``page`` already shows a loaded document at ``url``.

        Lane B: a heavy site through a slow proxy can exceed the 45s
        ``domcontentloaded`` budget while the document is in fact
        rendered and browsable — goto raises, the step failed, and
        the dependent scroll/dwell steps cascaded. Host must match
        (www-insensitive, so site redirects count) and, for
        non-root targets, the path must match too, so a still-open
        previous page on the same host is not mistaken for success.
        """
        try:
            current = str(getattr(page, "url", "") or "")
            target = urlparse(url)
            landed = urlparse(current)
            host = lambda h: (h or "").lower().removeprefix("www.")  # noqa: E731
            if not landed.netloc or host(landed.netloc) != host(target.netloc):
                return False
            if target.path not in ("", "/") \
                    and landed.path.rstrip("/") != target.path.rstrip("/"):
                return False
            state = page.evaluate("() => document.readyState")
            return state in ("interactive", "complete")
        except Exception:
            return False

    def _navigate(self, page: Any, url: str, retry: bool = True) -> bool:
        try:
            safe_url = sanitize_url(url)
        except ValueError as exc:
            logger.warning("warmup: refused navigation target: %s", exc)
            return False
        # Lane B: one transient failure (proxy reset, TLS hiccup,
        # 429/503) used to fail the step and cascade into every
        # dependent step. Retry exactly once after a human pause;
        # permanent answers (404/403) are not retried, and a goto
        # that timed out on an already-loaded page is a success,
        # not a reload.
        for attempt in (1, 2) if retry else (1,):
            try:
                response = page.goto(safe_url,
                                     wait_until="domcontentloaded",
                                     timeout=45000)
                status = getattr(response, "status", None)
                if isinstance(status, int) and status >= 400:
                    logger.warning(
                        "warmup navigation to %s returned HTTP %s",
                        url, status)
                    if status in (429, 503) and retry and attempt == 1:
                        time.sleep(self._rng.uniform(1.5, 3.5))
                        continue
                    return False
                time.sleep(self._rng.uniform(0.6, 1.6))  # settle
                return True
            except Exception as exc:
                if self._page_loaded_at(page, safe_url):
                    logger.info(
                        "warmup navigation to %s timed out but the "
                        "page is loaded; continuing", url)
                    time.sleep(self._rng.uniform(0.6, 1.6))
                    return True
                logger.warning("warmup navigation failed for %s "
                               "(attempt %d): %s", url, attempt, exc)
                if retry and attempt == 1:
                    time.sleep(self._rng.uniform(1.0, 2.5))
        return False

    def _scroll_step(self, page: Any, step: ScenarioStep) -> bool:
        if page is None:
            return False
        duration = _clamped_seconds(step.params.get("duration_sec", 3), 3.0)
        direction = str(step.params.get("direction", "down")).lower()
        sign = -1 if direction == "up" else 1
        seed = self._rng.randrange(1 << 31)
        deadline = time.monotonic() + max(0.5, duration)
        moved_any = False
        try:
            # human_scroll verifies an actual scroll delta (lane8 M3):
            # a short/non-scrollable page fails honestly. Reaching the
            # bottom mid-step after real movement is still a browsed
            # page, so later no-move calls do not fail the step.
            while time.monotonic() < deadline:
                distance = sign * self._rng.uniform(160, 480)
                if human_scroll(page, distance=distance, seed=seed):
                    moved_any = True
                elif not moved_any:
                    logger.warning(
                        "warmup scroll: page did not scroll "
                        "(short page or wheel dead)")
                    return False
                else:
                    break
                seed = self._rng.randrange(1 << 31)
                if self._rng.random() < 0.15:
                    time.sleep(self._rng.uniform(0.4, 1.1))
            return moved_any
        except Exception as exc:
            logger.warning("warmup scroll failed: %s", exc)
            return False

    def _dwell_step(self, page: Any, step: ScenarioStep) -> bool:
        # Lane8 M3: dwell on no page / a dead or blank page is not
        # browsing and must not rack up a successful step.
        if page is None:
            return False
        try:
            if page.is_closed():
                return False
        except Exception:
            pass
        url = getattr(page, "url", None)
        if isinstance(url, str) and url.strip().lower() in (
                "", "about:blank"):
            logger.warning("warmup dwell: page is blank (%r)", url)
            return False
        min_s = _clamped_seconds(step.params.get("min_sec", 2), 2.0)
        max_s = _clamped_seconds(step.params.get("max_sec", 5), 5.0)
        if max_s < min_s:
            min_s, max_s = max_s, min_s
        time.sleep(self._rng.uniform(min_s, max_s))
        return True

    def _watch_step(self, page: Any, step: ScenarioStep) -> bool:
        """Actually play a <video> for ~watch_seconds, or fail honestly.

        F7/H5: this used to sleep and report success even with no page,
        no URL and no video (the built-in scenario "watched" a Google
        SERP). Now: navigate if a URL is given, find a <video> (clicking
        the first /watch link on a results page if needed), press play,
        verify playback is advancing, and only then count the step.
        """
        if page is None:
            return False
        watch_s = _clamped_seconds(step.params.get("watch_seconds", 10),
                                   10.0, hi=120.0)
        url = step.params.get("url")
        if url and not self._navigate_with_fallbacks(
                page, url, step.params.get("fallback_urls")):
            return False
        state = self._video_state(page, play=True)
        if not state.get("ok"):
            # Results/listing page: open the first video link with a
            # real locator click (lane8 L4: synthetic a.click() is
            # untrusted); JS click only as a last resort for pages
            # without a locator surface.
            clicked = ""
            try:
                page.locator(
                    'a[href*="/watch?v="], a[href*="/shorts/"]'
                ).first.click(timeout=5000)
                clicked = "locator"
            except Exception:
                try:
                    clicked = page.evaluate(VIDEO_LINK_CLICK_JS)
                except Exception:
                    clicked = ""
            if clicked:
                time.sleep(self._rng.uniform(1.0, 2.5))
                state = self._video_state(page, play=True)
        if not state.get("ok"):
            logger.warning("warmup watch: no playable video (%s)",
                           state.get("reason") or state)
            return False
        start_t = float(state.get("currentTime") or 0)
        # Jittered watch duration (was exactly watch_seconds every run),
        # in chunks so a paused/ended video is noticed, with occasional
        # natural pause/resume.
        total = watch_s * self._rng.uniform(0.85, 1.2)
        deadline = time.monotonic() + total
        while time.monotonic() < deadline:
            time.sleep(min(self._rng.uniform(1.5, 3.5),
                           max(0.0, deadline - time.monotonic())))
            state = self._video_state(page, play=False)
            if state.get("ended"):
                # Ended early is not watching for watch_seconds
                # (lane8 L4): a 3s clip does not satisfy a 60s step.
                advanced = float(state.get("currentTime") or 0) - start_t
                if advanced >= 0.8 * total:
                    return True
                logger.warning(
                    "warmup watch: video ended after %.1fs of %.1fs "
                    "requested", advanced, total)
                return False
            if not state.get("ok"):
                state = self._video_state(page, play=True)
                if not state.get("ok"):
                    logger.warning("warmup watch: playback stopped (%s)",
                                   state.get("reason") or state)
                    return False
        state = self._video_state(page, play=False)
        advanced = float(state.get("currentTime") or 0) - start_t
        if state.get("ended") or advanced > 0.5:
            return True
        logger.warning("warmup watch: currentTime did not advance "
                       "(%.2fs)", advanced)
        return False

    @staticmethod
    def _video_state(page: Any, play: bool) -> dict:
        try:
            result = page.evaluate(VIDEO_PLAY_JS if play else VIDEO_STATE_JS)
        except Exception as exc:
            return {"ok": False, "reason": str(exc)}
        return result if isinstance(result, dict) else {
            "ok": False, "reason": "no video state"}

    def _cookie_probe(self, page: Any):
        """Probe main page + frames. Returns (state, x, y, how).

        state: "none" | "dialog" | "button" | "unknown". Frame-local
        coordinates are translated by the frame element's box.
        """
        contexts = [(page, 0, 0)]
        try:
            frames = [fr for fr in page.frames if fr != page.main_frame]
        except Exception:
            frames = []
        for fr in frames:
            ox = oy = 0
            try:
                box = fr.frame_element().bounding_box()
                if box:
                    ox, oy = box.get("x", 0), box.get("y", 0)
            except Exception:
                pass
            contexts.append((fr, ox, oy))
        saw_dialog = False
        for ctx, ox, oy in contexts:
            try:
                result = ctx.evaluate(COOKIE_CONSENT_JS)
            except Exception:
                continue
            # Legacy string results (old fakes): "" = none,
            # "dialog-present" = dialog without a button.
            if isinstance(result, str):
                if result == "dialog-present":
                    saw_dialog = True
                continue
            if not isinstance(result, dict):
                continue
            if result.get("state") == "button":
                return ("button", float(result.get("x", 0)) + ox,
                        float(result.get("y", 0)) + oy,
                        result.get("how", ""))
            if result.get("state") == "dialog":
                saw_dialog = True
        return ("dialog" if saw_dialog else "none", 0, 0, "")

    def _cookie_step(self, page: Any) -> bool:
        """Accept a consent dialog if one is present (lane8 M1).

        Success means: no consent dialog anywhere (main page or
        frames), or a consent button was clicked with the real mouse
        and the dialog verifiably disappeared on re-probe. A dialog
        that stays, or has no matching button, is an honest failure.
        A bare non-consent "Accept" button is never clicked.
        """
        if page is None:
            return False
        try:
            state, x, y, how = self._cookie_probe(page)
            if state == "none":
                return True
            if state == "dialog":
                logger.warning(
                    "warmup: cookie dialog present but no consent "
                    "button matched")
                return False
            # Real mouse click (trusted), with a human-ish approach.
            mouse = page.mouse
            try:
                mouse.move(x + self._rng.uniform(-4, 4),
                           y + self._rng.uniform(-3, 3))
                time.sleep(self._rng.uniform(0.15, 0.5))
                mouse.click(x, y)
            except AttributeError:
                mouse.move(x, y)
                mouse.down()
                time.sleep(self._rng.uniform(0.05, 0.12))
                mouse.up()
            time.sleep(self._rng.uniform(0.5, 1.2))
            state2, _x, _y, _how = self._cookie_probe(page)
            if state2 == "none":
                logger.debug("warmup: cookie consent accepted via %s",
                             how)
                return True
            logger.warning(
                "warmup: cookie dialog still present after clicking "
                "%s (state=%s)", how, state2)
            return False
        except Exception as exc:
            logger.warning("warmup: cookie dialog handling failed: %s", exc)
            return False
