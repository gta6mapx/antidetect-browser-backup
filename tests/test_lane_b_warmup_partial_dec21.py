"""Lane B (2026-12-21): warm-up partial-run fixes.

Observed partial: ecommerce 2/7 — one navigation failure (TLS/timeout/
site block) cascaded into the dependent scroll/dwell steps because
there was no retry, no fallback site, Google consent was never
accepted before the typed search, and a history-seeding error blocked
the whole browsing run. Offline fakes only; sleeps stubbed.
"""

import src._vendor  # noqa: F401  (must be first)

import time
from types import SimpleNamespace

import pytest


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda s: None)


from src.warmup import ScenarioExecutor, ScenarioStep, WarmupRunner  # noqa: E402
from src.warmup.scenarios import VARIANT_POOLS, get_scenario  # noqa: E402


class _Resp:
    def __init__(self, status):
        self.status = status


class _Page:
    """Fake page: goto behaviour scripted per URL."""

    def __init__(self, script=None):
        # script: url -> list of outcomes (status int or Exception);
        # last outcome repeats. Default: 200.
        self.script = script or {}
        self.gotos = []
        self.url = "about:blank"
        self.ready_state = "complete"
        self.mouse = SimpleNamespace(
            wheel=lambda dx, dy: None,
            move=lambda x, y: None,
            click=lambda x, y: None,
        )

    def goto(self, url, **kwargs):
        self.gotos.append(url)
        outcomes = self.script.get(url) or [200]
        outcome = outcomes.pop(0) if len(outcomes) > 1 else outcomes[0]
        if isinstance(outcome, Exception):
            raise outcome
        self.url = url
        return _Resp(outcome)

    def evaluate(self, expr, *args):
        if "readyState" in expr:
            return self.ready_state
        return ""

    def is_closed(self):
        return False


@pytest.fixture()
def executor():
    return ScenarioExecutor(seed=99)


# --- navigation resilience -------------------------------------------------

def test_transient_navigation_failure_is_retried_once(executor):
    page = _Page({"https://example.com/": [RuntimeError("proxy reset"), 200]})
    step = ScenarioStep("open_url", {"url": "https://example.com/"})
    assert executor.execute_step(page, step) is True
    assert page.gotos == ["https://example.com/"] * 2


def test_persistent_navigation_failure_still_fails_bounded(executor):
    page = _Page({"https://example.com/": [RuntimeError("tls")]})
    step = ScenarioStep("open_url", {"url": "https://example.com/"})
    assert executor.execute_step(page, step) is False
    assert len(page.gotos) == 2  # one retry, not a loop


def test_goto_timeout_but_page_loaded_counts_as_success(executor):
    # Heavy site via slow proxy: domcontentloaded times out at 45s but
    # the document is already interactive at the target URL.
    class SlowPage(_Page):
        def goto(self, url, **kwargs):
            self.gotos.append(url)
            self.url = url  # committed + rendered, event just late
            raise TimeoutError("Timeout 45000ms exceeded")

    page = SlowPage()
    step = ScenarioStep("open_url", {"url": "https://www.amazon.com/s?k=x"})
    assert executor.execute_step(page, step) is True
    assert len(page.gotos) == 1  # no pointless reload of a loaded page


def test_goto_timeout_on_blank_page_is_not_success(executor):
    page = _Page({"https://example.com/": [TimeoutError("t")]})
    page.ready_state = "loading"
    step = ScenarioStep("open_url", {"url": "https://example.com/"})
    assert executor.execute_step(page, step) is False


def test_transient_http_503_is_retried(executor):
    page = _Page({"https://example.com/": [503, 200]})
    step = ScenarioStep("open_url", {"url": "https://example.com/"})
    assert executor.execute_step(page, step) is True
    assert len(page.gotos) == 2


def test_http_404_is_not_retried(executor):
    page = _Page({"https://example.com/": [404]})
    step = ScenarioStep("open_url", {"url": "https://example.com/"})
    assert executor.execute_step(page, step) is False
    assert len(page.gotos) == 1


# --- fallback sites ---------------------------------------------------------

def test_open_url_falls_back_to_alternate_site(executor):
    page = _Page({
        "https://www.amazon.com/s?k=x": [503],
        "https://www.ebay.com/sch/i.html?_nkw=x": [200],
    })
    step = ScenarioStep("open_url", {
        "url": "https://www.amazon.com/s?k=x",
        "fallback_urls": ["https://www.ebay.com/sch/i.html?_nkw=x"],
    })
    assert executor.execute_step(page, step) is True
    assert page.gotos[-1] == "https://www.ebay.com/sch/i.html?_nkw=x"
    assert page.url == "https://www.ebay.com/sch/i.html?_nkw=x"


def test_fallback_not_touched_when_primary_works(executor):
    page = _Page()
    step = ScenarioStep("open_url", {
        "url": "https://example.com/",
        "fallback_urls": ["https://example.org/"],
    })
    assert executor.execute_step(page, step) is True
    assert page.gotos == ["https://example.com/"]


def test_unsafe_fallback_url_is_skipped(executor):
    page = _Page({"https://example.com/": [403]})
    step = ScenarioStep("open_url", {
        "url": "https://example.com/",
        "fallback_urls": ["javascript:alert(1)", "file:///etc/passwd"],
    })
    assert executor.execute_step(page, step) is False
    assert page.gotos == ["https://example.com/"]


def test_varied_scenario_wires_pool_fallbacks():
    scen = get_scenario("ecommerce")
    varied = WarmupRunner._varied_scenario(scen, "profile-a", seed=1)
    pool_urls = VARIANT_POOLS["scen_ecom_trust"]["urls"]
    open_steps = [s for s in varied.steps if s.action == "open_url"]
    assert open_steps
    for s in open_steps:
        fallbacks = s.params.get("fallback_urls") or []
        assert fallbacks, "open_url step has no fallback sites"
        assert s.params["url"] not in fallbacks
        assert set(fallbacks) <= set(pool_urls)
    # Built-in scenario object itself is not mutated by varying.
    for s in scen.steps:
        if s.action == "open_url":
            assert "fallback_urls" not in s.params or \
                s.params["url"] not in (s.params.get("fallback_urls") or [])


# --- Google consent before typed search -------------------------------------

def test_google_consent_accepted_before_typed_search(executor):
    # EU exit IP: consent dialog covers the search box. The known
    # Google accept selector exists in the cookie probe but was never
    # invoked on the Google homepage, so the typed search always fell
    # back to a direct URL that lands on the consent page.
    class ConsentPage(_Page):
        def __init__(self):
            super().__init__()
            self.accepted = False
            self.frames = []
            self.main_frame = None
            self.mouse = SimpleNamespace(
                wheel=lambda dx, dy: None,
                move=lambda x, y: None,
                click=lambda x, y: setattr(self, "accepted", True),
            )
            self.keyboard = SimpleNamespace(
                press=lambda key: setattr(
                    self, "url",
                    "https://www.google.com/search?q=hello"))

        def evaluate(self, expr, *args):
            if "onetrust" in expr:  # cookie-consent probe
                if self.accepted:
                    return {"state": "none", "dialog_present": False}
                return {"state": "button", "x": 10, "y": 10,
                        "how": "button#L2AGLb", "dialog_present": True}
            return super().evaluate(expr, *args)

        def locator(self, selector):
            page = self

            class _Box:
                first = None

                def click(self, timeout=None):
                    if not page.accepted:
                        raise RuntimeError("consent dialog intercepts")

                def fill(self, value, timeout=None):
                    if not page.accepted:
                        raise RuntimeError("consent dialog intercepts")

            box = _Box()
            box.first = box
            return box

        def wait_for_load_state(self, state, timeout=None):
            pass

    page = ConsentPage()
    step = ScenarioStep("google_search", {"query": "hello"})
    assert executor.execute_step(page, step) is True
    assert page.accepted is True
    # Typed search succeeded: no direct-URL fallback navigation.
    assert page.gotos == ["https://www.google.com/"]


# --- history seeding must not block browsing --------------------------------

def test_history_seed_failure_does_not_block_warmup(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIDETECT_HOME", str(tmp_path))

    class _Manager:
        def get(self, name):
            return {"name": name, "engine": "camoufox"}

    page = _Page()

    class _Launched:
        def __init__(self):
            self.page = page

        def close(self):
            pass

    def boom_seeder(name, seed=None):
        raise RuntimeError("places.sqlite locked")

    runner = WarmupRunner(
        profile_manager=_Manager(),
        launch_function=lambda persona, headless=True: _Launched(),
        executor=ScenarioExecutor(seed=3),
        history_seeder=boom_seeder,
    )
    res = runner.run("demo", scenario="finance", headless=True,
                     seed_history=True)
    # Browsing still ran; the seeding failure is a disclosed warning,
    # not a whole-run failure with 0 steps.
    assert res["steps_executed"] == 4
    assert res["steps_ok"] == 4
    assert res["success"] is True
    assert any("history seeding" in w for w in res["warnings"])
