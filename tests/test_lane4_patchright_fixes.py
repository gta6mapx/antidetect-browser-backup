"""Lane 4 Patchright fixes: --disable-features merge, proxy host/port
validation, timezone_mode=real Intl/Date coherence. Offline only."""

import os
import re
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.engines.patchright_engine import (  # noqa: E402
    _cohere_real_timezone,
    _cohere_real_timezone_from_context,
    _driver_disabled_features,
    _playwright_proxy,
    _with_disabled_features,
    build_context_kwargs,
)


def _persona(**over):
    persona = {
        "name": "lane4", "os": "windows", "platform": "Win32",
        "user_agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                       "AppleWebKit/537.36 (KHTML, like Gecko) "
                       "Chrome/153.0.0.0 Safari/537.36"),
        "screen": {"width": 1920, "height": 1080},
        "timezone": "Europe/Berlin", "locale": "de-DE",
        "proxy": {"type": "socks5", "host": "127.0.0.1", "port": 9,
                  "username": "u", "password": "p"},
    }
    persona.update(over)
    return persona


def _disable_features(args):
    flags = [a for a in args if a.startswith("--disable-features")]
    assert len(flags) == 1, flags
    return flags[0].split("=", 1)[1].split(",")


# -- 1. --disable-features must merge with the driver's list ---------------

def test_disable_features_merges_driver_list_and_doh():
    kwargs = build_context_kwargs(_persona())
    features = _disable_features(kwargs["args"])
    # Driver defaults that must NOT be re-enabled by our later flag
    # (Chromium keeps only the last --disable-features switch).
    for name in ("MediaRouter", "DialMediaRouteProvider", "Translate",
                 "OptimizationHints", "HttpsUpgrades"):
        assert name in features
    # Everything the vendored driver itself disables, parsed live.
    bundle = os.path.join(
        os.path.dirname(__file__), "..", "vendor", "patchright",
        "driver", "package", "lib", "coreBundle.js")
    if os.path.isfile(bundle):
        text = open(bundle, encoding="utf-8", errors="ignore").read()
        match = re.search(
            r"disabledFeatures\s*=\s*\[(.*?)\]\.filter\(Boolean\)",
            text, re.S)
        assert match, "driver disabledFeatures list not found"
        driver = re.findall(r'"([A-Za-z0-9_]+)"', match.group(1))
        assert driver and set(driver) <= set(features)
    # Our proxied-DNS requirement stays.
    assert "DnsOverHttps" in features
    assert "AsyncDns" in features
    assert len(features) == len(set(features))  # no duplicates


def test_disable_features_not_added_without_proxy():
    kwargs = build_context_kwargs(_persona(proxy=None))
    assert not [a for a in kwargs.get("args", [])
                if a.startswith("--disable-features")]


def test_with_disabled_features_merges_existing_arg():
    args = _with_disabled_features(
        ["--foo", "--disable-features=CustomThing,MediaRouter"],
        ("DnsOverHttps", "AsyncDns"))
    assert "--foo" in args
    features = _disable_features(args)
    assert "CustomThing" in features
    assert set(_driver_disabled_features()) <= set(features)
    assert {"DnsOverHttps", "AsyncDns"} <= set(features)


# -- 2. Proxy host/port validation ------------------------------------------

@pytest.mark.parametrize("host", [
    "good.example@evil.example",   # userinfo retarget
    "evil.example/path",
    "evil.example?x=1",
    "evil.example#frag",
    "evil.example\\path",
    "evil.example:1234",           # smuggled port
    "http://evil.example",
    "good example",
    "good\texample",
    "",
    "   ",
    ".evil.example",
    "evil..example",
    "[evil.example]",
    "[::1",                        # unbalanced bracket
    "evil.example]",
    "%65vil.example",
    None,
    12345,
])
def test_proxy_bad_host_rejected(host):
    with pytest.raises(ValueError):
        _playwright_proxy({"type": "http", "host": host, "port": 8080,
                           "username": "u", "password": "p"})


@pytest.mark.parametrize("port", [
    0, -1, 65536, 99999, "abc", "8080@evil.example", "8080/evil",
    "80.80", 8080.5, True, None, "", "+8080", "0x1f90",
])
def test_proxy_bad_port_rejected(port):
    with pytest.raises(ValueError):
        _playwright_proxy({"type": "http", "host": "good.example",
                           "port": port,
                           "username": "u", "password": "p"})


@pytest.mark.parametrize("host,port,server", [
    ("proxy.example.com", 8080, "http://proxy.example.com:8080"),
    ("proxy.example.com.", "8080", "http://proxy.example.com.:8080"),
    ("127.0.0.1", 9, "http://127.0.0.1:9"),
    ("::1", 8080, "http://[::1]:8080"),
    ("[2001:db8::1]", 1080, "http://[2001:db8::1]:1080"),
    ("my_proxy-1.example", 3128, "http://my_proxy-1.example:3128"),
    ("localhost", 65535, "http://localhost:65535"),
])
def test_proxy_good_host_port_accepted(host, port, server):
    out = _playwright_proxy({"type": "http", "host": host, "port": port,
                             "username": "u", "password": "p"})
    assert out == {"server": server, "username": "u", "password": "p"}


def test_proxy_missing_host_or_port_rejected():
    with pytest.raises(ValueError):
        _playwright_proxy({"type": "http", "port": 8080})
    with pytest.raises(ValueError):
        _playwright_proxy({"type": "http", "host": "good.example"})


# -- 3. timezone_mode=real: Intl label must equal native Date zone ----------

def test_real_timezone_omits_timezone_id():
    for over in ({"timezone_mode": "real"},
                 {"timezone_mode": " Real "},
                 {"_timezone_real": True}):
        kwargs = build_context_kwargs(_persona(proxy=None, **over))
        assert "timezone_id" not in kwargs
    kwargs = build_context_kwargs(
        _persona(proxy=None, timezone_mode="custom"))
    assert kwargs["timezone_id"] == "Europe/Berlin"


def test_cohere_real_timezone_uses_observed_host_zone():
    from src.fingerprint.spoofer import build_config
    eff = _persona(proxy=None, timezone_mode="real",
                   _timezone_real=True)
    # Stored Berlin would pin the Intl label while Date stays on the
    # host zone (split). Cohering to Chromium's observed zone fixes it.
    assert build_config(eff)["timezone"] == "Europe/Berlin"
    assert _cohere_real_timezone(eff, "Asia/Karachi") is True
    assert eff["timezone"] == "Asia/Karachi"
    assert build_config(eff)["timezone"] == "Asia/Karachi"
    # Still native presentation: no timezone_id override.
    assert "timezone_id" not in build_context_kwargs(eff)


def test_cohere_real_timezone_noop_for_other_modes_and_bad_values():
    custom = _persona(proxy=None, timezone_mode="custom")
    assert _cohere_real_timezone(custom, "Asia/Karachi") is False
    assert custom["timezone"] == "Europe/Berlin"
    for bad in (None, "", "Bad Zone!", "../etc/passwd", 123):
        eff = _persona(proxy=None, timezone_mode="real",
                       _timezone_real=True)
        assert _cohere_real_timezone(eff, bad) is False
        assert eff["timezone"] == "Europe/Berlin"


class _FakePage:
    def __init__(self, tz="Asia/Karachi", fail=False):
        self.tz, self.fail, self.expressions = tz, fail, []

    def evaluate(self, expression):
        self.expressions.append(expression)
        if self.fail:
            raise RuntimeError("no page")
        return self.tz

    def is_closed(self):
        return False


class _FakeContext:
    def __init__(self, pages=()):
        self.pages = list(pages)
        self.created = []

    def new_page(self):
        page = _FakePage()
        self.created.append(page)
        self.pages.append(page)
        return page


def test_cohere_from_context_existing_page():
    page = _FakePage()
    eff = _persona(proxy=None, timezone_mode="real",
                   _timezone_real=True)
    created = _cohere_real_timezone_from_context(
        _FakeContext([page]), eff)
    assert created is None  # existing (maybe restored) page not reused
    assert eff["timezone"] == "Asia/Karachi"
    assert page.expressions  # asked Chromium, not Python's guess


def test_cohere_from_context_creates_page_when_none():
    context = _FakeContext()
    eff = _persona(proxy=None, timezone_mode="real",
                   _timezone_real=True)
    created = _cohere_real_timezone_from_context(context, eff)
    assert created is context.created[0]  # launch reuses it as its page
    assert eff["timezone"] == "Asia/Karachi"


def test_cohere_from_context_skips_non_real_and_survives_failure():
    context = _FakeContext()
    custom = _persona(proxy=None, timezone_mode="custom")
    assert _cohere_real_timezone_from_context(context, custom) is None
    assert context.created == []  # untouched
    eff = _persona(proxy=None, timezone_mode="real",
                   _timezone_real=True)
    created = _cohere_real_timezone_from_context(
        _FakeContext([_FakePage(fail=True)]), eff)
    assert created is None
    assert eff["timezone"] == "Europe/Berlin"  # unchanged, flagged
    assert eff.get("_timezone_real_unverified")
