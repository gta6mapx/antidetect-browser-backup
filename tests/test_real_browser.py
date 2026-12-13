#!/usr/bin/env python3
"""Real-browser fingerprint test: launch Camoufox with a generated persona,
read actual browser signals via JS, and compare against the persona +
ConsistencyValidator.

Standalone:  .venv/bin/python tests/test_real_browser.py
             (exit 1 on ANY failed check — previously this printed
             FAIL but always exited 0, so it could never fail a run)
Under pytest it is opt-in only (real binary, slow):
             REAL_BROWSER=1 .venv/bin/python -m pytest tests/test_real_browser.py
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "vendor"))
os.environ.setdefault("ANTIDETECT_HOME", "/tmp/antidetect-qa")

JS = """() => {
  const out = {};
  out.userAgent = navigator.userAgent;
  out.platform = navigator.platform;
  out.language = navigator.language;
  out.languages = navigator.languages;
  out.hardwareConcurrency = navigator.hardwareConcurrency;
  out.deviceMemory = navigator.deviceMemory || null;
  out.maxTouchPoints = navigator.maxTouchPoints;
  out.webdriver = navigator.webdriver;
  out.timezone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  out.screen = {w: screen.width, h: screen.height, d: screen.colorDepth};
  out.window = {iw: window.innerWidth, ow: window.outerWidth};
  try {
    const c = document.createElement('canvas');
    const g = c.getContext('webgl') || c.getContext('experimental-webgl');
    const dbg = g.getExtension('WEBGL_debug_renderer_info');
    out.webgl = {
      vendor: dbg ? g.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : g.getParameter(g.VENDOR),
      renderer: dbg ? g.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : g.getParameter(g.RENDERER),
    };
  } catch(e) { out.webgl = {error: String(e)}; }
  try {
    const c2 = document.createElement('canvas');
    const x = c2.getContext('2d');
    x.textBaseline = 'top'; x.font = '14px Arial';
    x.fillText('fingerprint-test-123', 2, 2);
    out.canvas_sample = c2.toDataURL().slice(0, 80);
  } catch(e) { out.canvas_sample = 'error'; }
  return out;
}"""

def _firefox_major(ua):
    m = re.search(r"Firefox/(\d+)", ua or "")
    return int(m.group(1)) if m else None


def run_checks():
    """Launch the real browser; return (checks, persona, sig).

    checks is a list of (name, ok) — every comparison is against the
    persona value, not mere non-emptiness (a UA-version mismatch, the
    Phase 8 bug class, must fail here).
    """
    from src.profiles.manager import ProfileManager
    from src.fingerprints.validator import ConsistencyValidator
    from src.browser.launcher import launch_profile

    pm = ProfileManager()
    try:
        pm.delete("qa-real")
    except Exception:
        pass
    persona = pm.create("qa-real", os="windows")
    try:
        print("persona UA:", persona["user_agent"][:80])
        print("persona webgl:", persona["webgl_vendor"], "/",
              persona["webgl_renderer"][:60])
        print("persona tz:", persona["timezone"],
              "| viewport:", persona["viewport"])

        v = ConsistencyValidator().validate(persona)
        passed = sum(1 for r in v if r["passed"])
        print(f"validator: {passed}/{len(v)}")

        print("launching real browser (headless)...")
        with launch_profile(persona, headless=True) as b:
            b.page.goto("about:blank")
            sig = b.page.evaluate(JS)
    finally:
        try:
            pm.delete("qa-real")
        except Exception:
            pass

    print("\n--- real browser signals ---")
    print("UA:      ", sig["userAgent"][:100])
    print("platform:", sig["platform"], "| lang:", sig["language"],
          "| tz:", sig["timezone"])
    print("webgl:   ", sig["webgl"].get("vendor"), "/",
          str(sig["webgl"].get("renderer"))[:70])
    print("screen:  ", sig["screen"], "| window:", sig["window"])
    print("webdriver:", sig["webdriver"], "| touch:", sig["maxTouchPoints"],
          "| cores:", sig["hardwareConcurrency"])

    screen = persona.get("screen") or {}
    checks = [
        ("validator all pass", passed == len(v)),
        ("UA Firefox major matches persona",
         _firefox_major(sig["userAgent"]) is not None
         and _firefox_major(sig["userAgent"])
         == _firefox_major(persona["user_agent"])),
        ("platform matches persona",
         sig["platform"] == persona.get("platform")),
        ("language matches persona locale",
         sig["language"] == persona.get("locale")),
        ("timezone match", sig["timezone"] == persona["timezone"]),
        ("webdriver hidden", sig["webdriver"] in (False, None)),
        ("touch points match persona",
         sig["maxTouchPoints"] == persona.get("touch_points", 0)),
        ("hardwareConcurrency matches persona",
         sig["hardwareConcurrency"] == persona.get("hardware_concurrency")),
        ("screen matches persona",
         sig["screen"]["w"] == screen.get("width")
         and sig["screen"]["h"] == screen.get("height")),
        ("webgl vendor matches persona",
         sig["webgl"].get("vendor") == persona.get("webgl_vendor")),
        ("webgl renderer present",
         bool(sig["webgl"].get("renderer"))
         and "error" not in sig["webgl"]),
        ("canvas rendered",
         sig["canvas_sample"] not in ("error", "", None)
         and sig["canvas_sample"].startswith("data:image")),
    ]
    return checks


def main():
    checks = run_checks()
    print("\n--- persona vs reality ---")
    failed = 0
    for name, ok in checks:
        print(("PASS " if ok else "FAIL ") + name)
        failed += 0 if ok else 1
    print("\n%d passed, %d failed" % (len(checks) - failed, failed))
    return 1 if failed else 0


def test_real_browser_persona_readback():
    """Pytest entry: opt-in via REAL_BROWSER=1 (needs the binary)."""
    import pytest
    if os.environ.get("REAL_BROWSER") != "1":
        pytest.skip("real-browser proof opt-in: set REAL_BROWSER=1 "
                    "(standalone: python tests/test_real_browser.py)")
    checks = run_checks()
    failed = [name for name, ok in checks if not ok]
    assert not failed, "real-browser checks failed: %s" % ", ".join(failed)


if __name__ == "__main__":
    sys.exit(main())
