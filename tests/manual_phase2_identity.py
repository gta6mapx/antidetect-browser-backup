"""Phase 2 real-browser identity experiment (A2/A3/A5/A6/A7/A8).

Run: .venv/bin/python tests/manual_phase2_identity.py

Patchright (headless, throwaway ANTIDETECT_HOME): windows persona,
stale uk-UA stored locale + ip modes + Berlin timezone, stored
deviceMemory 32 + bare Firefox-format GPU. Verifies tab-1 identity,
dedicated/module worker identity, font-check, WebGPU info, and
high-entropy Client Hints on the wire after Accept-CH.

Camoufox (headless): persona screen/cores constrained pin draw;
dashboard pin display vs browser readback three-way check.
"""

import json
import os
import sys
import tempfile
import threading
import http.server

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
os.environ.setdefault(
    "ANTIDETECT_HOME", tempfile.mkdtemp(prefix="phase2-home-"))

import src._vendor  # noqa: F401,E402

CAPTURED = []

WORKER_JS = """
const early = {platform: navigator.platform, language: navigator.language};
onmessage = async () => {
  let he = null;
  try {
    he = await navigator.userAgentData.getHighEntropyValues(
      ['platformVersion', 'fullVersionList', 'architecture']);
  } catch (e) {}
  postMessage({
    early,
    platform: navigator.platform,
    language: navigator.language,
    languages: Array.from(navigator.languages),
    hardwareConcurrency: navigator.hardwareConcurrency,
    deviceMemory: navigator.deviceMemory,
    brands: (navigator.userAgentData || {}).brands,
    he,
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    fontSegoe: self.fonts ? self.fonts.check('12px "Segoe UI"') : null,
    fontDejaVu: self.fonts ? self.fonts.check('12px "DejaVu Sans"') : null,
  });
};
"""


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        CAPTURED.append((self.path, dict(self.headers)))
        if self.path == "/worker.js":
            body = WORKER_JS.encode()
            ctype = "text/javascript"
        elif self.path == "/module-worker.js":
            body = WORKER_JS.encode()
            ctype = "text/javascript"
        else:
            body = b"<html><title>phase2</title>hi</html>"
            ctype = "text/html"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header(
            "Accept-CH",
            "sec-ch-ua-full-version-list, sec-ch-ua-platform-version, "
            "sec-ch-ua-arch, sec-ch-ua-bitness, sec-ch-ua-model, "
            "sec-ch-ua-form-factors")
        self.send_header(
            "Critical-CH",
            "sec-ch-ua-full-version-list, sec-ch-ua-platform-version")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def check(label, condition, detail=""):
    print("%s %s %s" % ("PASS" if condition else "FAIL", label, detail))
    return bool(condition)


def patchright_experiment(base):
    from src.engines.patchright_engine import PatchrightEngine
    persona = {
        "name": "phase2-win", "os": "windows", "engine": "patchright",
        "user_agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                       "AppleWebKit/537.36 (KHTML, like Gecko) "
                       "Chrome/153.0.8010.12 Safari/537.36"),
        "platform": "Win32",
        "screen": {"width": 1920, "height": 1080},
        "viewport": {"width": 1920, "height": 1000},
        "locale": "uk-UA", "timezone": "Europe/Berlin",
        "language_mode": "ip", "timezone_mode": "custom",
        "location_mode": "custom", "location_perm": "ask",
        "languages": ["uk-UA", "uk"],
        "webgl_vendor": "NVIDIA",
        "webgl_renderer": "NVIDIA GeForce RTX 4070/PCIe/SSE2",
        "fonts": ["Segoe UI", "Calibri", "Arial"],
        "hardware_concurrency": 12, "device_memory": 32,
        "touch_points": 0, "color_depth": 24,
        "canvas_seed": "phase2seed000001", "proxy": None,
        "startup_urls": [base + "/"],
    }
    launched = PatchrightEngine().launch_profile(persona, headless=True)
    ok = True
    try:
        health = launched.identity_health
        print("identity_health:", json.dumps(
            {"status": health["status"], "drift": health["drift"],
             "errors": health["errors"]}, default=str))
        page = launched.page
        page.goto(base + "/second")
        # Main world via CDP: page.evaluate is an isolated world
        # and would report host identity (the A7 readback trap).
        from src.fingerprint.injection import _cdp_evaluate
        main = _cdp_evaluate(page, """(async () => {
          const gl = document.createElement('canvas').getContext('webgl');
          const ext = gl.getExtension('WEBGL_debug_renderer_info');
          let gpuInfo = null;
          try {
            const adapter = await navigator.gpu.requestAdapter();
            gpuInfo = adapter ? adapter.info : null;
          } catch (e) { gpuInfo = {error: String(e)}; }
          return {
            platform: navigator.platform,
            language: navigator.language,
            languages: Array.from(navigator.languages),
            hardwareConcurrency: navigator.hardwareConcurrency,
            deviceMemory: navigator.deviceMemory,
            brands: navigator.userAgentData.brands,
            he: await navigator.userAgentData.getHighEntropyValues(
              ['platformVersion', 'fullVersionList', 'architecture',
               'bitness', 'model', 'formFactors']),
            timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
            screen: [screen.width, screen.height],
            webglVendor: gl.getParameter(ext.UNMASKED_VENDOR_WEBGL),
            webglRenderer: gl.getParameter(ext.UNMASKED_RENDERER_WEBGL),
            fontSegoe: document.fonts.check('12px "Segoe UI"'),
            fontCalibri: document.fonts.check('12px "Calibri"'),
            fontDejaVu: document.fonts.check('12px "DejaVu Sans"'),
            gpuInfo,
          };
        })()""")
        print("main:", json.dumps(main, default=str))
        ok &= check("tab1 platform Win32", main["platform"] == "Win32")
        ok &= check("tab1 language de-DE (ip derivation)",
                    main["language"] == "de-DE")
        ok &= check("tab1 languages no uk",
                    "uk-UA" not in main["languages"])
        ok &= check("deviceMemory capped 8", main["deviceMemory"] == 8)
        ok &= check("cores 12", main["hardwareConcurrency"] == 12)
        ok &= check("webgl ANGLE repaired",
                    main["webglRenderer"].startswith("ANGLE (NVIDIA,")
                    and "4070" in main["webglRenderer"])
        ok &= check("webgl vendor Google Inc. (NVIDIA)",
                    main["webglVendor"] == "Google Inc. (NVIDIA)")
        ok &= check("fonts check persona list",
                    main["fontSegoe"] and main["fontCalibri"]
                    and not main["fontDejaVu"])
        ok &= check("webgpu info follows webgl",
                    bool(main["gpuInfo"])
                    and main["gpuInfo"].get("vendor") == "nvidia",
                    str(main["gpuInfo"]))

        workers = _cdp_evaluate(page, """(async (base) => {
          const run = (worker) => new Promise((res) => {
            worker.onmessage = (e) => res(e.data);
            worker.onerror = (e) => res({error: e.message});
            worker.postMessage(1);
            setTimeout(() => res({timeout: 1}), 5000);
          });
          const blobSrc = %s;
          const blob = await run(new Worker(URL.createObjectURL(
            new Blob([blobSrc], {type: 'text/javascript'}))));
          const file = await run(new Worker(base + '/worker.js'));
          const mod = await run(new Worker(
            base + '/module-worker.js', {type: 'module'}));
          return {blob, file, mod};
        })(%s)""" % (json.dumps(WORKER_JS), json.dumps(base)))
        print("workers:", json.dumps(workers, default=str))
        for kind in ("blob", "file", "mod"):
            w = workers[kind]
            ok &= check("worker %s platform" % kind,
                        w.get("platform") == "Win32", str(w))
            ok &= check("worker %s early platform" % kind,
                        (w.get("early") or {}).get("platform") == "Win32")
            ok &= check("worker %s language" % kind,
                        w.get("language") == "de-DE")
            ok &= check("worker %s cores/RAM" % kind,
                        w.get("hardwareConcurrency") == 12
                        and w.get("deviceMemory") == 8)
            brands = [b["brand"] for b in (w.get("brands") or [])]
            ok &= check("worker %s brands" % kind,
                        "Google Chrome" in brands, str(brands))
            ok &= check("worker %s fonts" % kind,
                        w.get("fontSegoe") is True
                        and w.get("fontDejaVu") is False)

        headers = {}
        for path, hdrs in CAPTURED:
            if path == "/second":
                headers = {k.lower(): v for k, v in hdrs.items()}
        print("wire headers:", json.dumps(
            {k: v for k, v in headers.items()
             if k.startswith("sec-ch") or k == "accept-language"},
            indent=1))
        ok &= check("wire full-version-list has Google Chrome",
                    "Google Chrome" in headers.get(
                        "sec-ch-ua-full-version-list", ""))
        ok &= check("wire platform-version matches JS",
                    headers.get("sec-ch-ua-platform-version")
                    == '"%s"' % main["he"]["platformVersion"],
                    headers.get("sec-ch-ua-platform-version", ""))
        ok &= check("wire arch/bitness/model/form-factors",
                    headers.get("sec-ch-ua-arch") == '"x86"'
                    and headers.get("sec-ch-ua-bitness") == '"64"'
                    and headers.get("sec-ch-ua-model") == '""'
                    and headers.get("sec-ch-ua-form-factors")
                    == '"Desktop"')
        ok &= check("wire accept-language de first, no uk",
                    headers.get("accept-language", "").startswith("de-DE")
                    and "uk" not in headers.get("accept-language", ""))
    finally:
        launched.close()
    return ok


def camoufox_experiment(base):
    from src.browser.launcher import launch_profile
    from src import paths
    from src.fingerprints.pinned import pinned_display_fields
    persona = {
        "name": "phase2-fox", "os": "windows", "engine": "camoufox",
        "user_agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64; "
                       "rv:156.0) Gecko/20100101 Firefox/156.0"),
        "platform": "Win32",
        "screen": {"width": 1920, "height": 1080},
        "viewport": {"width": 1920, "height": 1000},
        "locale": "de-DE", "timezone": "Europe/Berlin",
        "language_mode": "custom", "timezone_mode": "custom",
        "location_mode": "custom",
        "webgl_vendor": "Intel", "webgl_renderer": "Intel UHD 770",
        "fonts": ["Segoe UI"], "hardware_concurrency": 8,
        "device_memory": 16, "touch_points": 0, "color_depth": 24,
        "canvas_seed": "phase2foxseed001", "proxy": None,
        "startup_urls": [],
    }
    # True headless Camoufox returns null WebGL contexts on this
    # VM (verified raw); GPU proof below re-launches the same pin
    # virtual-headed. Headed Windows is the real case.
    launched = launch_profile(persona, headless=True)
    ok = True
    try:
        pin = pinned_display_fields(paths.profile_dir("phase2-fox"))
        print("pin display:", json.dumps(pin, default=str))
        print("identity_health:", json.dumps(
            launched.identity_health, default=str))
        launched.page.goto(base + "/fox")
        observed = launched.page.evaluate("""async () => {
          const gl = document.createElement('canvas').getContext('webgl');
          const ext = gl ? gl.getExtension('WEBGL_debug_renderer_info') : null;
          const workerSrc = "onmessage=()=>postMessage({"
            + "platform:navigator.platform,language:navigator.language,"
            + "hc:navigator.hardwareConcurrency})";
          const w = new Worker(URL.createObjectURL(
            new Blob([workerSrc], {type: 'text/javascript'})));
          const worker = await new Promise((res) => {
            w.onmessage = (e) => res(e.data);
            w.onerror = (e) => res({error: e.message});
            w.postMessage(1);
            setTimeout(() => res({timeout: 1}), 5000);
          });
          return {
            userAgent: navigator.userAgent,
            platform: navigator.platform,
            language: navigator.language,
            timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
            screen: [screen.width, screen.height],
            avail: [screen.availWidth, screen.availHeight],
            hardwareConcurrency: navigator.hardwareConcurrency,
            maxTouchPoints: navigator.maxTouchPoints,
            webglVendor: ext ? gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) : null,
            webglRenderer: ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : null,
            worker,
          };
        }""")
        print("camoufox observed:", json.dumps(observed, default=str))
        ok &= check("pin screen = persona screen (constrained draw)",
                    pin["screen"] == {"width": 1920, "height": 1080})
        ok &= check("browser screen = pin screen",
                    observed["screen"] == [pin["screen"]["width"],
                                           pin["screen"]["height"]],
                    str(observed["screen"]))
        ok &= check("browser UA = pin UA",
                    observed["userAgent"] == pin["user_agent"])
        ok &= check("browser cores = pin cores",
                    observed["hardwareConcurrency"]
                    == pin["hardware_concurrency"])
        if observed["webglRenderer"] is None:
            print("SKIP headless GPU null (VM headless limit); "
                  "virtual-headed pin GPU proof follows")
        else:
            ok &= check("browser GPU = pin GPU",
                        observed["webglRenderer"]
                        == pin["webgl_renderer"]
                        and observed["webglVendor"]
                        == pin["webgl_vendor"],
                        "%s / %s" % (observed["webglVendor"],
                                     observed["webglRenderer"]))
        ok &= check("camoufox language/timezone custom",
                    observed["language"].startswith("de")
                    and observed["timezone"] == "Europe/Berlin")
        ok &= check("camoufox worker coherent",
                    observed["worker"].get("platform") == "Win32"
                    and observed["worker"].get("hc")
                    == observed["hardwareConcurrency"],
                    str(observed["worker"]))
    finally:
        launched.close()
    # Same pin, virtual-headed raw Camoufox: GPU three-way proof.
    from src.fingerprints.pinned import load_pinned_identity
    from camoufox.sync_api import Camoufox
    pin_dict = load_pinned_identity(paths.profile_dir("phase2-fox"))
    with Camoufox(headless="virtual", os=["windows"],
                  fingerprint=pin_dict, locale="de-DE",
                  i_know_what_im_doing=True,
                  pin_cpu_cores=True) as browser:
        page = browser.new_page()
        page.goto(base + "/foxgpu")
        gpu = page.evaluate("""() => {
          const gl = document.createElement('canvas')
            .getContext('webgl');
          if (!gl) return null;
          const ext = gl.getExtension(
            'WEBGL_debug_renderer_info');
          return {
            vendor: gl.getParameter(ext.UNMASKED_VENDOR_WEBGL),
            renderer: gl.getParameter(
              ext.UNMASKED_RENDERER_WEBGL),
            screen: [screen.width, screen.height],
            platform: navigator.platform,
          };
        }""")
    print("camoufox virtual GPU:", json.dumps(gpu, default=str))
    ok &= check("virtual browser GPU = pin GPU",
                bool(gpu) and gpu["renderer"] == pin["webgl_renderer"]
                and gpu["vendor"] == pin["webgl_vendor"],
                str(gpu))
    return ok


def main():
    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % server.server_address[1]
    ok = patchright_experiment(base)
    ok = camoufox_experiment(base) and ok
    print("RESULT:", "ALL PASS" if ok else "FAILURES PRESENT")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
