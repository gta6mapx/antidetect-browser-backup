#!/usr/bin/env python3
"""Real-browser readback experiment (round 2, lane E).

Launches Patchright Chromium with a Windows persona on this (Linux)
host, installs the consolidated identity injection exactly as the
engine does, and reads back navigator / screen / userAgentData /
battery / codecs / canvas twice, plus the request headers a local
server actually receives. Persona values must win everywhere and
canvas output must be bit-stable across reads.

Run: .venv/bin/python tests/manual_patchright_readback.py
Exit code 0 iff every check passes.
"""
import http.server
import json
import os
import sys
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("ANTIDETECT_HOME", "/tmp/antidetect-lane-e")

import src._vendor  # noqa: F401,E402
from src.engines.patchright_engine import (  # noqa: E402
    _ensure_node,
    build_context_kwargs,
    chromium_executable,
    installed_chromium_version,
)
from src.fingerprint.injection import (  # noqa: E402
    install_consolidated_injection,
    readback_probe,
)
from src.fingerprints.generator import generate_persona  # noqa: E402

READ = """async () => {
  const mkCanvas = () => {
    const cv = document.createElement('canvas');
    cv.width = 200; cv.height = 50;
    const x = cv.getContext('2d');
    x.fillStyle = '#123456'; x.fillRect(0, 0, 200, 50);
    x.font = '16px Arial'; x.fillStyle = '#fff';
    x.fillText('lane-e', 4, 20);
    return cv;
  };
  const cv = mkCanvas();
  const batt1 = await navigator.getBattery();
  const batt2 = await navigator.getBattery();
  const he = await navigator.userAgentData.getHighEntropyValues(
    ['platform', 'platformVersion', 'architecture', 'bitness', 'model',
     'uaFullVersion', 'fullVersionList', 'formFactors']);
  const v = document.createElement('video');
  const a = document.createElement('audio');
  const gl = document.createElement('canvas').getContext('webgl');
  const dbg = gl.getExtension('WEBGL_debug_renderer_info');
  let illegal = null;
  try {
    Object.getOwnPropertyDescriptor(
      Object.getPrototypeOf(navigator), 'platform').get.call({});
  } catch (e) { illegal = e.name; }
  return {
    userAgent: navigator.userAgent,
    appVersion: navigator.appVersion,
    platform: navigator.platform,
    vendor: navigator.vendor,
    productSub: navigator.productSub,
    language: navigator.language,
    languages: Array.from(navigator.languages),
    hardwareConcurrency: navigator.hardwareConcurrency,
    deviceMemory: navigator.deviceMemory,
    maxTouchPoints: navigator.maxTouchPoints,
    doNotTrack: navigator.doNotTrack,
    oscpu: typeof navigator.oscpu,
    webdriver: navigator.webdriver,
    screen: {width: screen.width, height: screen.height,
             availWidth: screen.availWidth,
             availHeight: screen.availHeight,
             availTop: screen.availTop, availLeft: screen.availLeft,
             colorDepth: screen.colorDepth},
    devicePixelRatio: window.devicePixelRatio,
    userAgentData: {brands: navigator.userAgentData.brands,
                    mobile: navigator.userAgentData.mobile,
                    platform: navigator.userAgentData.platform,
                    highEntropy: he},
    battery: {charging: batt1.charging, level: batt1.level,
              chargingTime: batt1.chargingTime,
              dischargingTime: String(batt1.dischargingTime),
              sameObject: batt1 === batt2,
              isBatteryManager: batt1 instanceof BatteryManager,
              hasAddEventListener:
                typeof batt1.addEventListener === 'function',
              onlevelchange: batt1.onlevelchange},
    codecs: {h264: v.canPlayType('video/mp4; codecs="avc1.42E01E"'),
             webm: v.canPlayType('video/webm; codecs="vp9"'),
             mp3: a.canPlayType('audio/mpeg'),
             msH264: MediaSource.isTypeSupported(
               'video/mp4; codecs="avc1.640028"')},
    mediaCap: await navigator.mediaCapabilities.decodingInfo({
      type: 'file',
      video: {contentType: 'video/mp4; codecs="avc1.640028"',
              width: 1920, height: 1080, bitrate: 5000000,
              framerate: 30}}),
    webgl: {vendor: gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL),
            renderer: gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL)},
    intl: {locale: Intl.DateTimeFormat().resolvedOptions().locale,
           timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
           stableCtor: Intl.DateTimeFormat === Intl.DateTimeFormat},
    ownPlatform: navigator.hasOwnProperty('platform'),
    ownScreenWidth: screen.hasOwnProperty('width'),
    platformGetterToString: Object.getOwnPropertyDescriptor(
      Object.getPrototypeOf(navigator), 'platform').get.toString(),
    getParameterToString:
      WebGLRenderingContext.prototype.getParameter.toString(),
    illegalInvocation: illegal,
    canvas1: cv.toDataURL(),
    canvas2: cv.toDataURL(),
    canvasFresh: mkCanvas().toDataURL(),
  };
}"""


def main():
    _ensure_node()
    version = installed_chromium_version()
    print("installed chromium:", version)
    persona = generate_persona("lane-e-probe", os="windows",
                               engine="chromium")
    persona.update({
        "locale": "de-DE", "timezone": "Europe/Berlin",
        "screen": {"width": 2560, "height": 1440},
        "viewport": {"width": 2560, "height": 1360},
        "hardware_concurrency": 12,
    })
    print("persona UA:", persona["user_agent"])
    print("persona screen:", persona["screen"],
          "webgl:", persona["webgl_vendor"], "/", persona["webgl_renderer"])

    seen_headers = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen_headers.clear()
            seen_headers.update({k.lower(): v for k, v in self.headers.items()})
            # Inline script runs at parse time: proves document_start
            # main-world delivery, not just post-load injection.
            body = (b"<html><head><title>x</title><script>"
                    b"document.title=navigator.platform+'|'+screen.width"
                    b"+'|'+navigator.language</script></head>ok</html>")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = "http://127.0.0.1:%d/" % server.server_address[1]

    from patchright.sync_api import sync_playwright
    kwargs = build_context_kwargs(persona, headless=True)
    kwargs.pop("user_data_dir")
    print("extra_http_headers:", kwargs.get("extra_http_headers"))
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=True, executable_path=chromium_executable())
        context = browser.new_context(**{
            k: v for k, v in kwargs.items()
            if k not in ("headless", "executable_path", "args")})
        install_consolidated_injection(context, persona)
        page = context.new_page()
        page.goto(url)
        early_title = page.title()
        # Read in the MAIN world via CDP: Patchright page.evaluate is
        # an isolated world and would flatter the result.
        cdp = context.new_cdp_session(page)

        def main_world_read():
            result = cdp.send("Runtime.evaluate", {
                "expression": "(" + READ + ")()",
                "returnByValue": True, "awaitPromise": True})
            if result.get("exceptionDetails"):
                raise RuntimeError(str(result["exceptionDetails"])[:500])
            return result["result"]["value"]

        first = main_world_read()
        second = main_world_read()
        probe = readback_probe(page, persona)
        browser.close()
    server.shutdown()

    canvas = {k: first.pop(k) for k in ("canvas1", "canvas2", "canvasFresh")}
    for k in ("canvas1", "canvas2", "canvasFresh"):
        second.pop(k)
    print(json.dumps(first, indent=1))
    print("wire headers:", json.dumps(
        {k: seen_headers.get(k) for k in
         ("user-agent", "sec-ch-ua", "sec-ch-ua-mobile",
          "sec-ch-ua-platform", "accept-language")}, indent=1))
    print("early inline-script title:", early_title)
    print("readback drift:", probe["drift"])

    checks = [
        ("UA is persona", first["userAgent"] == persona["user_agent"]),
        ("platform Win32", first["platform"] == "Win32"),
        ("language de-DE", first["language"] == "de-DE"),
        ("languages expanded",
         first["languages"] == ["de-DE", "de", "en-US", "en"]),
        ("screen persona", first["screen"]["width"] == 2560
         and first["screen"]["height"] == 1440
         and first["screen"]["availHeight"] == 1400),
        ("touch 0", first["maxTouchPoints"] == 0),
        ("cores persona", first["hardwareConcurrency"] == 12),
        ("uaData platform Windows",
         first["userAgentData"]["platform"] == "Windows"),
        ("uaData Google Chrome brand", any(
            b["brand"] == "Google Chrome"
            for b in first["userAgentData"]["brands"])),
        ("uaData full version = UA build",
         first["userAgentData"]["highEntropy"]["uaFullVersion"]
         in persona["user_agent"]),
        ("battery BatteryManager singleton",
         first["battery"]["isBatteryManager"]
         and first["battery"]["sameObject"]
         and first["battery"]["hasAddEventListener"]),
        ("codecs probably/true",
         first["codecs"]["h264"] == "probably"
         and first["codecs"]["msH264"] is True
         and first["mediaCap"]["supported"] is True),
        ("webgl renderer persona",
         first["webgl"]["renderer"] == persona["webgl_renderer"]),
        ("intl locale/tz persona",
         first["intl"]["locale"] == "de-DE"
         and first["intl"]["timeZone"] == "Europe/Berlin"),
        ("no own-property descriptors",
         first["ownPlatform"] is False
         and first["ownScreenWidth"] is False),
        ("native getter toString",
         "[native code]" in first["platformGetterToString"]),
        ("native getParameter toString",
         first["getParameterToString"]
         == "function getParameter() { [native code] }"),
        ("illegal invocation throws",
         first["illegalInvocation"] == "TypeError"),
        ("canvas stable same element",
         canvas["canvas1"] == canvas["canvas2"]),
        ("canvas stable fresh identical",
         canvas["canvas1"] == canvas["canvasFresh"]),
        ("readback twice identical", first == second),
        ("readback probe no drift", probe["drift"] == {}),
        ("wire sec-ch-ua Google Chrome",
         "Google Chrome" in (seen_headers.get("sec-ch-ua") or "")),
        ("wire sec-ch-ua-platform Windows",
         seen_headers.get("sec-ch-ua-platform") == '"Windows"'),
        ("wire accept-language full list",
         seen_headers.get("accept-language")
         == "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7"),
        ("document_start main-world delivery",
         early_title == "Win32|2560|de-DE"),
    ]
    failed = 0
    for name, ok in checks:
        print(("PASS " if ok else "FAIL ") + name)
        failed += 0 if ok else 1
    print("%d/%d checks passed" % (len(checks) - failed, len(checks)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
