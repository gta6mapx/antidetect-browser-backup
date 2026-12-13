"""Live fingerprint leak probe for a running (drive-session) profile.

``PROBE_JS`` reads what the browser actually presents — UA, platform,
webdriver, language, timezone, screen, cores, touch, WebGL and WebRTC
ICE candidates — in a background ``about:blank`` tab so no website
sees the reads. :func:`assess_probe` compares the readback against the
stored persona (flat schema) and returns ok/warn/fail findings: this
is the whoer-60% class of bug (WebRTC leak, touch=10, UA/OS mismatch)
caught in-product, per profile, on demand.

Shape adapted from CloutFox (MIT, Copyright 2026 chienbm98 /
Cloutlab) ``src/services/browser/probe.py`` ``assess``; the persona
comparison, WebRTC candidate analysis and wording are ours.
"""

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import datetime
import re

#: Runs in a background about:blank tab; resolves after WebRTC ICE
#: gathering finishes or ~2s, whichever first. Returns plain JSON.
PROBE_JS = """async () => {
  const out = {
    ua: navigator.userAgent,
    platform: navigator.platform,
    webdriver: navigator.webdriver === true,
    language: navigator.language,
    languages: Array.from(navigator.languages || []),
    cores: navigator.hardwareConcurrency,
    device_memory: navigator.deviceMemory || null,
    touch: navigator.maxTouchPoints,
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    offset: new Date().getTimezoneOffset(),
    screen: [screen.width, screen.height],
    dpr: devicePixelRatio,
    webgl: null,
    webrtc: {candidates: [], error: null, gathering_complete: false},
  };
  try {
    const gl = document.createElement('canvas').getContext('webgl');
    if (gl) {
      const info = gl.getExtension('WEBGL_debug_renderer_info');
      out.webgl = {
        vendor: gl.getParameter(info ? info.UNMASKED_VENDOR_WEBGL : gl.VENDOR),
        renderer: gl.getParameter(info ? info.UNMASKED_RENDERER_WEBGL : gl.RENDERER),
      };
    }
  } catch (e) {}
  try {
    const pc = new RTCPeerConnection(
      {iceServers: [{urls: 'stun:stun.l.google.com:19302'}]});
    pc.createDataChannel('probe');
    await new Promise((resolve) => {
      const done = (complete) => {
        out.webrtc.gathering_complete = !!complete;
        if (!complete && !out.webrtc.error)
          out.webrtc.error = 'ice gathering timed out';
        try { pc.close(); } catch (e) {} resolve(); };
      const timer = setTimeout(() => done(false), 2000);
      pc.onicecandidate = (ev) => {
        if (!ev.candidate) { clearTimeout(timer); done(true); return; }
        if (out.webrtc.candidates.length < 20)
          out.webrtc.candidates.push(ev.candidate.candidate);
      };
      pc.createOffer().then((o) => pc.setLocalDescription(o))
        .catch((e) => { clearTimeout(timer);
          out.webrtc.error = String(e && e.message || e).slice(0, 200);
          done(false); });
    });
  } catch (e) {
    out.webrtc.error = String(e && e.message || e).slice(0, 200);
  }
  return out;
}"""

_OS_NAMES = {"windows": "Windows", "macos": "macOS", "linux": "Linux"}
_SOFTWARE_GL = ("swiftshader", "llvmpipe", "softpipe", "software",
                "basic render")
_GL_HINTS = {
    "windows": ("direct3d", "d3d11", "d3d9"),
    "macos": ("apple m", "apple gpu", "metal"),
    "linux": ("mesa", "llvmpipe"),
}
_IP_RE = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    r"|\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")


def _ua_os(ua: str):
    if "Windows" in ua:
        return "windows"
    if "Macintosh" in ua or "Mac OS X" in ua:
        return "macos"
    if "Linux" in ua or "X11" in ua:
        return "linux"
    return None


def _platform_os(platform: str):
    p = (platform or "").lower()
    if p.startswith("win"):
        return "windows"
    if p.startswith("mac"):
        return "macos"
    if p.startswith("linux") or p.startswith("x11"):
        return "linux"
    return None


def _same_zone(a: str, b: str) -> bool:
    """True only for zones equivalent all year (M8).

    Equal UTC offset *now* is not equivalence: Europe/Berlin and
    Africa/Algiers agree in winter and diverge under DST. Compare
    offsets across a full year of sample dates.
    """
    if a == b:
        return True
    try:
        from zoneinfo import ZoneInfo
        za, zb = ZoneInfo(a), ZoneInfo(b)
        year = datetime.datetime.now(datetime.timezone.utc).year
        for month in range(1, 13):
            for day in (1, 15, 28):
                moment = datetime.datetime(
                    year, month, day, 12,
                    tzinfo=datetime.timezone.utc)
                if (moment.astimezone(za).utcoffset()
                        != moment.astimezone(zb).utcoffset()):
                    return False
        return True
    except Exception:
        return False


def parse_webrtc_candidates(candidates) -> dict:
    """Summarize ICE candidate strings: types + exposed IPs.

    Host candidates carrying a real IP (not an mDNS ``.local`` name)
    expose the machine's LAN address to any site; srflx candidates
    expose the UDP exit IP, which bypasses an HTTP/SOCKS proxy unless
    WebRTC is policy-blocked.
    """
    types, host_ips, srflx_ips = [], [], []
    relay_ips, prflx_ips = [], []
    for cand in candidates or []:
        text = str(cand)
        m = re.search(r"\btyp\s+(\w+)", text)
        ctype = m.group(1) if m else "unknown"
        if ctype not in types:
            types.append(ctype)
        # Only the connection-address field counts: an srflx candidate
        # also carries raddr (the local address) which is not the
        # exposed exit IP. Format: candidate:<foundation> <component>
        # <protocol> <priority> <address> <port> typ <type> ...
        parts = text.split()
        address = parts[4] if len(parts) > 4 else ""
        ips = [ip for ip in _IP_RE.findall(address)
               if ip and not address.endswith(".local")]
        if ctype == "host":
            host_ips.extend(ips)
        elif ctype == "srflx":
            srflx_ips.extend(ips)
        elif ctype == "relay":
            relay_ips.extend(ips)
        elif ctype == "prflx":
            prflx_ips.extend(ips)
    return {"types": types,
            "host_ips": sorted(set(host_ips)),
            "srflx_ips": sorted(set(srflx_ips)),
            "relay_ips": sorted(set(relay_ips)),
            "prflx_ips": sorted(set(prflx_ips)),
            "count": len(candidates or [])}


def assess_probe(probe: dict, persona: dict) -> dict:
    """Compare a probe readback with the persona; pure function.

    Returns ``{"status": ok|warn|fail, "items": [{check, status,
    detail}], "probe": <readback>, "webrtc": <candidate summary>}``.
    """
    if not isinstance(probe, dict):
        probe = {}
    if not isinstance(persona, dict):
        persona = {}
    os_type = str(persona.get("os") or "windows").lower()
    if os_type not in _OS_NAMES:
        os_type = "windows"
    engine = str(persona.get("engine") or "camoufox").lower()
    items = []

    def add(check, status, detail=""):
        items.append({"check": check, "status": status,
                      "detail": str(detail)[:300]})

    # webdriver flag
    if probe.get("webdriver"):
        add("webdriver", "fail", "navigator.webdriver is true")
    else:
        add("webdriver", "ok")

    # UA vs persona OS + engine family
    ua = str(probe.get("ua") or "")
    got_os = _ua_os(ua)
    if got_os == os_type:
        add("user_agent", "ok", ua)
    else:
        add("user_agent", "fail",
            "expected %s UA, got %s" % (_OS_NAMES[os_type], ua or "?"))
    firefox = "Firefox/" in ua and "Chrome/" not in ua
    chrome = "Chrome/" in ua
    want_chrome = engine in ("patchright", "chromium", "chrome")
    if (want_chrome and chrome) or (not want_chrome and firefox):
        add("engine", "ok", engine)
    else:
        add("engine", "fail",
            "persona engine %s but UA presents %s"
            % (engine, "Chrome" if chrome else "Firefox" if firefox
               else "unknown"))
    persona_ua = str(persona.get("user_agent") or "")
    if persona_ua and ua and _ua_os(persona_ua) not in (None, got_os):
        add("persona_ua", "warn",
            "stored persona UA OS differs from live UA OS")

    # platform
    platform = str(probe.get("platform") or "")
    if _platform_os(platform) == os_type:
        add("platform", "ok", platform)
    else:
        add("platform", "fail",
            "expected %s platform, got %r" % (_OS_NAMES[os_type], platform))

    # touch: desktop product — persona touch_points is 0
    touch = probe.get("touch")
    want_touch = persona.get("touch_points")
    if touch is None:
        add("touch", "warn", "maxTouchPoints not reported")
    elif isinstance(touch, int) and touch > 0 and not want_touch:
        add("touch", "fail",
            "maxTouchPoints=%d on a desktop persona (expected 0)" % touch)
    else:
        add("touch", "ok", str(touch))

    # timezone vs persona
    tz = str(probe.get("timezone") or "")
    want_tz = str(persona.get("timezone") or "")
    if want_tz and tz:
        if _same_zone(tz, want_tz):
            add("timezone", "ok", tz)
        else:
            add("timezone", "fail",
                "expected %s, browser reports %s" % (want_tz, tz))
    elif tz:
        add("timezone", "ok", tz)
    else:
        add("timezone", "warn", "timezone not reported")

    # language vs persona locale
    language = str(probe.get("language") or "")
    locale = str(persona.get("locale") or "")
    if locale and language:
        if language.lower() == locale.lower() or \
                language.split("-")[0].lower() == locale.split("-")[0].lower():
            add("language", "ok", language)
        else:
            add("language", "warn",
                "persona locale %s, browser language %s"
                % (locale, language))
    elif language:
        add("language", "ok", language)
    else:
        add("language", "warn", "language not reported")

    # WebGL renderer OS hints / software rendering
    gl = probe.get("webgl") or {}
    renderer = str(gl.get("renderer") or "")
    lowered = renderer.lower()
    if not renderer:
        add("webgl", "warn", "no WebGL renderer readable")
    elif any(s in lowered for s in _SOFTWARE_GL):
        add("webgl", "warn", "software renderer: %s" % renderer)
    elif any(hint in lowered
             for other, hints in _GL_HINTS.items() if other != os_type
             for hint in hints):
        add("webgl", "fail",
            "renderer contradicts %s persona: %s"
            % (_OS_NAMES[os_type], renderer))
    else:
        add("webgl", "ok", renderer)

    # screen vs persona (warn only: real window/display can differ)
    screen = probe.get("screen")
    if not (isinstance(screen, (list, tuple)) and len(screen) >= 2):
        screen = [0, 0]
    want_screen = persona.get("screen") or {}
    if not isinstance(want_screen, dict):
        want_screen = {}
    try:
        screen_w, screen_h = int(screen[0] or 0), int(screen[1] or 0)
    except (TypeError, ValueError):
        screen_w = screen_h = 0
    if screen_w and want_screen.get("width"):
        try:
            want_w = int(want_screen["width"])
            want_h = int(want_screen.get("height") or 0)
        except (TypeError, ValueError):
            want_w = want_h = 0
        if screen_w == want_w and screen_h == want_h:
            add("screen", "ok", "%sx%s" % (screen_w, screen_h))
        else:
            add("screen", "warn",
                "persona screen %sx%s, browser reports %sx%s"
                % (want_screen.get("width"), want_screen.get("height"),
                   screen_w, screen_h))
    elif screen_w:
        add("screen", "ok", "%sx%s" % (screen_w, screen_h))
    else:
        add("screen", "warn", "screen not reported")

    # cores vs persona
    cores = probe.get("cores")
    want_cores = persona.get("hardware_concurrency")
    try:
        want_cores_int = int(want_cores) if want_cores else None
    except (TypeError, ValueError):
        want_cores_int = None
    if isinstance(cores, int) and want_cores_int \
            and cores != want_cores_int:
        add("cores", "warn",
            "persona hardware_concurrency %s, browser reports %s"
            % (want_cores, cores))
    elif cores:
        add("cores", "ok", str(cores))
    else:
        add("cores", "warn", "hardwareConcurrency not reported")

    # WebRTC leak analysis
    webrtc_raw = probe.get("webrtc")
    if not isinstance(webrtc_raw, dict):
        webrtc_raw = {}
    webrtc = parse_webrtc_candidates(webrtc_raw.get("candidates"))
    proxy = persona.get("proxy")
    exposed = sorted(set(webrtc["srflx_ips"] + webrtc["prflx_ips"]))
    exit_ip = None
    if isinstance(proxy, dict):
        exit_ip = proxy.get("exit_ip") or proxy.get("exitIp")
    exit_ip = exit_ip or persona.get("exit_ip")
    if webrtc["host_ips"]:
        add("webrtc", "fail",
            "host candidate exposes local IP(s) %s"
            % ", ".join(webrtc["host_ips"]))
    elif exposed and proxy and exit_ip and \
            set(exposed) != {str(exit_ip)}:
        add("webrtc", "fail",
            "srflx/prflx UDP exit %s differs from proxy exit %s — "
            "WebRTC leak" % (", ".join(exposed), exit_ip))
    elif exposed and proxy and exit_ip:
        add("webrtc", "ok",
            "srflx/prflx exit matches proxy exit %s" % exit_ip)
    elif exposed and proxy:
        add("webrtc", "warn",
            "srflx/prflx candidate exposes UDP exit IP %s — verify "
            "it equals the proxy exit (check_profile_ip); a "
            "different IP is a WebRTC leak" % ", ".join(exposed))
    elif webrtc["count"]:
        add("webrtc", "ok",
            "candidate types: %s" % ", ".join(webrtc["types"]))
    elif webrtc_raw.get("gathering_complete") is True or (
            "gathering_complete" not in webrtc_raw
            and not webrtc_raw.get("error")
            and "candidates" in webrtc_raw):
        # Legacy readbacks without the completion flag: error=None
        # was the old completion signal. New probes always carry
        # gathering_complete, so a timed-out/STUN-unreachable
        # gathering warns below instead of reading as blocked.
        add("webrtc", "ok",
            "no ICE candidates (WebRTC blocked/disabled)")
    else:
        add("webrtc", "warn",
            "no ICE candidates but gathering did not complete "
            "(%s) — WebRTC state unverified, not proven blocked"
            % (webrtc_raw.get("error") or "probe incomplete"))

    worst = "ok"
    for item in items:
        if item["status"] == "fail":
            worst = "fail"
        elif item["status"] == "warn" and worst == "ok":
            worst = "warn"
    return {"status": worst, "items": items, "probe": probe,
            "webrtc": webrtc}
