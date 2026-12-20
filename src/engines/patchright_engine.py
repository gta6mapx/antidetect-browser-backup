"""Patchright engine: patched Playwright driver on stock Chromium.

What patchright does and does not do (see ``src/engines/README.md``):

* DOES hide automation tells at the protocol/driver layer
  (``navigator.webdriver`` is false out of the box, no ``cdc_`` keys,
  no ``--enable-automation`` flag, Console API disabled by design).
* does NOT spoof fingerprints — canvas/WebGL/audio/font/TLS signals stay
  stock Chromium. Fingerprint *coherence* (UA/platform/timezone/locale
  agreeing with each other) is our consistency layer's job, driven by the
  persona.

Two gaps the engine closes explicitly, because the defaults leak:

1. The default headless UA contains a ``HeadlessChrome`` token, so the
   persona's ``user_agent`` is ALWAYS injected via the context
   ``user_agent`` option (never rely on the browser default).
2. ``navigator.platform`` is not settable via ``new_context()`` options,
   so a tiny init script redefines it from the persona on every page of
   every context we open.

Kwargs-building is factored into :func:`build_context_kwargs`,
unit-testable without launching.
"""

import src._vendor  # noqa: F401  (must be first: enables vendored imports)

import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time

from src import paths as _paths
from src.engines.base import Engine

_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)\.(\d+)")

#: Playwright-style proxy types accepted by patchright context options.
_PROXY_TYPES = {"http", "https", "socks5", "socks4"}

#: Snapshot of the Patchright driver's own ``disabledFeatures`` list
#: (chromiumSwitches.ts in the vendored bundle). Chromium keeps only
#: the LAST ``--disable-features`` switch, and the driver puts its
#: switch before user ``args`` — so a bare
#: ``--disable-features=DnsOverHttps,AsyncDns`` from us silently
#: re-enables every driver-disabled feature (MediaRouter /
#: DialMediaRouteProvider LAN discovery included). Our flag must
#: therefore carry the driver's list merged with ours.
#: :func:`_driver_disabled_features` re-reads the list from the
#: vendored bundle so a driver update cannot drift past this
#: snapshot; the snapshot is only the fallback when the bundle is
#: unreadable.
_FALLBACK_DRIVER_DISABLED_FEATURES = (
    "AvoidUnnecessaryBeforeUnloadCheckSync",
    "DestroyProfileOnBrowserClose",
    "DialMediaRouteProvider",
    "GlobalMediaControls",
    "HttpsUpgrades",
    "LensOverlay",
    "MediaRouter",
    "PaintHolding",
    "ThirdPartyStoragePartitioning",
    "BlockOriginHeaderModificationOnRedirect",
    "Translate",
    "AutoDeElevate",
    "OptimizationHints",
    "msForceBrowserSignIn",
    "msEdgeUpdateLaunchServicesPreferredVersion",
)

_DRIVER_DISABLED_FEATURES_CACHE = None


def _driver_disabled_features() -> tuple:
    """The Patchright driver's disabled-feature list (cached).

    Parsed from the vendored driver's ``coreBundle.js``
    (``disabledFeatures = [...]`` in chromiumSwitches) so the merge
    in :func:`_with_disabled_features` tracks the shipped driver.
    Falls back to :data:`_FALLBACK_DRIVER_DISABLED_FEATURES` when
    the bundle cannot be read or parsed. Never raises.
    """
    global _DRIVER_DISABLED_FEATURES_CACHE
    if _DRIVER_DISABLED_FEATURES_CACHE is not None:
        return _DRIVER_DISABLED_FEATURES_CACHE
    features = _FALLBACK_DRIVER_DISABLED_FEATURES
    try:
        import patchright
        bundle = os.path.join(
            os.path.dirname(os.path.abspath(patchright.__file__)),
            "driver", "package", "lib", "coreBundle.js")
        with open(bundle, encoding="utf-8", errors="ignore") as fh:
            text = fh.read()
        match = re.search(
            r"disabledFeatures\s*=\s*\[(.*?)\]\.filter\(Boolean\)",
            text, re.S)
        if match:
            parsed = tuple(dict.fromkeys(
                re.findall(r'"([A-Za-z0-9_]+)"', match.group(1))))
            # Sanity: a parse that lost MediaRouter is not the
            # driver's list; keep the snapshot instead.
            if "MediaRouter" in parsed and len(parsed) >= 5:
                features = parsed
    except Exception:
        pass
    _DRIVER_DISABLED_FEATURES_CACHE = features
    return features


def _with_disabled_features(args, extra) -> list:
    """Return ``args`` with ONE merged ``--disable-features`` switch.

    Merges the driver's disabled-feature list, any
    ``--disable-features`` already present in ``args``, and
    ``extra`` (deduplicated, driver order first). Chromium honours
    only the last such switch, so emitting ours alone would clobber
    the driver's (see :data:`_FALLBACK_DRIVER_DISABLED_FEATURES`).
    """
    merged = list(_driver_disabled_features())
    rest = []
    for arg in args or []:
        if arg == "--disable-features" or \
                arg.startswith("--disable-features="):
            value = arg.split("=", 1)[1] if "=" in arg else ""
            for name in value.split(","):
                name = name.strip()
                if name and name not in merged:
                    merged.append(name)
        else:
            rest.append(arg)
    for name in extra or ():
        if name not in merged:
            merged.append(name)
    rest.append("--disable-features=" + ",".join(merged))
    return rest


def _registry_root() -> str:
    """Browser registry root patchright installs into / resolves from.

    Matches Playwright's own platform-specific cache location:
    Windows -> %LOCALAPPDATA%\\ms-playwright,
    macOS -> ~/Library/Caches/ms-playwright,
    Linux -> ~/.cache/ms-playwright.
    """
    env = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
    if env == "0":
        # L7: Playwright package-dir mode.
        try:
            import patchright
            return os.path.join(
                os.path.dirname(os.path.abspath(patchright.__file__)),
                "driver", "package", ".local-browsers")
        except Exception:
            pass
    if env:
        return env
    home = os.path.expanduser("~")
    if os.name == "nt":
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            return os.path.join(local_app_data, "ms-playwright")
        return os.path.join(home, "AppData", "Local", "ms-playwright")
    if sys.platform == "darwin":
        return os.path.join(home, "Library", "Caches", "ms-playwright")
    return os.path.join(home, ".cache", "ms-playwright")


def _chromium_revision():
    """Return the Chromium build revision pinned by vendored patchright.

    Read from the vendored driver's own ``browsers.json`` (the same pin
    ``patchright install chromium`` downloads), so this can never drift
    from what the driver expects. Returns None when unreadable.
    """
    try:
        import patchright
        browsers_json = os.path.join(
            os.path.dirname(os.path.abspath(patchright.__file__)),
            "driver", "package", "browsers.json",
        )
        with open(browsers_json, encoding="utf-8") as fh:
            data = json.load(fh)
        for entry in data.get("browsers", []):
            if entry.get("name") == "chromium":
                revision = entry.get("revision")
                return str(revision) if revision else None
    except Exception:
        pass
    return None


def chromium_executable():
    """Return the path of the Chromium binary patchright would launch.

    Searches the pinned ``chromium-<revision>`` folder under the registry
    root for the known executable layouts. Returns None when not found.
    Never downloads, never raises.
    """
    revision = _chromium_revision()
    if not revision:
        return None
    root = _registry_root()
    if os.name == "nt":
        candidates = (
            os.path.join(root, "chromium-%s" % revision,
                         "chrome-win64", "chrome.exe"),
            os.path.join(root, "chromium-%s" % revision,
                         "chrome-win", "chrome.exe"),
        )
    elif sys.platform == "darwin":
        candidates = (
            os.path.join(root, "chromium-%s" % revision,
                         "chrome-mac", "Chromium.app",
                         "Contents", "MacOS", "Chromium"),
        )
    else:
        candidates = (
            os.path.join(root, "chromium-%s" % revision,
                         "chrome-linux64", "chrome"),
            os.path.join(root, "chromium-%s" % revision,
                         "chrome-linux", "chrome"),
        )
    for path in candidates:
        try:
            if os.path.isfile(path) and os.access(path, os.X_OK):
                return path
        except Exception:
            continue
    return None


_VERSION_CACHE = {}


def installed_chromium_version():
    """Return ``(major, full)`` of the installed Patchright Chromium, or None.

    Resolution: run the resolved Chromium binary with ``--version`` and
    parse the dotted version (e.g. ``"Google Chrome for Testing
    153.0.8010.12"`` -> ``(153, "153.0.8010.12")``).

    ``None`` means "not installed or version unknown" — callers must
    treat it as unknown, never as a failure. Never downloads, never
    raises.
    """
    exe = chromium_executable()
    if not exe:
        return None
    try:
        cache_key = (exe, os.path.getmtime(exe))
    except OSError:
        cache_key = (exe, None)
    if cache_key in _VERSION_CACHE:
        return _VERSION_CACHE[cache_key]
    try:
        proc = subprocess.run(
            [exe, "--version"],
            capture_output=True, text=True, timeout=10,
        )
    except Exception:
        return None
    try:
        output = (proc.stdout or "") + " " + (proc.stderr or "")
        match = _VERSION_RE.search(output)
        if not match:
            return None
        full = match.group(0)
        result = (int(match.group(1)), full)
        _VERSION_CACHE[cache_key] = result
        return result
    except Exception:
        return None


def chromium_binary_present() -> bool:
    """Return True if a Chromium build usable by patchright is installed.

    No download is attempted.
    """
    return chromium_executable() is not None


_ENSURE_LOCK = threading.Lock()


def ensure_chromium_binary() -> bool:
    """Download the Patchright Chromium binary if missing.

    L7: one install under a lock (concurrent ensures used to run
    two 1800s installs); the full Chromium build is what
    chromium_executable() resolves, so no separate headless-shell
    install. Returns True when a usable binary exists afterwards.
    """
    if chromium_binary_present():
        return True
    with _ENSURE_LOCK:
        if chromium_binary_present():
            return True
        # F15: cross-process install lock too (second dashboard).
        from src.profiles.locks import cross_process_lock
        with cross_process_lock(
                "patchright-install",
                present=chromium_binary_present):
            if chromium_binary_present():
                return True
            try:
                subprocess.run(
                    [sys.executable, "-m", "patchright", "install",
                     "chromium"],
                    check=False, capture_output=True, timeout=1800,
                )
            except Exception:
                pass
            return chromium_binary_present()


def install_platform_spoof(context, platform: str) -> None:
    """Install best-effort ``navigator.platform`` spoofing on a context.

    Patchright 1.63.0 disables the CDP-backed ``add_init_script`` mechanism
    (its anti-detection patches avoid ``Runtime.enable``-adjacent calls), so
    init scripts are silently dropped. This installs the next-best thing:

    * every existing and future page gets the spoof injected via
      ``page.evaluate`` as soon as the page object exists, and
    * it is re-injected on every frame navigation (a navigation creates a
      fresh JS execution context, which drops the override).

    Known limitation: scripts that read ``navigator.platform`` at
    ``document_start`` — before our post-navigation ``evaluate`` runs — may
    still observe the host platform. For maximum safety, match the persona
    OS to the host OS, or use the Camoufox engine (C++-level spoofing) for
    cross-OS personas. Documented in :mod:`src.engines` README.
    """
    script = platform_spoof_script(platform)

    def _spoof(page) -> None:
        try:
            page.evaluate(script)
        except Exception:
            pass

        def _on_navigated(frame) -> None:
            try:
                if frame == page.main_frame:
                    page.evaluate(script)
            except Exception:
                pass

        try:
            page.on("framenavigated", _on_navigated)
        except Exception:
            pass

    try:
        for existing in context.pages:
            _spoof(existing)
    except Exception:
        pass
    try:
        context.on("page", _spoof)
    except Exception:
        pass


def platform_spoof_script(platform: str) -> str:
    """Return the JS snippet that spoofs ``navigator.platform``.

    Injected via :func:`install_platform_spoof` (page-level ``evaluate`` +
    re-injection on navigation), because patchright's ``add_init_script``
    is a no-op in this build. ``json.dumps`` keeps the value safely quoted.
    """
    return (
        "Object.defineProperty(navigator, 'platform', "
        "{get: () => %s});" % json.dumps(str(platform))
    )


def _normalize_geolocation(geo) -> dict:
    """Normalize a persona geolocation dict to Playwright format.

    Accepts ``{'latitude', 'longitude'}`` (optionally ``'accuracy'``) or
    the ``{'lat', 'lng'}`` aliases.

    Raises:
        ValueError: If the dict is missing coordinates or they are not
            numeric.
    """
    lat = geo.get("latitude", geo.get("lat"))
    lng = geo.get("longitude", geo.get("lng"))
    if lat is None or lng is None:
        raise ValueError(
            "persona geolocation needs latitude/longitude (or lat/lng), "
            "got %r" % (geo,)
        )
    try:
        lat, lng = float(lat), float(lng)
    except (TypeError, ValueError):
        raise ValueError(
            "persona geolocation coordinates must be numeric, got %r" % (geo,)
        )
    result = {"latitude": lat, "longitude": lng}
    if geo.get("accuracy") is not None:
        result["accuracy"] = float(geo["accuracy"])
    return result


def _validate_proxy_host(host) -> str:
    """Return the URL host form of a proxy host, or raise ValueError.

    The server string is built as ``type://host:port``, so an
    unvalidated host can retarget the proxy (and its credentials)
    to another server: ``good.example@evil.example`` parses as
    userinfo + host ``evil.example``, ``evil.example/path`` drops
    the port into the path, ``evil.example:1234`` smuggles a port.
    Only a plain hostname, IPv4, or IPv6 literal (bare or bracketed)
    is accepted; anything with URL delimiters is rejected, never
    sanitised into a different destination. The host value is not
    echoed in errors (it may itself contain pasted credentials).
    """
    if not isinstance(host, str):
        raise ValueError("invalid proxy host: expected a hostname or "
                         "IP literal string")
    host = host.strip()
    if not host or len(host) > 253:
        raise ValueError("invalid proxy host: empty or too long")
    if host.startswith("[") or host.endswith("]"):
        if not (host.startswith("[") and host.endswith("]")):
            raise ValueError("invalid proxy host: unbalanced brackets")
        inner = host[1:-1]
        try:
            return "[%s]" % ipaddress.IPv6Address(inner)
        except ValueError:
            raise ValueError(
                "invalid proxy host: bracketed host is not an "
                "IPv6 literal")
    if ":" in host:
        # Bare IPv6 literal (L3) — and only that: "host:port" here
        # would smuggle a second port past the validated one.
        try:
            return "[%s]" % ipaddress.IPv6Address(host)
        except ValueError:
            raise ValueError(
                "invalid proxy host: ':' is only allowed in an "
                "IPv6 literal")
    # Hostname / IPv4: letters (incl. IDN), digits, '-', '_', '.'
    # only. This excludes every URL delimiter (@ / ? # \\ % and
    # whitespace/control), so the built URL cannot be retargeted.
    if any(not (char.isalnum() or char in "-_.") for char in host):
        raise ValueError("invalid proxy host: illegal character")
    labels = host[:-1].split(".") if host.endswith(".") \
        else host.split(".")
    if any(not label or len(label) > 63 for label in labels):
        raise ValueError("invalid proxy host: empty or over-long label")
    return host


def _validate_proxy_port(port) -> int:
    """Return the proxy port as an int in 1..65535, or raise.

    A string port like ``"8080@evil.example"`` would otherwise
    retarget ``type://host:8080@evil.example`` to ``evil.example``
    with the real host as userinfo.
    """
    if isinstance(port, bool):
        raise ValueError("invalid proxy port: %r" % (port,))
    if isinstance(port, str):
        port = port.strip()
        if not port.isdigit():
            raise ValueError("invalid proxy port: %r" % (port,))
        port = int(port)
    if not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError("invalid proxy port: %r" % (port,))
    return port


def _playwright_proxy(proxy):
    """Convert a ProxyManager-style proxy dict to Playwright's proxy option.

    Returns None when ``proxy`` is falsy.

    Raises:
        ValueError: On an unsupported proxy type, or an invalid
            host/port (see :func:`_validate_proxy_host`).
    """
    if not proxy:
        return None
    if not isinstance(proxy, dict):
        raise ValueError("invalid proxy: expected a dict")
    ptype = str(proxy.get("type", "http")).strip().lower()
    if ptype not in _PROXY_TYPES:
        raise ValueError(
            "unsupported proxy type %r; expected one of %s"
            % (proxy.get("type"), sorted(_PROXY_TYPES))
        )
    if proxy.get("host") is None or proxy.get("port") is None:
        raise ValueError("invalid proxy: host and port are required")
    host = _validate_proxy_host(proxy["host"])
    port = _validate_proxy_port(proxy["port"])
    opts = {"server": "%s://%s:%d" % (ptype, host, port)}
    if proxy.get("password") is not None and not proxy.get("username"):
        raise ValueError("proxy password without username")
    if proxy.get("username"):
        opts["username"] = proxy["username"]
    if proxy.get("password") is not None:
        opts["password"] = proxy["password"]
    return opts


def _is_real_timezone_mode(persona) -> bool:
    """True when the persona presents the host timezone natively."""
    return bool(persona.get("_timezone_real")) or \
        str(persona.get("timezone_mode") or "").strip().lower() == "real"


#: IANA zone names as Chromium reports them (``Asia/Karachi``,
#: ``UTC``, ``Etc/GMT+5``); anything else is not trusted.
_TIMEZONE_NAME_RE = re.compile(r"^[A-Za-z0-9_+\-/]{1,64}$")


def _cohere_real_timezone(persona, observed) -> bool:
    """Pin a real-mode persona's timezone to Chromium's host zone.

    timezone_mode=real leaves the context ``timezone_id`` unset, so
    ``Date`` presents the host zone natively — but the identity
    injection pins the Intl ``resolvedOptions().timeZone`` label to
    ``persona["timezone"]``, which for an effective copy is the
    STORED zone whenever Python could not name the host zone
    (Windows: ``astimezone().tzinfo`` has no IANA key). That splits
    Intl (stored) from Date (host). Setting the effective copy's
    timezone to the zone Chromium itself reports makes the Intl
    label equal the native Date zone. The stored persona is never
    touched: launch passes the effective copy. Returns True when
    applied; non-real personas and implausible values are a no-op.
    """
    if not _is_real_timezone_mode(persona):
        return False
    if not isinstance(observed, str) or \
            not _TIMEZONE_NAME_RE.match(observed.strip()):
        return False
    persona["timezone"] = observed.strip()
    return True


def _cohere_real_timezone_from_context(context, persona):
    """Apply :func:`_cohere_real_timezone` from a launched context.

    Asks Chromium (not Python) for its zone via an existing page,
    or a fresh page when the context has none. Returns the page it
    created (launch reuses it as its first page) or None when an
    existing page was used / the mode is not real / the probe
    failed. A failed probe never fails the launch: the persona is
    flagged ``_timezone_real_unverified`` and the split is logged
    loudly instead of silently presenting two zones. Never raises.
    """
    if not _is_real_timezone_mode(persona):
        return None
    created = None
    try:
        pages = list(context.pages)
        if pages:
            page = pages[0]
        else:
            page = context.new_page()
            created = page
        observed = page.evaluate(
            "() => Intl.DateTimeFormat().resolvedOptions().timeZone")
    except Exception as exc:
        persona["_timezone_real_unverified"] = str(exc)
        print("[IDENTITY] profile '%s': timezone_mode=real host-zone "
              "probe failed (%s); Intl label may split from Date"
              % (persona.get("name"), exc), flush=True)
        return created
    if not _cohere_real_timezone(persona, observed):
        persona["_timezone_real_unverified"] = \
            "implausible host zone %r" % (observed,)
        print("[IDENTITY] profile '%s': timezone_mode=real host zone "
              "%r not trusted; Intl label may split from Date"
              % (persona.get("name"), observed), flush=True)
    return created


def build_context_kwargs(persona: dict, headless: bool = False,
                         debug_port: int = None) -> dict:
    """Build kwargs for ``chromium.launch_persistent_context`` from a persona.

    Launches nothing. (For a proxied persona it reads the vendored
    driver's disabled-feature list once, cached, to merge into
    ``--disable-features`` — see :func:`_with_disabled_features`.)

    Always sets ``user_agent`` from the persona (the browser default leaks a
    ``HeadlessChrome`` token in headless mode) and always returns the
    platform-spoof init script separately via :func:`platform_spoof_script`
    (``navigator.platform`` is not a context option).

    Args:
        persona: Persona dict with keys ``name``, ``user_agent``,
            ``platform``, ``viewport``, ``timezone`` (optional),
            ``locale`` (optional), ``geolocation`` (or None),
            ``proxy`` (dict or None).
        headless: Passed through to the launch.
        debug_port: Optional CDP remote-debugging port (AdsPower-compat
            facade only). When set, Chromium is launched with
            ``--remote-debugging-port`` bound to 127.0.0.1 so external
            tools can attach via ``connect_over_cdp`` (verified
            2026-12-12: shared persistent context, external close only
            disconnects). Never set for normal dashboard launches —
            a CDP port is full browser control for any local process.

    Returns:
        Dict of kwargs ready for
        ``chromium.launch_persistent_context(user_data_dir, **kwargs)``.
        The ``user_data_dir`` key is included in the returned dict.

    Raises:
        KeyError: If ``name``, ``user_agent`` or ``platform`` is missing.
        ValueError: On an unsupported proxy type, invalid proxy
            host/port, or malformed geolocation.
    """
    name = persona["name"]
    user_agent = persona["user_agent"]  # always injected: see module docstring
    if "HeadlessChrome" in user_agent:
        raise ValueError(
            "persona user_agent contains a 'HeadlessChrome' token; refusing "
            "to launch a detectable UA"
        )
    kwargs = {
        "user_data_dir": os.path.join(_paths.profiles_dir(), name),
        "user_agent": user_agent,
        "headless": headless,
    }

    viewport = persona.get("viewport")
    if viewport:
        kwargs["viewport"] = {"width": int(viewport["width"]),
                              "height": int(viewport["height"])}
    # Lane3: native DPR/screen/viewport geometry so matchMedia /
    # visualViewport / layout agree with JS devicePixelRatio.
    try:
        from src.fingerprint.spoofer import context_identity_kwargs
        kwargs.update(context_identity_kwargs(persona))
    except Exception:
        pass

    # Desktop-only: never emulate touch (host Chromium reported
    # maxTouchPoints=10 live; persona injection also pins it to 0).
    kwargs["has_touch"] = False
    kwargs["is_mobile"] = False

    # WebRTC policy (persona webrtc_mode, default "proxy"): behind a
    # proxy, confine ICE to the proxy path so no non-proxy public IP
    # can leak via srflx candidates.
    from src.fingerprint.webrtc import chromium_webrtc_args
    webrtc_args = chromium_webrtc_args(persona)
    if webrtc_args:
        kwargs["args"] = list(kwargs.get("args", [])) + webrtc_args

    if persona.get("hardware_acceleration") is False:
        kwargs["args"] = list(kwargs.get("args", [])) + ["--disable-gpu"]

    if debug_port is not None:
        port = int(debug_port)
        if not (1 <= port <= 65535):
            raise ValueError("debug_port out of range: %r" % (debug_port,))
        kwargs["args"] = list(kwargs.get("args", [])) + [
            "--remote-debugging-port=%d" % port,
            "--remote-debugging-address=127.0.0.1",
        ]

    # timezone_mode=real presents the host zone: leave unset so
    # Date/Intl both run on Chromium's native zone. The injection's
    # Intl label is cohered to that same zone at launch
    # (_cohere_real_timezone_from_context); pinning timezone_id to
    # the stored zone here would present the stored zone, not real.
    # Effective copies carry _timezone_real; a raw persona with the
    # pill set behaves the same.
    timezone = persona.get("timezone")
    if timezone and not _is_real_timezone_mode(persona):
        kwargs["timezone_id"] = timezone

    # Client Hints + Accept-Language coherence (round 2, lane E):
    # without these, Chromium derives sec-ch-ua* from the real binary
    # (brand "Chromium", host OS) contradicting the persona UA. The
    # headers are derived from the same persona source as the JS
    # userAgentData override, so wire and JS agree. Low-entropy hints
    # only — high-entropy hints are sent by real Chrome solely after
    # Accept-CH opt-in.
    # NOTE: the context ``locale`` option is deliberately NOT set
    # when headers are derived: Playwright's locale forces a
    # single-entry Accept-Language that overrides the extra header
    # (verified live), contradicting the expanded navigator.languages
    # list. Persona locale instead drives the Accept-Language header
    # here and navigator.language/languages + Intl defaults via the
    # document_start identity injection. Caveat: dedicated workers
    # keep the host language (injection cannot reach them; their
    # platform already leaks the host OS for cross-OS personas).
    headers = {}
    try:
        from src.fingerprint.client_hints import derive_headers
        headers = derive_headers(persona)
    except Exception:
        headers = {}
    if headers:
        kwargs["extra_http_headers"] = headers
    elif persona.get("locale"):
        kwargs["locale"] = persona["locale"]

    # Location mode/permission wiring (E4): block provides no
    # coordinates; permission is granted only on "allow" (the GUI
    # default "ask" now actually asks instead of pre-granting).
    geo = persona.get("geolocation")
    if geo and not persona.get("_location_blocked") \
            and str(persona.get("location_mode") or "").lower() != "block":
        kwargs["geolocation"] = _normalize_geolocation(geo)
        if str(persona.get("location_perm") or "ask").lower() == "allow":
            kwargs["permissions"] = ["geolocation"]

    proxy_opts = _playwright_proxy(persona.get("proxy"))
    if proxy_opts:
        kwargs["proxy"] = proxy_opts
        # DNS: Chromium Secure DNS must not resolve around the
        # proxy (whoer DNS-country leak) — its DoH bypasses the
        # proxy entirely. Do NOT remove this flag as redundant:
        # with a SOCKS proxy Chromium sends hostnames to the
        # proxy, and disabling DoH/async DNS explicitly keeps
        # resolution in the relay (country-matched DoH, dns_doh)
        # or at the upstream (research Dec 16: flag is correct).
        # MERGED with the driver's own disabled-feature list, never
        # a bare flag: Chromium keeps only the last
        # --disable-features switch and user args come after the
        # driver's, so a bare DnsOverHttps,AsyncDns flag re-enabled
        # MediaRouter/DialMediaRouteProvider LAN discovery.
        kwargs["args"] = _with_disabled_features(
            kwargs.get("args", []), ("DnsOverHttps", "AsyncDns"))

    # Headless-shell may be absent while the full Chromium build is present
    # (e.g. partial installs). Point the launch at the resolved full binary
    # so headless works either way; patchright runs it with --headless.
    exe = chromium_executable()
    if exe:
        kwargs["executable_path"] = exe

    # Per-profile extensions (Chromium): --load-extension with enabled .crx
    # paths. Best-effort: failures to resolve are ignored (no extensions).
    try:
        from src.extensions.manager import enabled_extension_resolution
        # ext_mode=none is wired (E4): no extensions load.
        if str(persona.get("ext_mode") or "").lower() == "none":
            ext_paths, ext_errors = [], []
        else:
            ext_paths, ext_errors = enabled_extension_resolution(
                name, engine="patchright")
        # L8: --load-extension is comma-joined with no escaping; a
        # comma in a path would corrupt every entry. Skip + report
        # those instead of silently loading nothing.
        usable = []
        for path in ext_paths:
            if "," in path:
                ext_errors.append({
                    "name": os.path.basename(path),
                    "reason": "path contains a comma; Chromium "
                              "--load-extension cannot represent it"})
            else:
                usable.append(path)
        persona["_extension_errors"] = ext_errors
        if usable:
            args = list(kwargs.get("args", []))
            args.append("--load-extension=" + ",".join(usable))
            kwargs["args"] = args
    except Exception as exc:
        # Surface, never silently load "no extensions" (C12).
        print("[EXT] profile '%s': extension resolution failed: %s"
              % (name, exc), flush=True)
        persona["_extension_error"] = str(exc)

    return kwargs


def _apply_webrtc_pref(user_data_dir: str, policy: str) -> None:
    """Merge ``webrtc.ip_handling_policy`` into profile Preferences.

    Read-modify-write of ``Default/Preferences`` preserving every
    other key; a corrupt/missing file starts from ``{}`` (Chromium
    rebuilds the rest). Called before launch while no browser holds
    the profile.
    """
    default_dir = os.path.join(user_data_dir, "Default")
    os.makedirs(default_dir, exist_ok=True)
    prefs_path = os.path.join(default_dir, "Preferences")
    prefs = {}
    if os.path.isfile(prefs_path):
        try:
            with open(prefs_path, encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                prefs = loaded
            else:
                raise ValueError("Preferences is not an object")
        except Exception:
            # L5: never silently discard every Chromium pref —
            # quarantine the corrupt file first.
            backup = "%s.corrupt-%s" % (prefs_path, secrets.token_hex(4))
            try:
                os.replace(prefs_path, backup)
                print("[WEBRTC] corrupt Preferences quarantined as %s"
                      % backup, flush=True)
            except OSError:
                pass
            prefs = {}
    webrtc = prefs.get("webrtc")
    if not isinstance(webrtc, dict):
        webrtc = {}
    webrtc["ip_handling_policy"] = policy
    prefs["webrtc"] = webrtc
    tmp_path = "%s.tmp-%s" % (prefs_path, secrets.token_hex(6))
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(prefs, fh)
    os.replace(tmp_path, prefs_path)


def _apply_session_restore_pref(user_data_dir: str) -> None:
    """Disable native session restore in Preferences (see launch).

    restore_on_startup=5 (new tab page); startup_urls cleared so
    Chromium never loads a saved tab before identity injection.
    tabs.json (our own restore) reopens saved tabs afterwards.
    """
    default_dir = os.path.join(user_data_dir, "Default")
    os.makedirs(default_dir, exist_ok=True)
    prefs_path = os.path.join(default_dir, "Preferences")
    prefs = {}
    if os.path.isfile(prefs_path):
        try:
            with open(prefs_path, encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                prefs = loaded
        except Exception:
            prefs = {}
    session = prefs.get("session")
    if not isinstance(session, dict):
        session = {}
    session["restore_on_startup"] = 5
    session["startup_urls"] = []
    prefs["session"] = session
    tmp_path = "%s.tmp-%s" % (prefs_path, secrets.token_hex(6))
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(prefs, fh)
    os.replace(tmp_path, prefs_path)


class LaunchedPatchrightProfile:
    """Wrapper around a launched patchright profile.

    Same surface as :class:`src.browser.launcher.LaunchedProfile`:
    ``.page`` / ``.browser`` / ``.close()`` plus context-manager support.
    For persistent launches ``.browser`` is the Playwright
    ``BrowserContext``; ``close()`` also stops the patchright session.
    """

    def __init__(self, playwright, context, page, user_data_dir=None):
        """Wrap an already-started patchright session and context.

        Args:
            playwright: The ``sync_playwright().start()`` instance.
            context: The persistent ``BrowserContext``.
            page: A fresh ``Page`` from that context.
            user_data_dir: The profile's user-data dir (used to persist
                open tabs to ``tabs.json`` on close). Optional for
                backwards compatibility with existing constructions.
        """
        self._playwright = playwright
        self._context = context
        self._page = page
        self._closed = False
        self._relay = None  # LocalProxyRelay, set by PatchrightEngine
        self._relay_recorded = False
        self._user_data_dir = user_data_dir
        #: CDP debug port when launched by the AdsPower-compat facade.
        self.debug_port = None

    @property
    def page(self):
        """The Playwright page for this profile."""
        return self._page

    @property
    def browser(self):
        """The underlying persistent ``BrowserContext``."""
        return self._context

    def close(self):
        """Close the profile cleanly: page, context, patchright
        session. Returns True when teardown completed; a failed
        step leaves the wrapper retryable instead of claiming
        closed (Phase 3 / B10). Relay stop always runs."""
        if self._closed:
            return True
        from src.proxy.relay import stop_relay_monitor
        stop_relay_monitor(self)
        # F19: tree proven dead incl. driver — context.close /
        # playwright.stop wedge forever; relay stop only.
        skip_driver = bool(getattr(
            self, "_skip_driver_teardown", False))
        if not skip_driver:
            try:
                from src.browser.tabs import snapshot_tabs
                snapshot_tabs(self._context, self._user_data_dir)
            except Exception:
                pass
            # M16: page.close failure alone never wedges close;
            # context + driver stop decide.
            try:
                self._page.close()
            except Exception:
                pass
        ok = True
        try:
            if not skip_driver:
                try:
                    self._context.close()
                except Exception as exc:
                    ok = False
                    self._close_error = "%s: %s" % (
                        type(exc).__name__, exc)
                try:
                    self._playwright.stop()
                except Exception as exc:
                    ok = False
                    self._close_error = "%s: %s" % (
                        type(exc).__name__, exc)
        finally:
            if self._relay is not None:
                if not self._relay_recorded:
                    self._relay_recorded = True
                    try:
                        from src.proxy.sticky import record_relay_traffic
                        record_relay_traffic(
                            getattr(self, "_proxy_name", None),
                            self._relay)
                    except Exception:
                        pass
                try:
                    self._relay.stop()
                except Exception:
                    pass
                if ok:
                    self._relay = None
        self._closed = ok
        return ok

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
        return False


def _ensure_node():
    """Point patchright at a Node runtime (L6).

    A pre-set PLAYWRIGHT_NODEJS_PATH is validated (an invalid one
    used to be trusted and fail obscurely); bundled driver/node
    and driver/node.exe are both checked; system node is the
    fallback. The env var is set only to a validated path.
    """
    import shutil

    preset = os.environ.get("PLAYWRIGHT_NODEJS_PATH")
    if preset and os.path.isfile(preset) and os.access(preset, os.X_OK):
        return
    root = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", ".."))
    for bundled in (os.path.join(root, "vendor", "patchright",
                                 "driver", "node"),
                    os.path.join(root, "vendor", "patchright",
                                 "driver", "node.exe")):
        if os.path.isfile(bundled) and os.access(bundled, os.X_OK):
            if preset:
                os.environ["PLAYWRIGHT_NODEJS_PATH"] = bundled
            return
    system_node = shutil.which("node")
    if system_node:
        os.environ["PLAYWRIGHT_NODEJS_PATH"] = system_node
        return
    raise RuntimeError(
        "No Node.js runtime for patchright: vendored driver/node is "
        "absent, no system 'node' found%s. Restore the vendored "
        "node, install Node.js, or set a valid "
        "PLAYWRIGHT_NODEJS_PATH."
        % (" (preset %r is invalid)" % preset if preset else ""))


def _clear_stale_singleton_locks(user_data_dir):
    """Remove Chromium Singleton* locks left by a killed browser.

    L1: only when no live process references this exact user-data
    dir (``--user-data-dir=<dir>`` or the bare dir argument).
    """
    names = ("SingletonLock", "SingletonCookie", "SingletonSocket")
    if not any(os.path.islink(os.path.join(user_data_dir, n))
               or os.path.exists(os.path.join(user_data_dir, n))
               for n in names):
        return
    live = False
    # F18: SingletonLock symlink encodes hostname-pid; a live pid
    # there is the owner regardless of cmdline readability.
    try:
        target = os.readlink(os.path.join(
            user_data_dir, "SingletonLock"))
        pid_text = target.rsplit("-", 1)[-1]
        if pid_text.isdigit():
            from src.profiles.locks import pid_alive
            if pid_alive(int(pid_text)):
                return
    except OSError:
        pass
    try:
        import psutil
        needle = os.path.normcase(os.path.normpath(user_data_dir))
        for proc in psutil.process_iter(["pid", "cmdline", "name"]):
            if proc.info["pid"] == os.getpid():
                continue
            cmdline = proc.info.get("cmdline")
            if cmdline is None:
                name = str(proc.info.get("name") or "").lower()
                if any(t in name for t in
                       ("chrome", "chromium", "firefox")):
                    live = True
                    break
                continue
            for part in cmdline:
                raw = str(part).strip('"')
                if "=" in raw:
                    raw = raw.split("=", 1)[1]
                if not os.path.isabs(raw):
                    try:
                        raw = os.path.join(proc.cwd(), raw)
                    except Exception:
                        pass
                candidate = os.path.normcase(os.path.normpath(raw))
                if candidate == needle or candidate.startswith(
                        needle + os.sep):
                    live = True
                    break
            if live:
                break
    except Exception:
        live = True
    if live:
        return
    for name in names:
        path = os.path.join(user_data_dir, name)
        try:
            if os.path.islink(path) or os.path.isfile(path):
                os.remove(path)
        except OSError:
            pass


def _resolve_launch_persona(profile):
    """Effective persona for a Patchright launch (Phase 2 A3/A9/E4).

    random_fingerprint regenerates the fingerprint in memory only
    (stored persona/cookies/logins untouched; dashboard overview
    shows the stored base and labels the mode). Ip modes resolve
    the exit geo through the proxy (or real IP) with a 5-minute
    cache; failure logs loudly and falls back to stored-timezone
    derivation. Returns the effective copy.
    """
    from src.fingerprint.effective import (
        needs_exit_geo, resolve_effective_persona, resolve_exit_geo)
    persona = dict(profile or {})
    if persona.get("random_fingerprint"):
        try:
            from src.fingerprints.generator import generate_persona
            from src.fingerprint.spoofer import (
                randomized_persona_fields)
            fresh = generate_persona(
                persona.get("name") or "profile",
                os=persona.get("os") or "windows", engine="chromium")
            # Lane3: full rotation incl DPR/languages/battery/DNT.
            persona.update(randomized_persona_fields(persona, fresh))
            print("[IDENTITY] profile '%s': random_fingerprint on — "
                  "fresh in-memory fingerprint this launch"
                  % persona.get("name"), flush=True)
        except Exception as exc:
            # Lane3: surface in health, never silently stored.
            persona["_random_fingerprint_error"] = str(exc)
            print("[IDENTITY] random_fingerprint regeneration "
                  "failed, using stored fingerprint: %s" % exc,
                  flush=True)
    exit_geo = None
    if needs_exit_geo(persona):
        exit_geo = resolve_exit_geo(persona)
        if exit_geo:
            print("[GEO] profile '%s': exit country=%s timezone=%s"
                  % (persona.get("name"), exit_geo.get("country"),
                     exit_geo.get("timezone")), flush=True)
        else:
            print("[GEO] profile '%s': exit geo unresolved; "
                  "deriving from stored timezone %s"
                  % (persona.get("name"), persona.get("timezone")),
                  flush=True)
    return resolve_effective_persona(persona, exit_geo=exit_geo)


class PatchrightEngine(Engine):
    """Chromium engine via the patched patchright driver."""

    name = "patchright"

    def launch_profile(self, profile, headless=False):
        """Launch a persistent Chromium context for ``profile``.

        Creates the per-profile user-data dir
        ``~/.antidetect-browser/profiles/<name>/`` so cookies, storage and
        logins survive across runs of the same profile name. Always
        injects the persona UA and always installs the platform-spoof
        init script (see module docstring for why).

        Raises:
            KeyError / ValueError: From :func:`build_context_kwargs` on a
                bad persona.
            Exception: If the Chromium binary is missing (install with
                ``PYTHONPATH=vendor .venv/bin/python -m patchright install
                chromium``) or the launch otherwise fails.
        """
        from patchright.sync_api import sync_playwright

        # Binary integrity (D13): Patchright verifies internally
        # too, not only via GUI/drive wrappers.
        try:
            from src.security.binary_integrity import verify_binary
            _v = verify_binary("patchright")
            if _v.get("status") == "mismatch":
                raise RuntimeError(_v.get("remedy") or
                                   "browser executable hash mismatch")
        except ImportError:
            pass

        # Phase 3 / B5+B12: sticky pin / fresh store proxy drives
        # the launch (fail-closed when the pin is benched).
        from src.proxy.sticky import resolve_launch_persona
        profile = resolve_launch_persona(profile)
        # Existing profiles created before create/update coercion
        # carry our own contradictory UA/WebGL pair; repair +
        # persist instead of hard-blocking a profile we broke.
        from src.profiles.manager import repair_and_persist
        repair_and_persist(profile, engine="patchright")
        # Phase 2 identity truth: resolve the EFFECTIVE persona
        # (mode pills + exit geo) and gate/launch on that; the
        # stored persona is never rewritten by a launch.
        profile = _resolve_launch_persona(profile)
        from src.fingerprints.validator import enforce_launch_gate
        enforce_launch_gate(profile)
        _ensure_node()
        # Authenticated SOCKS proxies cannot go to Playwright directly
        # (it rejects socks+auth for every browser): relay locally and
        # hand the browser the credential-free loopback proxy instead.
        relay = None
        proxy_name = (profile.get("proxy") or {}).get("name")
        from src.proxy.dns_doh import launch_dns_plan
        from src.proxy.relay import relay_for, relay_needed
        plan = launch_dns_plan(profile)
        print("[DNS] profile '%s': mode=%s provider=%s country=%s "
              "source=%s guaranteed=%s active=%s" % (
                  profile.get("name"), plan["effective_mode"],
                  plan["provider"], plan["country"],
                  plan["country_source"],
                  plan["country_guaranteed"], plan["active"]),
              flush=True)
        for _dns_warning in plan.get("warnings") or []:
            print("[DNS] WARNING profile '%s': %s"
                  % (profile.get("name"), _dns_warning), flush=True)
        if relay_needed(profile.get("proxy"), plan):
            local_proxy, relay = relay_for(profile["proxy"],
                                           dns_plan=plan)
            profile = dict(profile, proxy=local_proxy)
        # AdsPower-compat facade: transient debug port on the persona
        # copy it hands us. Popped so it never persists or leaks into
        # fingerprint/injection code; absent for every normal launch.
        debug_port = None
        if isinstance(profile, dict) and "adspower_debug_port" in profile:
            profile = dict(profile)
            debug_port = profile.pop("adspower_debug_port")
        try:
            kwargs = build_context_kwargs(profile, headless=headless,
                                          debug_port=debug_port)
        except Exception:
            if relay is not None:
                relay.stop()
            raise
        user_data_dir = kwargs.pop("user_data_dir")
        os.makedirs(user_data_dir, exist_ok=True)
        from src.browser.launcher import _assert_no_live_profile_browser
        _assert_no_live_profile_browser(user_data_dir)
        _clear_stale_singleton_locks(user_data_dir)
        # WebRTC policy belt-and-braces: the launch switch plus the
        # matching profile preference, rewritten every launch so a
        # mode change never leaves a stale policy behind. Logged so
        # the console proves which policy a launch actually used
        # (the inert --force- switch leaked silently, Dec 12 2026).
        # Lane3 restored-tab first-load leak: native Chromium
        # session restore loads saved tabs BEFORE identity
        # injection can register. Disable it (tabs.json restore
        # reopens them after injection); restore_tabs=False also
        # lands here.
        try:
            _apply_session_restore_pref(user_data_dir)
        except Exception as exc:
            print("[TABS] session-restore pref apply failed: %s"
                  % exc, flush=True)
        try:
            from src.fingerprint.webrtc import (
                chromium_webrtc_pref, webrtc_protection)
            _apply_webrtc_pref(user_data_dir,
                               chromium_webrtc_pref(profile))
            print("[WEBRTC] profile '%s': protection=%s pref=%s "
                  "args=%s" % (profile.get("name"),
                               webrtc_protection(profile),
                               chromium_webrtc_pref(profile),
                               [a for a in kwargs.get("args", [])
                                if "webrtc" in a]), flush=True)
        except Exception as exc:
            print("[WEBRTC] profile '%s': pref apply failed: %s"
                  % (profile.get("name"), exc), flush=True)
            profile["_webrtc_pref_error"] = str(exc)
        try:
            from src.fingerprint.client_hints import (
                accept_language_header, effective_locale)
            print("[LANG] profile '%s': mode=%s stored_locale=%s "
                  "effective=%s accept-language=%s"
                  % (profile.get("name"),
                     profile.get("language_mode"),
                     profile.get("locale"),
                     effective_locale(profile),
                     accept_language_header(profile)), flush=True)
        except Exception:
            pass

        try:
            playwright = sync_playwright().start()
        except Exception:
            if relay is not None:
                relay.stop()  # M9: relay must not leak
            raise
        try:
            context = playwright.chromium.launch_persistent_context(
                user_data_dir, **kwargs
            )
        except Exception:
            try:
                playwright.stop()
            except Exception:
                pass
            if relay is not None:
                relay.stop()
            raise
        # F10: capture+record identities immediately.
        _early = type("_Early", (), {})()
        _early.browser = context
        _early._playwright = playwright
        _early._user_data_dir = user_data_dir
        try:
            from src.profiles.lifecycle import attach_tree_and_record
            _early_tree = attach_tree_and_record(
                _early, profile.get("_profile_lock"))
        except Exception:
            _early_tree = None
        # timezone_mode=real coherence (lane 4): timezone_id was
        # left unset so Date presents the host zone; cohere the
        # effective copy's timezone to the zone Chromium itself
        # reports BEFORE the injection pins the Intl label from it,
        # or Intl (stored zone) splits from Date (host zone).
        _precreated_page = _cohere_real_timezone_from_context(
            context, profile)
        # ONE consolidated identity injection (plan #23, rebuilt
        # round 2 lane E; Phase 2 A7 barrier): existing pages are
        # injected synchronously, failures raise/record instead of
        # the old except-pass host-identity launch.
        from src.fingerprint.injection import (
            install_consolidated_injection, verify_identity)
        try:
            handle = install_consolidated_injection(context, profile)
        except Exception:
            try:
                context.close()
            except Exception:
                pass
            try:
                playwright.stop()
            except Exception:
                pass
            if relay is not None:
                relay.stop()
            raise
        try:
            # Reuse the blank page the real-timezone probe created
            # (injected above as an existing page) instead of
            # leaving an extra blank tab beside a fresh one.
            if _precreated_page is not None and \
                    not _precreated_page.is_closed():
                page = _precreated_page
            else:
                page = context.new_page()
        except Exception:
            try:
                context.close()
            except Exception:
                pass
            try:
                playwright.stop()
            except Exception:
                pass
            if relay is not None:
                relay.stop()
            raise
        # NO generic stealth layer here (Phase 1 / A1): playwright-stealth
        # ran after the consolidated identity injection, on this first
        # page only, and overwrote the persona identity (UA-CH brands
        # v96, platform "Win64", Accept-Language en-AU) while later tabs
        # stayed persona-correct — whoer in tab 1 never saw the fixes.
        # Patchright already hides webdriver/CDP tells; the consolidated
        # injection is the single identity source for every tab.
        launched = LaunchedPatchrightProfile(
            playwright, context, page, user_data_dir=user_data_dir)
        launched._process_tree = _early_tree
        launched._relay = relay
        launched._proxy_name = proxy_name
        launched.debug_port = debug_port
        # M9: attach/verify failures clean up browser+driver+relay.
        try:
            from src.proxy.relay import attach_relay_monitor
            attach_relay_monitor(launched)
            health = verify_identity(page, profile, handle)
        except Exception:
            try:
                launched.close()
            except Exception:
                pass
            raise
        # Restored tabs were already loaded before injection could
        # register document_start: reload http(s) restored pages so
        # their scripts run under the persona identity (tab URLs
        # and session/cookies are preserved by reload).
        reload_deadline = time.monotonic() + 30.0  # M15 budget
        for restored in list(context.pages):
            if restored is page:
                continue
            remaining_ms = int(
                (reload_deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                health.setdefault("errors", []).append(
                    "restored-tab reload budget spent; remaining "
                    "tabs not reloaded")
                if health.get("status") == "ok":
                    health["status"] = "drift"
                break
            try:
                url = restored.url or ""
                if url.startswith(("http://", "https://")):
                    handle.ensure_page(restored)
                    restored.reload(
                        wait_until="domcontentloaded",
                        timeout=min(15000, remaining_ms))
            except Exception as exc:
                health.setdefault("errors", []).append(
                    "restored-tab reload: %s" % exc)
                if health.get("status") == "ok":
                    health["status"] = "drift"
        if profile.get("_random_fingerprint_error"):
            health.setdefault("errors", []).append(
                "random_fingerprint failed, stored identity "
                "presented: %s"
                % profile["_random_fingerprint_error"])
            if health.get("status") == "ok":
                health["status"] = "drift"
        launched.identity_health = health
        launched.readback = health
        # C5: stored cookie_json applies on first launch, then clears.
        try:
            from src.cookies.manager import apply_pending_cookie_json
            pending = apply_pending_cookie_json(
                profile, context, "patchright")
            if pending is not None:
                launched.pending_cookie_apply = pending
                if pending.get("error"):
                    health.setdefault("errors", []).append(
                        pending["error"])
        except Exception as exc:
            health.setdefault("errors", []).append(
                "pending cookie apply: %s" % exc)
        try:
            from src.extensions.manager import apply_extension_health
            health = apply_extension_health(health, profile)
            if profile.get("_webrtc_pref_error"):
                health.setdefault("errors", []).append(
                    "webrtc pref apply failed: %s"
                    % profile["_webrtc_pref_error"])
                if health.get("status") == "ok":
                    health["status"] = "drift"
            launched.identity_health = health
            launched.readback = health
        except Exception:
            pass
        print("[IDENTITY] profile '%s': status=%s drift=%s errors=%s"
              % (profile.get("name"), health.get("status"),
                 list((health.get("drift") or {}).keys()),
                 health.get("errors")), flush=True)
        # Open the profile's startup URLs, then restore the tabs saved
        # by the previous session's close() (tabs.json). The helper
        # reuses existing blank pages first (this launch leaves an
        # extra initial blank page in the context), swallows per-URL
        # navigation errors — a dead URL never fails the launch — and
        # with nothing to open it makes no navigation calls at all.
        try:
            from src.browser.tabs import open_startup_and_saved_tabs
            first_page = open_startup_and_saved_tabs(
                context, page, profile.get("startup_urls"),
                user_data_dir=user_data_dir,
                restore_tabs=profile.get("restore_tabs"))
            if first_page is not None:
                launched._page = first_page
        except Exception as exc:
            print("[TABS] startup tabs failed: %s" % exc)
        # L12: drop extra initial blank tabs left beside the
        # launched page (every test launch had [blank, blank]).
        try:
            for extra in list(context.pages):
                if extra is launched._page:
                    continue
                try:
                    if (extra.url or "") in ("", "about:blank"):
                        extra.close()
                except Exception:
                    pass
        except Exception:
            pass
        # M10: a browser that died during startup is a failed
        # launch, never a returned dead wrapper.
        try:
            _alive_pages = [pg for pg in context.pages
                            if not pg.is_closed()]
        except Exception:
            _alive_pages = []
        if not _alive_pages:
            print("[LAUNCH] profile '%s': BROWSER DIED during "
                  "startup (no pages left); relay=%s"
                  % (profile.get("name"),
                     relay.death_state() if relay is not None
                     else "none"), flush=True)
            try:
                launched.close()
            except Exception:
                pass
            raise RuntimeError(
                "browser died during startup (no live pages)")
        return launched

    def installed_version(self):
        """``(major, full)`` of the installed Patchright Chromium, or None."""
        return installed_chromium_version()

    def binary_present(self):
        """True when a Chromium build usable by patchright is installed."""
        return chromium_binary_present()

    def ensure_binary(self):
        """Download the Chromium binary if missing (auto-install)."""
        return ensure_chromium_binary()
