"""WebRTC leak policy shared by both engines.

Live evidence (2026-12-12): a Patchright profile behind a German
SOCKS proxy with ``webrtc_mode='proxy'`` scored 60 on whoer.net
because WebRTC exposed a non-proxy public IP — Chromium's default ICE
gathering uses direct UDP, bypassing the SOCKS proxy entirely.

Policy, driven by the persona's ``webrtc_mode`` (GUI pills:
``forward`` / ``replace`` / ``real`` / ``disabled`` / ``proxy``,
default ``proxy``):

* ``disabled`` — WebRTC off entirely, proxy or not.
* ``real`` — explicit user opt-out: leave the browser default. This
  leaks the real IP behind a proxy; it is only honoured because the
  user picked it by name.
* anything else (``proxy``/``forward``/``replace``/unset) — when a
  proxy is attached, non-proxied UDP must never leave the machine:
  Chromium gets ``--webrtc-ip-handling-policy=
  disable_non_proxied_udp`` (ICE then only uses the proxy path, so
  srflx candidates can only ever show the proxy exit) PLUS the
  matching ``webrtc.ip_handling_policy`` profile preference as
  belt-and-braces. NOTE: the ``--force-`` prefixed variant was
  shipped first and proved inert live (Dec 12 2026, Chromium 153:
  host candidates identical to control; the unprefixed switch and
  the preference each yield zero candidates). Camoufox keeps
  ``block_webrtc`` plus Firefox
  ICE prefs pinning gathering to the proxy. Without a proxy there is
  nothing to leak around, so defaults stand.
"""

#: Chromium switch that confines ICE to the proxy path. The
#: ``--force-`` prefixed variant is inert (verified live, Chromium
#: 153, Dec 12 2026) — do not re-add the prefix.
CHROMIUM_WEBRTC_FLAG = (
    "--webrtc-ip-handling-policy=disable_non_proxied_udp")

#: Profile Preferences value matching the switch (belt-and-braces:
#: survives even if a future Chromium ignores the switch).
CHROMIUM_WEBRTC_PREF = "disable_non_proxied_udp"

#: Firefox prefs that confine ICE gathering to the proxy / disable it.
_FIREFOX_PROXY_ONLY_PREFS = {
    "media.peerconnection.ice.proxy_only": True,
    "media.peerconnection.ice.no_host": True,
    "media.peerconnection.ice.default_address_only": True,
    "media.peerconnection.ice.relay_only": False,
}

_FIREFOX_DISABLED_PREFS = {
    "media.peerconnection.enabled": False,
    "media.peerconnection.ice.no_host": True,
    "media.peerconnection.ice.proxy_only": True,
}


def normalize_webrtc_mode(persona: dict) -> str:
    """Persona ``webrtc_mode`` normalized; default ``"proxy"``.

    Unknown values fail closed to ``proxy`` and are logged (L4:
    display silently differed from applied)."""
    mode = str((persona or {}).get("webrtc_mode") or "proxy").strip().lower()
    if mode in ("forward", "replace", "real", "disabled", "proxy"):
        return mode
    import logging
    logging.getLogger("src.fingerprint.webrtc").warning(
        "[WEBRTC] unknown webrtc_mode %r; applying proxy policy", mode)
    return "proxy"


def webrtc_applied_label(persona: dict) -> str:
    """Honest label of the policy actually applied (M6).

    ``forward``/``replace`` do not forward or replace anything with
    the proxy IP: behind a proxy ICE is confined to the proxy path
    (Patchright: typically zero candidates; Camoufox: API blocked),
    direct it is public-interface-only. UIs must show this, not the
    pill name alone.
    """
    protection = webrtc_protection(persona)
    return {
        "disabled": "WebRTC blocked (API removed / ICE confined)",
        "proxy-only": "WebRTC proxy-only (no non-proxy candidates; "
                      "not forwarded/replaced)",
        "public-interface-only": "WebRTC public-interface-only "
                                 "(no LAN candidates)",
        "real": "WebRTC real (browser default; leaks behind proxy)",
    }[protection]


def webrtc_protection(persona: dict) -> str:
    """Protection level for this persona.

    ``disabled`` | ``proxy-only`` | ``public-interface-only`` |
    ``real``. Phase 2 / A14: proxy/forward/replace WITHOUT a proxy
    no longer fall back to the browser default (which exposes LAN
    host candidates); they use public-interface-only — WebRTC still
    works direct, LAN addresses never appear (CloutFox pattern).
    Only explicit ``real`` gets the browser default.
    """
    mode = normalize_webrtc_mode(persona)
    if mode == "disabled":
        return "disabled"
    if mode == "real":
        return "real"
    if (persona or {}).get("proxy"):
        return "proxy-only"
    return "public-interface-only"


def chromium_webrtc_args(persona: dict) -> list:
    """Chromium launch args enforcing the persona's WebRTC policy."""
    if webrtc_protection(persona) == "public-interface-only":
        return ["--webrtc-ip-handling-policy="
                "default_public_interface_only"]
    if webrtc_protection(persona) in ("disabled", "proxy-only"):
        # disable_non_proxied_udp is also the strongest stock-Chromium
        # setting for "disabled": with no usable UDP path ICE gathers
        # no srflx/host candidates at all.
        return [CHROMIUM_WEBRTC_FLAG]
    return []


def chromium_webrtc_pref(persona: dict) -> str:
    """``webrtc.ip_handling_policy`` preference for this persona.

    Written into the profile Preferences on every launch so a mode
    change (e.g. back to ``real``) never leaves a stale blocking
    pref behind, and a blocking policy survives switch changes.
    """
    if webrtc_protection(persona) in ("disabled", "proxy-only"):
        return CHROMIUM_WEBRTC_PREF
    if webrtc_protection(persona) == "public-interface-only":
        return "default_public_interface_only"
    return "default"


def firefox_webrtc(persona: dict):
    """``(block_webrtc, firefox_user_prefs)`` for the Camoufox launch.

    ``block_webrtc`` is the vendored Camoufox switch (it also sets
    ``media.peerconnection.enabled`` itself); the prefs are merged
    over the launcher's own prefs by the caller.
    """
    protection = webrtc_protection(persona)
    if protection == "disabled":
        return True, dict(_FIREFOX_DISABLED_PREFS)
    if protection == "public-interface-only":
        return False, {
            "media.peerconnection.ice.no_host": True,
            "media.peerconnection.ice.default_address_only": True,
            "media.peerconnection.ice.proxy_only": False,
        }
    if protection == "proxy-only":
        # Blocked entirely rather than spoofed: Camoufox can spoof the
        # WebRTC IP from geoip, but if geoip resolution fails the real
        # IP would leak — fail closed behind a proxy.
        return True, dict(_FIREFOX_PROXY_ONLY_PREFS,
                          **{"media.peerconnection.enabled": False})
    return False, {}
