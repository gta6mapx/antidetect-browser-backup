"""Tell from a tab's title and frame URLs whether it shows a human check.

Only what the driver already knows is read (the title and the URLs of
the frames), so the page runs nothing and sees nothing. Drive results
carry the verdict as a ``challenge`` field so an agent calls a person
(``drive_request_human``) instead of clicking at a captcha.

Adapted from CloutFox (MIT, Copyright 2026 chienbm98 / Cloutlab)
``src/services/browser/challenge.py`` — detection table and the
invisible-widget exclusions are theirs; wording is ours.
"""

from urllib.parse import urlsplit

KINDS = (
    "cloudflare",
    "turnstile",
    "recaptcha",
    "hcaptcha",
    "datadome",
    "perimeterx",
    "arkose",
    "aws_waf",
)

HINT = (
    "The page shows a human check. Wait a few seconds and read the "
    "page again; if it is still there, call drive_request_human "
    "instead of clicking at it."
)

# Cloudflare's interstitial titles in the languages its page comes in most.
_CLOUDFLARE_TITLES = (
    "just a moment",
    "attention required! | cloudflare",
    "один момент",
    "einen moment",
    "un instant",
    "un momento",
)


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _under(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def _frame_kind(url: str):
    host = _host(url)
    if not host:
        return None
    lower = url.lower()
    if _under(host, "challenges.cloudflare.com"):
        return "turnstile"
    if (_under(host, "google.com")
            or _under(host, "recaptcha.net")) and "/recaptcha/" in lower:
        # The anchor of reCAPTCHA v3 and invisible v2 is on many
        # ordinary pages — only a visible challenge counts.
        if "/anchor" in lower and "size=invisible" not in lower:
            return "recaptcha"
        return None
    if _under(host, "hcaptcha.com") and "frame=checkbox" in lower:
        return None if "checkbox-invisible" in lower else "hcaptcha"
    if _under(host, "captcha-delivery.com"):
        return "datadome"
    if (_under(host, "px-cdn.net") or _under(host, "px-cloud.net")
            or _under(host, "perimeterx.net")):
        return "perimeterx" if "captcha" in lower else None
    if _under(host, "arkoselabs.com") or _under(host, "funcaptcha.com"):
        return "arkose"
    if _under(host, "awswaf.com") and "captcha" in lower:
        return "aws_waf"
    return None


def detect(url: str, title: str, frame_urls) -> str | None:
    """The kind of human check the tab shows, or None (pure function)."""
    lowered = (title or "").strip().lower()
    # L11: exact interstitial titles only — a page merely titled
    # "Just a moment please" is not Cloudflare. The real CF title
    # is "Just a moment..." (ellipsis), in several languages.
    if lowered in _CLOUDFLARE_TITLES or any(
            lowered == t + "..." or lowered == t + "…"
            for t in _CLOUDFLARE_TITLES):
        return "cloudflare"
    if "__cf_chl" in (url or ""):
        return "cloudflare"
    for frame_url in frame_urls or []:
        kind = _frame_kind(str(frame_url))
        if kind:
            return kind
    return None
