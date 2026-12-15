"""Agent-surface guards: URL schemes and upload files (Lane G, priority 1).

An agent driving a profile reads untrusted pages; a prompt-injected page
(or a compromised agent key) must not be able to navigate to ``file://``
/ ``about:config`` or upload arbitrary files from the operator's PC
(``~/.ssh/id_*``, the profile store, cookie exports). Both guards are
pure validation functions enforced in ``src/drive.py`` (the one choke
point every drive command passes through, REST and MCP alike) and for
agent-set ``startup_urls`` in ``src/api/v1.py``.

Operator widening (environment only — an agent can never widen its own
allowlist per command):

- ``ANTIDETECT_AGENT_ALLOW_SCHEMES``: comma list of extra URL schemes
  (e.g. ``chrome-extension``). ``http``/``https``/``about:blank`` are
  always allowed; everything else is refused unless listed here.
- ``ANTIDETECT_AGENT_ALLOW_PRIVATE=1``: allow loopback/private/
  link-local navigation targets. DEFAULT OFF (Phase 4 / D3): an
  agent goto to ``127.0.0.1:8765`` (this dashboard / the AdsPower
  facade) or ``169.254.169.254`` (cloud metadata) defeats the
  dashboard's own security, and no legitimate profile-driving task
  needs it — profiles browse the public web through their proxy.
  ``drive_eval`` stays FULL for authorized agents (the operator's
  standing rule); what is guarded is where navigation may land,
  including eval/click/keyboard-driven navigation (the drive lane
  checks the landed URL after those actions).
- ``ANTIDETECT_UPLOAD_DIRS``: ``os.pathsep``-separated directories the
  upload action may read from (default ``~/Pictures`` + ``~/Videos`` —
  media folders only, so documents/source/keys are out by default).
- ``ANTIDETECT_UPLOAD_EXTENSIONS``: comma list of allowed extensions
  (default media types only).

Even inside an allowed directory, hidden paths, key/secret-looking
files and anything under the antidetect data home (profiles, cookie
exports, master key) are always refused.

Adapted from CloutFox (MIT, Copyright 2026 chienbm98 / Cloutlab)
``src/services/browser/control/common.py`` ``_check_url`` /
``_check_files``; defaults and the data-home refusal are ours.
"""

import src._vendor  # noqa: F401  (first import: keep vendored path setup)

import os
import re
from urllib.parse import unquote, urlparse

#: Schemes always allowed for agent navigation.
BASE_SCHEMES = ("http", "https", "about")

MAX_UPLOAD_FILES = 20
MAX_UPLOAD_BYTES = 512 * 1024 * 1024

# Never handed to a website even inside an allowed directory.
SECRET_SUFFIXES = (".kdbx", ".key", ".pem", ".p12", ".pfx", ".age",
                   ".env", ".asc", ".gpg", ".ppk", ".keystore")

_DEFAULT_UPLOAD_DIRS = ("~/Pictures", "~/Videos")
_DEFAULT_UPLOAD_EXTENSIONS = (
    "png,jpg,jpeg,gif,webp,heic,avif,bmp,mp4,mov,webm,m4v,mkv,"
    "mp3,m4a,wav,ogg,pdf")

_SCHEME = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$", re.S)
_CONTROL = re.compile(r"[\x00-\x20\x7f]")


class GuardError(ValueError):
    """Raised when an agent URL/upload violates the guard policy."""


def allowed_schemes() -> tuple:
    """Base schemes plus operator-allowed extras from the environment."""
    extra = os.environ.get("ANTIDETECT_AGENT_ALLOW_SCHEMES", "")
    schemes = list(BASE_SCHEMES)
    for part in extra.split(","):
        part = part.strip().lower()
        if part and part not in schemes:
            schemes.append(part)
    return tuple(schemes)


def check_url(url) -> str:
    """Validate (and normalize) an agent navigation URL.

    Bare hosts (``example.com/x``, ``localhost:8080/x``) get ``https://``
    prepended. Only http/https/about:blank pass unless the operator
    widened ``ANTIDETECT_AGENT_ALLOW_SCHEMES``. Percent-encoded schemes
    (``%66ile:``) and embedded control/space characters (scheme
    smuggling) are refused. Returns the URL to navigate to.
    """
    if not isinstance(url, str) or not url.strip():
        raise GuardError("url is required")
    url = url.strip()
    if _CONTROL.search(url):
        raise GuardError("url contains whitespace/control characters")
    allowed = allowed_schemes()
    # "%66ile:" would miss _SCHEME and get https:// prepended; decode a
    # percent-encoded scheme and check it like any other.
    colon = url.find(":")
    slash = url.find("/")
    if colon != -1 and "%" in url[:colon] and (slash == -1 or colon < slash):
        decoded = unquote(url[:colon]).lower()
        if decoded not in allowed:
            raise GuardError("URL scheme '%s' is not allowed" % decoded)
    match = _SCHEME.match(url)
    # "localhost:8080/x" looks like a scheme but is host:port.
    if not match or re.match(r"\d+(/|$)", match.group(2)):
        url = "https://" + url
    try:
        parsed = urlparse(url)
        host = parsed.hostname
    except ValueError as exc:  # e.g. an unclosed IPv6 bracket
        raise GuardError("malformed URL: %s" % exc) from exc
    scheme = parsed.scheme.lower()
    if scheme in ("http", "https") and not host:
        raise GuardError("malformed URL: no host")
    if scheme not in allowed:
        raise GuardError(
            "URL scheme '%s' is not allowed (http/https only; the "
            "operator can widen ANTIDETECT_AGENT_ALLOW_SCHEMES)" % scheme)
    if scheme == "about" and url.lower() != "about:blank":
        raise GuardError("only about:blank is allowed among about: pages")
    if scheme in ("http", "https") and host \
            and not _allow_private() and _is_private_host(host):
        raise GuardError(
            "navigation to loopback/private address '%s' is not "
            "allowed for agents (the operator can widen "
            "ANTIDETECT_AGENT_ALLOW_PRIVATE=1)" % host)
    return url


def _setting(key):
    """Dashboard-set guard setting (profiles.db settings table).

    Env vars override; the dashboard Preferences modal (admin-only
    keys) is the operator UI path (lane7 F7) so widening never
    requires editing a service environment. Read directly via
    sqlite to avoid importing the profile manager (cycle). Any
    failure = unset (fail closed to defaults).
    """
    try:
        import sqlite3
        from src import paths as _paths
        db = _paths.profiles_db()
        if not os.path.exists(db):
            return None
        conn = sqlite3.connect("file:%s?mode=ro" % db, uri=True,
                               timeout=2)
        try:
            row = conn.execute(
                "SELECT value FROM settings WHERE key = ?",
                (key,)).fetchone()
        finally:
            conn.close()
        return row[0] if row else None
    except Exception:
        return None


def _allow_private() -> bool:
    env = os.environ.get("ANTIDETECT_AGENT_ALLOW_PRIVATE", "").strip()
    if env:
        return env.lower() in ("1", "true")
    return str(_setting("agent_allow_private") or "").strip() in (
        "1", "true")


_UNICODE_DOTS = ("\u3002", "\uff0e", "\uff61")


def normalize_host(host) -> str:
    """Canonicalize a hostname the way browsers do before checks.

    Percent-decode repeatedly (%31%32%37 -> 127, %2e -> .), map
    ideographic/fullwidth dots (U+3002/U+FF0E/U+FF61) to '.',
    strip trailing dot and IPv6 zone, IDNA-encode non-ASCII.
    Returns '' when the host cannot be canonicalized (callers
    fail closed).
    """
    h = (host or "").strip().lower()
    for _ in range(4):
        decoded = unquote(h)
        if decoded == h:
            break
        h = decoded.lower()
    for dot in _UNICODE_DOTS:
        h = h.replace(dot, ".")
    h = h.rstrip(".")
    if "%" in h:  # IPv6 zone id (fe80::1%eth0) or leftover encoding
        head, _, _zone = h.partition("%")
        if ":" in head:
            h = head
        else:
            return ""
    if any(ord(c) < 33 or ord(c) == 127 for c in h):
        return ""
    if h and not h.isascii():
        try:
            h = h.encode("idna").decode("ascii").lower()
        except (UnicodeError, ValueError):
            return ""
    return h


def _is_private_host(host: str) -> bool:
    """Loopback/private/link-local/reserved IP or local hostname."""
    import ipaddress
    h = normalize_host(host)
    if not h:
        return True  # uncanonicalizable host: fail closed
    if h in ("localhost",) or h.endswith(".localhost") \
            or h.endswith(".local") or h.endswith(".internal"):
        return True
    # inet_aton spellings browsers canonicalize: single int
    # (2130706433, 0x7f000001, 017700000001), short forms (127.1,
    # 127.0.1) and dotted octal/hex parts (0177.0.0.1, 0x7f.0.0.1).
    parsed_ip = _parse_aton_ipv4(h)
    if parsed_ip is not None:
        h = str(parsed_ip)
    elif _looks_like_aton_ipv4(h):
        return True  # numeric-looking but unparseable: fail closed
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False  # a public hostname; DNS rebinding is the
        # browser/proxy layer's problem, documented in SECURITY.md
    # IPv4-mapped / 6to4 / Teredo embeddings unwrap to the v4 host.
    mapped = getattr(ip, "ipv4_mapped", None) or getattr(
        ip, "sixtofour", None) or getattr(ip, "teredo", None)
    if mapped is not None:
        ip = mapped[1] if isinstance(mapped, tuple) else mapped
    extra = (
        ipaddress.ip_network("100.64.0.0/10"),   # CGNAT / Tailscale
        ipaddress.ip_network("fec0::/10"),       # deprecated site-local
        ipaddress.ip_network("192.0.0.0/24"),    # IETF special registry
        ipaddress.ip_network("198.18.0.0/15"),   # benchmarking
    )
    if any(ip.version == net.version and ip in net for net in extra):
        return True
    return bool(ip.is_loopback or ip.is_private or ip.is_link_local
                or ip.is_reserved or ip.is_multicast
                or ip.is_unspecified or not ip.is_global)


def _aton_part(part):
    """One inet_aton component: hex 0x.., octal 0.., else decimal."""
    if re.fullmatch(r"0x[0-9a-f]+", part):
        return int(part, 16)
    if re.fullmatch(r"0[0-7]+", part):
        return int(part, 8)
    if re.fullmatch(r"\d+", part):
        return int(part, 10)
    return None


def _looks_like_aton_ipv4(h):
    parts = h.split(".")
    return 1 <= len(parts) <= 4 and all(
        re.fullmatch(r"(0x[0-9a-f]+|\d+)", p or "") for p in parts)


def _parse_aton_ipv4(h):
    """Parse inet_aton IPv4 spellings; None when not numeric form."""
    import ipaddress
    if not _looks_like_aton_ipv4(h):
        return None
    parts = [_aton_part(p) for p in h.split(".")]
    if any(p is None for p in parts):
        return None
    try:
        if len(parts) == 1:
            return ipaddress.IPv4Address(parts[0])
        # Last part spans the remaining bytes (127.1 == 127.0.0.1).
        head, last = parts[:-1], parts[-1]
        if any(p > 255 for p in head):
            return None
        tail_bytes = 4 - len(head)
        if last >= 256 ** tail_bytes:
            return None
        value = 0
        for p in head:
            value = (value << 8) | p
        value = (value << (8 * tail_bytes)) | last
        return ipaddress.IPv4Address(value)
    except (ValueError, OverflowError):
        return None


def is_private_host(host):
    """Public wrapper: loopback/private/link-local host check."""
    return _is_private_host(host)


def check_landed_url(url) -> None:
    """Post-navigation guard for eval/click/keys/back (D3).

    ``drive_eval`` is full-power for authorized agents, but a
    navigation it (or a click, or Ctrl+L typing) triggers must not
    land on file://, browser-internal pages, or loopback/private
    http — that is how the guard was defeated. Raises GuardError;
    the drive lane then parks the page on about:blank.
    """
    if not url or url == "about:blank":
        return
    check_url(url)


def upload_dirs() -> list:
    """Resolved upload-allowlist directories (env or media defaults)."""
    raw = os.environ.get("ANTIDETECT_UPLOAD_DIRS", "")
    if not raw.strip():
        raw = str(_setting("agent_upload_dirs") or "")
        # Dashboard stores one dir per line; env uses pathsep.
        raw = raw.replace("\n", os.pathsep)
    parts = raw.split(os.pathsep) if raw.strip() else list(
        _DEFAULT_UPLOAD_DIRS)
    return [os.path.realpath(os.path.expanduser(p.strip()))
            for p in parts if p.strip()]


def upload_extensions() -> set:
    """Allowed upload extensions (with dot, lowercase)."""
    raw = os.environ.get("ANTIDETECT_UPLOAD_EXTENSIONS", "") \
        or str(_setting("agent_upload_extensions") or "") \
        or _DEFAULT_UPLOAD_EXTENSIONS
    return {"." + e.strip().lower().lstrip(".")
            for e in raw.split(",") if e.strip()}


def _is_under(path: str, root: str) -> bool:
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:  # different drives on Windows
        return False


def check_upload_files(paths) -> list:
    """Resolve upload paths, refusing anything outside the allowlist.

    Returns the resolved absolute paths. Raises :class:`GuardError`
    with an operator-actionable message on the first violation.
    """
    if not paths or not isinstance(paths, (list, tuple)):
        raise GuardError("upload needs files:[paths]")
    if len(paths) > MAX_UPLOAD_FILES:
        raise GuardError("at most %d files per upload" % MAX_UPLOAD_FILES)
    roots = upload_dirs()
    extensions = upload_extensions()
    from src import paths as _paths
    data_home = os.path.realpath(_paths.data_dir())
    resolved = []
    for raw in paths:
        if not isinstance(raw, str) or not raw.strip():
            raise GuardError("upload file paths must be non-empty strings")
        path = os.path.realpath(os.path.expanduser(raw.strip()))
        if _is_under(path, data_home):
            raise GuardError(
                "'%s' is inside the antidetect data home and can never "
                "be uploaded" % raw)
        if not any(_is_under(path, root) for root in roots):
            raise GuardError(
                "'%s' is outside the upload directories (%s); the "
                "operator can widen ANTIDETECT_UPLOAD_DIRS"
                % (raw, os.pathsep.join(roots)))
        parts = path.split(os.sep)
        if any(part.startswith(".") and part not in (".", "..")
               for part in parts if part):
            raise GuardError(
                "'%s' is a hidden path and cannot be uploaded" % raw)
        base = os.path.basename(path)
        if (path.lower().endswith(SECRET_SUFFIXES)
                or base.startswith("id_") or base == ".env"):
            raise GuardError(
                "'%s' looks like a key or secret and cannot be uploaded"
                % raw)
        if os.path.splitext(path)[1].lower() not in extensions:
            raise GuardError(
                "'%s' is not an allowed file type (%s); the operator "
                "can widen ANTIDETECT_UPLOAD_EXTENSIONS"
                % (raw, ", ".join(sorted(extensions))))
        if not os.path.isfile(path):
            raise GuardError("'%s' is not a file" % raw)
        if os.path.getsize(path) > MAX_UPLOAD_BYTES:
            raise GuardError(
                "'%s' is larger than %d MB"
                % (raw, MAX_UPLOAD_BYTES // 1024 // 1024))
        resolved.append(path)
    return resolved
