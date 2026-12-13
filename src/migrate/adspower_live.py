"""Thin client for the AdsPower Local API (live profiles on the PC).

Used by the NEXT gate of the Full Session Import feature: start an
existing AdsPower profile, take the CDP endpoint from the response,
hand it to :mod:`src.migrate.session_extract`, then stop the profile.

API SHAPE (AdsPower Local API v1, the long-standing documented one;
base ``http://127.0.0.1:50325``):

* ``GET  /api/v1/user/list?page=1&page_size=100``
  -> ``{"code": 0, "msg": "success",
        "data": {"list": [{user_id, name, group_name,
                           user_proxy_config, ...}],
                 "page": 1, "page_size": 100, "total": N}}``
* ``POST /api/v1/browser/start`` body ``{"user_id": "<id>"}``
  -> ``{"code": 0, "data": {"ws": {"puppeteer": "ws://127.0.0.1:<port>/...",
                                   "selenium": "127.0.0.1:<port>"},
                             "debug_port": "<port>",
                             "webdriver": "<path to chromedriver>"}}``
* ``POST /api/v1/browser/stop`` body ``{"user_id": "<id>"}``
  -> ``{"code": 0, "data": {}}``
* ``GET  /api/v1/browser/active?user_id=<id>``
  -> ``{"code": 0, "data": {"status": "Active"|"Inactive", ...}}``

(A v2 API also exists — ``/api/v2/browser-profile/*`` with
``profile_id`` instead of ``user_id``. v1 was chosen for this client
because the settings importer's export handling already targets the
v1 ``{"data": {"list": [...]}}`` shape; switching later is a small,
contained change here.)

The API key (AdsPower: Settings -> API, only needed when the user
enabled API-key security) is taken from the ``api_key`` parameter or
the ``ADSPOWER_API_KEY`` environment variable and sent as a Bearer
header. It is NEVER hardcoded and NEVER logged. Only the standard
library is used.
"""

import src._vendor  # noqa: F401  (must stay first: keeps vendored deps importable)

import json
import os
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_BASE_URL = "http://127.0.0.1:50325"
API_KEY_ENV_VAR = "ADSPOWER_API_KEY"


class AdsPowerError(RuntimeError):
    """The AdsPower Local API returned an error or was unreachable."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class AdsPowerClient:
    """Minimal AdsPower Local API client (stdlib HTTP only)."""

    def __init__(self, base_url=DEFAULT_BASE_URL, api_key=None, timeout=30):
        # L6: the API key must only ever go to a loopback AdsPower
        # Local API, never an arbitrary base_url.
        parsed = urllib.parse.urlparse(str(base_url))
        if parsed.scheme not in ("http", "https") or \
                (parsed.hostname or "") not in (
                    "127.0.0.1", "localhost", "::1"):
            raise AdsPowerError(
                "AdsPower base_url must be a loopback http(s) URL")
        self.base_url = str(base_url).rstrip("/")
        self.api_key = (api_key if api_key is not None
                        else os.environ.get(API_KEY_ENV_VAR))
        self.timeout = timeout

    # -- transport ------------------------------------------------------
    def _request(self, method, path, body=None, params=None):
        url = self.base_url + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data = None
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = "Bearer " + self.api_key
        if body is not None:
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers,
                                     method=method)
        # No redirects: a loopback service must not bounce the
        # Bearer key elsewhere.
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                body = resp.read(16 * 1024 * 1024 + 1)
                if len(body) > 16 * 1024 * 1024:
                    raise AdsPowerError(
                        "AdsPower Local API response too large")
                payload = json.loads(body.decode("utf-8"))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise AdsPowerError(
                "AdsPower Local API %s %s failed: %s" % (method, path, exc))
        if not isinstance(payload, dict) or payload.get("code") != 0:
            msg = payload.get("msg") if isinstance(payload, dict) else None
            raise AdsPowerError(
                "AdsPower Local API %s %s returned an error: %s"
                % (method, path, msg or "unexpected response"))
        return payload.get("data") or {}

    # -- endpoints --------------------------------------------------------
    def list_profiles(self, page=1, page_size=100) -> list:
        """Return the raw profile dicts from ``/api/v1/user/list``."""
        data = self._request("GET", "/api/v1/user/list",
                             params={"page": page, "page_size": page_size})
        profiles = data.get("list")
        if not isinstance(profiles, list):
            raise AdsPowerError(
                "AdsPower user/list response carried no profile list")
        return profiles

    def start_profile(self, profile_id, **kwargs) -> dict:
        """Start a profile; return the ``data`` block (ws/debug_port/...).

        Extra keyword arguments are passed through in the request body
        (e.g. ``headless=1``) for forward compatibility.
        """
        body = dict(kwargs)
        body["user_id"] = str(profile_id)  # kwargs cannot override
        return self._request("POST", "/api/v1/browser/start", body=body)

    def stop_profile(self, profile_id) -> dict:
        """Stop a running profile."""
        return self._request("POST", "/api/v1/browser/stop",
                             body={"user_id": str(profile_id)})

    def active_profile(self, profile_id) -> dict:
        """Return the ``data`` block of ``/api/v1/browser/active``."""
        return self._request("GET", "/api/v1/browser/active",
                             params={"user_id": str(profile_id)})

    # -- helpers ----------------------------------------------------------
    @staticmethod
    def cdp_endpoint(start_data) -> str:
        """Build the CDP HTTP endpoint from a start response's data."""
        raw = (start_data or {}).get("debug_port")
        try:
            port = int(raw)
        except (TypeError, ValueError):
            port = 0
        if not 1 <= port <= 65535:
            raise AdsPowerError(
                "AdsPower start response carried no valid debug_port")
        return "http://127.0.0.1:%d" % port
