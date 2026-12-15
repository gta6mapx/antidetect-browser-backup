#!/usr/bin/env python3
"""MCP server for the Antidetect Browser — lets a local AI agent
(Claude Code, OpenCode, VS Code, ...) fully operate the browser:

  * create / list / launch / stop profiles (dashboard API v1)
  * drive a profile's browser page-by-page (goto, click, fill, type,
    screenshot, read content, run JS) via agent drive sessions

Run it from the agent's MCP config (see README.md in this folder).
Configuration is by environment:

  ANTIDETECT_API_URL   dashboard base URL (default http://127.0.0.1:8765)
  ANTIDETECT_API_KEY   API key with scopes profiles:read/write/launch/drive
                       (create it in the dashboard's API page)

Only the Python standard library is used for HTTP, so this server runs
anywhere Python 3.10+ and the ``mcp`` package are installed.
"""

import base64
import json
import os
import urllib.error
import urllib.request

from mcp.server.fastmcp import FastMCP

BASE = os.environ.get("ANTIDETECT_API_URL", "http://127.0.0.1:8765").rstrip("/")
KEY = os.environ.get("ANTIDETECT_API_KEY", "")


def _check_base_url(base):
    """Refuse to send the API key over plaintext http to a
    non-loopback host (env typo = key leak). Operator override:
    ANTIDETECT_ALLOW_INSECURE_HTTP=1 (e.g. trusted LAN/tailnet IP)."""
    from urllib.parse import urlsplit
    parts = urlsplit(base)
    host = (parts.hostname or "").lower()
    if parts.scheme == "http" and host not in (
            "127.0.0.1", "localhost", "::1") and os.environ.get(
            "ANTIDETECT_ALLOW_INSECURE_HTTP") != "1":
        raise SystemExit(
            "ANTIDETECT_API_URL %r is plaintext http to a "
            "non-loopback host; the API key would travel in clear. "
            "Use https (Tailscale Serve) or set "
            "ANTIDETECT_ALLOW_INSECURE_HTTP=1 if you accept it."
            % base)
    return base


BASE = _check_base_url(BASE)

mcp = FastMCP("antidetect-browser")

# Tool annotations mirrored from src/api/v1.MCP_TOOL_TABLE
# (read_only, destructive, open_world) — keep in sync via
# agent/sync_mcp.py, which verifies names on both surfaces.
_ANNOTATIONS = {
    'list_profiles': (True, False, False),
    'get_profile': (True, False, False),
    'create_profile': (False, False, False),
    'create_profiles_bulk': (False, False, False),
    'clone_profile': (False, False, False),
    'edit_profile': (False, False, False),
    'delete_profile': (False, True, False),
    'launch_profile': (False, False, True),
    'stop_profile': (False, False, False),
    'profile_status': (True, False, False),
    'list_extensions': (True, False, False),
    'set_proxies': (False, False, False),
    'check_proxy': (False, False, True),  # self-heals proxy state
    'check_profile_ip': (False, False, True),  # active probe, write scope
    'check_fingerprint': (True, False, True),
    'list_adspower_profiles': (False, False, False),  # write scope
    'import_adspower_full_session': (False, False, False),
    'drive_open': (False, False, True),
    'drive_close': (False, False, False),
    'drive_goto': (False, False, True),
    'drive_reload': (False, False, True),
    'drive_click': (False, False, True),
    'drive_click_at': (False, False, True),
    'drive_drag': (False, False, True),
    'drive_fill': (False, False, True),
    'drive_fill_form': (False, False, True),
    'drive_type': (False, False, True),
    'drive_keyboard_type': (False, False, True),
    'drive_press': (False, False, True),
    'drive_wait_for': (True, False, True),
    'drive_content': (True, False, True),
    'drive_screenshot': (False, False, True),  # writes file
    'drive_eval': (False, False, True),
    'drive_snapshot': (True, False, True),
    'drive_back': (False, False, True),
    'drive_forward': (False, False, True),
    'drive_tabs': (True, False, False),
    'drive_tab_new': (False, False, True),
    'drive_tab_select': (False, False, False),
    'drive_tab_close': (False, True, False),
    'drive_scroll': (False, False, True),
    'drive_hover': (False, False, True),
    'drive_select': (False, False, True),
    'drive_upload': (False, False, True),
    'drive_console_logs': (True, False, False),
    'drive_network_log': (True, False, False),
    'drive_get_storage': (True, False, True),
    'drive_set_storage': (False, False, True),
    'drive_request_human': (False, False, False),
    'drive_human_status': (True, False, False),
    'cookie_export': (False, False, False),
    'cookie_import': (False, True, False),
    'warmup_run': (False, False, True),
    'warmup_status': (True, False, False),
}

def tool(name):
    from mcp.types import ToolAnnotations
    read_only, destructive, open_world = _ANNOTATIONS.get(
        name, (False, False, False))
    return mcp.tool(annotations=ToolAnnotations(
        readOnlyHint=read_only, destructiveHint=destructive,
        openWorldHint=open_world))



def _call(method, path, body=None, timeout=120):
    url = BASE + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Bearer " + KEY)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    _opener = urllib.request.build_opener(_NoRedirect)
    try:
        with _opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        raise RuntimeError("HTTP %s on %s %s: %s"
                           % (exc.code, method, path, raw[:400]))
    except urllib.error.URLError as exc:
        raise RuntimeError(
            "cannot reach the antidetect dashboard at %s (%s) — "
            "is it running (pc\\run.bat)?" % (BASE, exc.reason))
    try:
        return json.loads(raw) if raw.strip() else {}
    except ValueError:
        return {"raw": raw[:2000]}


def _q(name):
    from urllib.parse import quote
    return quote(name, safe="")


# ---------------------------------------------------------------------------
# Profiles
# ---------------------------------------------------------------------------

@tool("list_profiles")
def list_profiles() -> str:
    """List all browser profiles with their launch status."""
    return json.dumps(_call("GET", "/api/v1/profiles"), indent=1)


@tool("create_profile")
def create_profile(name: str, os: str = "windows", proxy_name: str = "",
                   client_tag: str = "") -> str:
    """Create a new profile. proxy_name optionally attaches a saved proxy."""
    body = {"name": name, "os": os}
    if proxy_name:
        body["proxy_name"] = proxy_name
    if client_tag:
        body["client_tag"] = client_tag
    return json.dumps(_call("POST", "/api/v1/profiles", body), indent=1)


@tool("launch_profile")
def launch_profile(name: str) -> str:
    """Launch a profile's browser from the dashboard (normal window)."""
    return json.dumps(
        _call("POST", "/api/v1/profiles/%s/launch" % _q(name)), indent=1)


@tool("stop_profile")
def stop_profile(name: str) -> str:
    """Stop a dashboard-launched profile's browser."""
    return json.dumps(
        _call("POST", "/api/v1/profiles/%s/stop" % _q(name)), indent=1)


@tool("profile_status")
def profile_status(name: str) -> str:
    """Launch status of one profile (starting/running/stopped/...)."""
    return json.dumps(
        _call("GET", "/api/v1/profiles/%s/status" % _q(name)), indent=1)


@tool("edit_profile")
def edit_profile(name: str, fields_json: str) -> str:
    """Edit a profile. `fields_json` is a JSON object of fields to change
    (same fields as the dashboard edit): e.g. {"client_tag": "client-a",
    "proxy_name": "my-proxy"} — proxy_name "" detaches the proxy;
    {"custom_proxy": {"type": "socks5", "host": "1.2.3.4", "port": 1080}}
    sets a raw proxy; also os, engine, group_name, timezone, locale,
    user_agent, screen_width/screen_height, fingerprint modes and
    {"regenerate_fingerprint": true}. Refused while the profile runs."""
    try:
        fields = json.loads(fields_json)
    except ValueError as exc:
        raise RuntimeError("fields_json is not valid JSON: %s" % exc)
    if not isinstance(fields, dict):
        raise RuntimeError("fields_json must be a JSON object")
    return json.dumps(
        _call("PATCH", "/api/v1/profiles/%s" % _q(name), fields), indent=1)


@tool("delete_profile")
def delete_profile(name: str) -> str:
    """Permanently delete a profile (refused while it is running)."""
    return json.dumps(
        _call("DELETE", "/api/v1/profiles/%s" % _q(name)), indent=1)


# ---------------------------------------------------------------------------
# Drive sessions (agent-controlled browser)
# ---------------------------------------------------------------------------

@tool("drive_open")
def drive_open(name: str) -> str:
    """Open an agent drive session for a profile: launches its browser
    under your control so you can use drive_goto/drive_click/... on it.
    The profile must not already be running in the dashboard."""
    return json.dumps(
        _call("POST", "/api/v1/profiles/%s/drive/open" % _q(name),
              timeout=180), indent=1)


@tool("drive_close")
def drive_close(name: str) -> str:
    """Close the drive session and its browser."""
    return json.dumps(
        _call("POST", "/api/v1/profiles/%s/drive/close" % _q(name)),
        indent=1)


def _cmd(name, body):
    return _call("POST", "/api/v1/profiles/%s/drive/cmd" % _q(name), body)


@tool("drive_goto")
def drive_goto(name: str, url: str, changes: bool = False) -> str:
    """Navigate to a URL (http/https only); changes=true adds an
    added/removed element diff."""
    body = {"action": "goto", "url": url}
    if changes:
        body["changes"] = True
    return json.dumps(_cmd(name, body), indent=1)


@tool("drive_click")
def drive_click(name: str, selector: str, changes: bool = False) -> str:
    """Click an element (CSS selector or snapshot ref e12)."""
    body = {"action": "click", "selector": selector}
    if changes:
        body["changes"] = True
    return json.dumps(_cmd(name, body), indent=1)


@tool("drive_fill")
def drive_fill(name: str, selector: str, text: str) -> str:
    """Set a form field's value (fast, no keystrokes)."""
    return json.dumps(
        _cmd(name, {"action": "fill", "selector": selector, "text": text}),
        indent=1)


@tool("drive_type")
def drive_type(name: str, selector: str, text: str) -> str:
    """Type text into a field with real keystrokes (human-like)."""
    return json.dumps(
        _cmd(name, {"action": "type", "selector": selector, "text": text}),
        indent=1)


@tool("drive_press")
def drive_press(name: str, key: str) -> str:
    """Press a keyboard key, e.g. 'Enter', 'Tab', 'Escape'."""
    return json.dumps(
        _cmd(name, {"action": "press", "key": key}), indent=1)


@tool("drive_wait_for")
def drive_wait_for(name: str, selector: str) -> str:
    """Wait until an element appears on the page."""
    return json.dumps(
        _cmd(name, {"action": "wait_for", "selector": selector}), indent=1)


@tool("drive_content")
def drive_content(name: str) -> str:
    """Read the current page: URL, title and visible text."""
    return json.dumps(_cmd(name, {"action": "content"}), indent=1)


@tool("drive_screenshot")
def drive_screenshot(name: str, path: str = "") -> str:
    """Screenshot the driven browser. Saves under the data home's
    screenshots/ folder (basename of `path` only — arbitrary-path
    overwrite refused, D14) and returns the file path."""
    result = _cmd(name, {"action": "screenshot"})
    shot = result.pop("screenshot_b64", "")
    if path and shot:
        import os
        from src import paths as _paths
        folder = os.path.join(_paths.data_dir(), "screenshots")
        os.makedirs(folder, exist_ok=True)
        target = os.path.join(
            folder, os.path.basename(path) or "screenshot.png")
        with open(target, "wb") as fh:
            fh.write(base64.b64decode(shot))
        result["saved_to"] = target
    result["bytes"] = len(shot) * 3 // 4 if shot else 0
    return json.dumps(result, indent=1)


@tool("drive_eval")
def drive_eval(name: str, script: str) -> str:
    """Run JavaScript in the page and return its (JSON-able) result.
    Use for anything the other drive tools cannot express."""
    return json.dumps(
        _cmd(name, {"action": "eval", "script": script}), indent=1)


# ---------------------------------------------------------------------------
# AdsPower full-session import + expanded drive/cookie/warm-up surface
# (improvement #11 — kept in sync with src/api/v1.MCP_TOOL_TABLE by
# agent/sync_mcp.py; do not add tools here without adding them there)
# ---------------------------------------------------------------------------

@tool("list_adspower_profiles")
def list_adspower_profiles() -> str:
    """List profiles in the AdsPower app on the dashboard's PC."""
    return json.dumps(
        _call("GET", "/api/v1/migrate/adspower/profiles"), indent=1)


@tool("import_adspower_full_session")
def import_adspower_full_session(profile_id: str = "",
                                 profile_no: str = "") -> str:
    """Import one live AdsPower profile WITH logins/tabs as a NEW profile
    (counts-only result; refuses when the name already exists)."""
    body = {}
    if profile_id:
        body["profile_id"] = profile_id
    if profile_no:
        body["profile_no"] = profile_no
    return json.dumps(
        _call("POST", "/api/v1/migrate/adspower/full-session", body),
        indent=1)


@tool("drive_snapshot")
def drive_snapshot(name: str) -> str:
    """Accessibility snapshot of the driven page — pick selectors from it."""
    return json.dumps(_cmd(name, {"action": "snapshot"}), indent=1)


@tool("drive_back")
def drive_back(name: str) -> str:
    """Go back one page in the driven browser."""
    return json.dumps(_cmd(name, {"action": "back"}), indent=1)


@tool("drive_forward")
def drive_forward(name: str) -> str:
    """Go forward one page in the driven browser."""
    return json.dumps(_cmd(name, {"action": "forward"}), indent=1)


@tool("drive_tabs")
def drive_tabs(name: str) -> str:
    """List open tabs (index, url, title, active)."""
    return json.dumps(_cmd(name, {"action": "tabs"}), indent=1)


@tool("drive_tab_new")
def drive_tab_new(name: str, url: str = "") -> str:
    """Open a new tab (optionally at url) and switch to it."""
    body = {"action": "tab_new"}
    if url:
        body["url"] = url
    return json.dumps(_cmd(name, body), indent=1)


@tool("drive_tab_select")
def drive_tab_select(name: str, index: int) -> str:
    """Switch to the tab at index (see drive_tabs)."""
    return json.dumps(
        _cmd(name, {"action": "tab_select", "index": index}), indent=1)


@tool("drive_tab_close")
def drive_tab_close(name: str, index: int = -1) -> str:
    """Close a tab by index (default: active tab)."""
    body = {"action": "tab_close"}
    if index >= 0:
        body["index"] = index
    return json.dumps(_cmd(name, body), indent=1)


@tool("drive_scroll")
def drive_scroll(name: str, dy: float = 600, selector: str = "") -> str:
    """Humanized scroll by dy pixels, or scroll a selector into view."""
    body = {"action": "scroll", "dy": dy}
    if selector:
        body["selector"] = selector
    return json.dumps(_cmd(name, body), indent=1)


@tool("drive_hover")
def drive_hover(name: str, selector: str) -> str:
    """Hover an element (CSS selector)."""
    return json.dumps(
        _cmd(name, {"action": "hover", "selector": selector}), indent=1)


@tool("drive_select")
def drive_select(name: str, selector: str, value: str = "",
                 label: str = "") -> str:
    """Choose a <select> option by value or label."""
    body = {"action": "select", "selector": selector}
    if value:
        body["value"] = value
    elif label:
        body["label"] = label
    return json.dumps(_cmd(name, body), indent=1)


@tool("drive_upload")
def drive_upload(name: str, selector: str, files_json: str) -> str:
    """Upload files to a file input; files_json is a JSON list of paths
    ON THE DASHBOARD PC."""
    files = json.loads(files_json)
    if not isinstance(files, list) or not files:
        raise RuntimeError("files_json must be a non-empty JSON list")
    return json.dumps(_cmd(name, {"action": "upload",
                                  "selector": selector, "files": files}),
                      indent=1)


@tool("drive_request_human")
def drive_request_human(name: str, reason: str) -> str:
    """Ask the operator to step in (captcha/2FA). Poll drive_human_status."""
    return json.dumps(
        _cmd(name, {"action": "request_human", "reason": reason}), indent=1)


@tool("drive_human_status")
def drive_human_status(name: str) -> str:
    """Status of a drive_request_human handoff."""
    return json.dumps(
        _call("GET", "/api/v1/profiles/%s/drive/human" % _q(name)),
        indent=1)


@tool("cookie_export")
def cookie_export(name: str, fmt: str = "cookie-editor") -> str:
    """Export cookies to a file on the dashboard PC (stopped profile).
    Returns file name only — values are never returned."""
    return json.dumps(_call(
        "POST", "/api/v1/profiles/%s/cookies/export" % _q(name),
        {"fmt": fmt}), indent=1)


@tool("cookie_import")
def cookie_import(name: str, cookies_json: str = "", text: str = "",
                  clear: bool = False) -> str:
    """Import cookies into a stopped profile; returns count only."""
    body = {"clear": clear}
    if cookies_json:
        body["cookies"] = json.loads(cookies_json)
    if text:
        body["text"] = text
    return json.dumps(_call(
        "POST", "/api/v1/profiles/%s/cookies/import" % _q(name), body),
        indent=1)


@tool("warmup_run")
def warmup_run(name: str, scenario: str = "youtube") -> str:
    """Start a warm-up scenario for a stopped profile; poll warmup_status."""
    return json.dumps(_call(
        "POST", "/api/v1/profiles/%s/warmup/run" % _q(name),
        {"scenario": scenario}), indent=1)


@tool("warmup_status")
def warmup_status(name: str) -> str:
    """Warm-up state/result for a profile."""
    return json.dumps(_call(
        "GET", "/api/v1/profiles/%s/warmup/status" % _q(name)), indent=1)


# ---------------------------------------------------------------------------
# Lane G agent surface (kept in sync with src/api/v1.MCP_TOOL_TABLE by
# agent/sync_mcp.py; do not add tools here without adding them there)
# ---------------------------------------------------------------------------

@tool("get_profile")
def get_profile(name: str) -> str:
    """One profile's public view (never proxy password/cookies)."""
    return json.dumps(_call("GET", "/api/v1/profiles/%s" % _q(name)),
                      indent=1)


@tool("create_profiles_bulk")
def create_profiles_bulk(pattern: str, count: int, os: str = "windows",
                         proxy_names_json: str = "[]",
                         proxy_mode: str = "order",
                         client_tag: str = "", engine: str = "") -> str:
    """Bulk-create by pattern (must contain {n}) with a proxy pool;
    order mode refuses fewer proxies than profiles."""
    body = {"pattern": pattern, "count": count, "os": os,
            "proxy_names": json.loads(proxy_names_json or "[]"),
            "proxy_mode": proxy_mode}
    if client_tag:
        body["client_tag"] = client_tag
    if engine:
        body["engine"] = engine
    return json.dumps(_call("POST", "/api/v1/profiles/bulk", body),
                      indent=1)


@tool("clone_profile")
def clone_profile(name: str, new_name: str, proxy_name: str = "") -> str:
    """Clone configuration with a FRESH identity; cookies/tabs never
    copied, source proxy not shared unless proxy_name given."""
    body = {"new_name": new_name}
    if proxy_name:
        body["proxy_name"] = proxy_name
    return json.dumps(_call(
        "POST", "/api/v1/profiles/%s/clone" % _q(name), body), indent=1)


@tool("list_extensions")
def list_extensions(name: str) -> str:
    """List a profile's extensions (read-only for agents)."""
    return json.dumps(_call(
        "GET", "/api/v1/profiles/%s/extensions" % _q(name)), indent=1)


@tool("set_proxies")
def set_proxies(profiles_json: str, proxy_names_json: str,
                mode: str = "order") -> str:
    """Assign saved proxies to profiles from a pool (JSON lists)."""
    body = {"profiles": json.loads(profiles_json),
            "proxy_names": json.loads(proxy_names_json), "mode": mode}
    return json.dumps(_call("POST", "/api/v1/profiles/set-proxies", body),
                      indent=1)


@tool("check_proxy")
def check_proxy(proxy_name: str) -> str:
    """Health-check a saved proxy (exit IP/latency; no password)."""
    return json.dumps(_call(
        "POST", "/api/v1/proxies/%s/check" % _q(proxy_name)), indent=1)


@tool("check_profile_ip")
def check_profile_ip(name: str) -> str:
    """Geo cross-check: exit country vs persona timezone/locale."""
    return json.dumps(_call(
        "POST", "/api/v1/profiles/%s/ip/check" % _q(name)), indent=1)


@tool("check_fingerprint")
def check_fingerprint(name: str) -> str:
    """Live fingerprint leak probe on the drive session (open first)."""
    return json.dumps(_call(
        "POST", "/api/v1/profiles/%s/fingerprint/check" % _q(name),
        timeout=180), indent=1)


@tool("drive_reload")
def drive_reload(name: str) -> str:
    """Reload the driven page."""
    return json.dumps(_cmd(name, {"action": "reload"}), indent=1)


@tool("drive_drag")
def drive_drag(name: str, selector: str, target: str) -> str:
    """Drag an element onto a target (selectors or snapshot refs)."""
    return json.dumps(_cmd(name, {"action": "drag",
                                  "selector": selector,
                                  "target": target}), indent=1)


@tool("drive_keyboard_type")
def drive_keyboard_type(name: str, text: str) -> str:
    """Type into the currently focused element."""
    return json.dumps(_cmd(name, {"action": "keyboard_type",
                                  "text": text}), indent=1)


@tool("drive_click_at")
def drive_click_at(name: str, x: float, y: float) -> str:
    """Click at viewport coordinates."""
    return json.dumps(_cmd(name, {"action": "click_at", "x": x, "y": y}),
                      indent=1)


@tool("drive_fill_form")
def drive_fill_form(name: str, fields_json: str) -> str:
    """Fill many fields: JSON list of {selector, text} or selector->text."""
    return json.dumps(_cmd(name, {"action": "fill_form",
                                  "fields": json.loads(fields_json)}),
                      indent=1)


@tool("drive_console_logs")
def drive_console_logs(name: str, limit: int = 100) -> str:
    """Recent browser console entries from the drive session."""
    return json.dumps(_cmd(name, {"action": "console_logs",
                                  "limit": limit}), indent=1)


@tool("drive_network_log")
def drive_network_log(name: str, limit: int = 100) -> str:
    """Recent network responses (query strings stripped)."""
    return json.dumps(_cmd(name, {"action": "network_log",
                                  "limit": limit}), indent=1)


@tool("drive_get_storage")
def drive_get_storage(name: str, kind: str = "local") -> str:
    """Read local/session storage of the current origin."""
    return json.dumps(_cmd(name, {"action": "get_storage",
                                  "kind": kind}), indent=1)


@tool("drive_set_storage")
def drive_set_storage(name: str, items_json: str, kind: str = "local",
                      clear: bool = False) -> str:
    """Write storage items (JSON object; null removes a key)."""
    return json.dumps(_cmd(name, {"action": "set_storage", "kind": kind,
                                  "items": json.loads(items_json),
                                  "clear": clear}), indent=1)

if __name__ == "__main__":
    mcp.run()
