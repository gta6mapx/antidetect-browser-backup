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

mcp = FastMCP("antidetect-browser")


def _call(method, path, body=None, timeout=120):
    url = BASE + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Bearer " + KEY)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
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

@mcp.tool()
def list_profiles() -> str:
    """List all browser profiles with their launch status."""
    return json.dumps(_call("GET", "/api/v1/profiles"), indent=1)


@mcp.tool()
def create_profile(name: str, os: str = "windows", proxy_name: str = "",
                   client_tag: str = "") -> str:
    """Create a new profile. proxy_name optionally attaches a saved proxy."""
    body = {"name": name, "os": os}
    if proxy_name:
        body["proxy_name"] = proxy_name
    if client_tag:
        body["client_tag"] = client_tag
    return json.dumps(_call("POST", "/api/v1/profiles", body), indent=1)


@mcp.tool()
def launch_profile(name: str) -> str:
    """Launch a profile's browser from the dashboard (normal window)."""
    return json.dumps(
        _call("POST", "/api/v1/profiles/%s/launch" % _q(name)), indent=1)


@mcp.tool()
def stop_profile(name: str) -> str:
    """Stop a dashboard-launched profile's browser."""
    return json.dumps(
        _call("POST", "/api/v1/profiles/%s/stop" % _q(name)), indent=1)


@mcp.tool()
def profile_status(name: str) -> str:
    """Launch status of one profile (starting/running/stopped/...)."""
    return json.dumps(
        _call("GET", "/api/v1/profiles/%s/status" % _q(name)), indent=1)


@mcp.tool()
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


@mcp.tool()
def delete_profile(name: str) -> str:
    """Permanently delete a profile (refused while it is running)."""
    return json.dumps(
        _call("DELETE", "/api/v1/profiles/%s" % _q(name)), indent=1)


# ---------------------------------------------------------------------------
# Drive sessions (agent-controlled browser)
# ---------------------------------------------------------------------------

@mcp.tool()
def drive_open(name: str) -> str:
    """Open an agent drive session for a profile: launches its browser
    under your control so you can use drive_goto/drive_click/... on it.
    The profile must not already be running in the dashboard."""
    return json.dumps(
        _call("POST", "/api/v1/profiles/%s/drive/open" % _q(name),
              timeout=180), indent=1)


@mcp.tool()
def drive_close(name: str) -> str:
    """Close the drive session and its browser."""
    return json.dumps(
        _call("POST", "/api/v1/profiles/%s/drive/close" % _q(name)),
        indent=1)


def _cmd(name, body):
    return _call("POST", "/api/v1/profiles/%s/drive/cmd" % _q(name), body)


@mcp.tool()
def drive_goto(name: str, url: str) -> str:
    """Navigate the driven browser to a URL. Returns final URL + title."""
    return json.dumps(_cmd(name, {"action": "goto", "url": url}), indent=1)


@mcp.tool()
def drive_click(name: str, selector: str) -> str:
    """Click an element (CSS selector) in the driven browser."""
    return json.dumps(
        _cmd(name, {"action": "click", "selector": selector}), indent=1)


@mcp.tool()
def drive_fill(name: str, selector: str, text: str) -> str:
    """Set a form field's value (fast, no keystrokes)."""
    return json.dumps(
        _cmd(name, {"action": "fill", "selector": selector, "text": text}),
        indent=1)


@mcp.tool()
def drive_type(name: str, selector: str, text: str) -> str:
    """Type text into a field with real keystrokes (human-like)."""
    return json.dumps(
        _cmd(name, {"action": "type", "selector": selector, "text": text}),
        indent=1)


@mcp.tool()
def drive_press(name: str, key: str) -> str:
    """Press a keyboard key, e.g. 'Enter', 'Tab', 'Escape'."""
    return json.dumps(
        _cmd(name, {"action": "press", "key": key}), indent=1)


@mcp.tool()
def drive_wait_for(name: str, selector: str) -> str:
    """Wait until an element appears on the page."""
    return json.dumps(
        _cmd(name, {"action": "wait_for", "selector": selector}), indent=1)


@mcp.tool()
def drive_content(name: str) -> str:
    """Read the current page: URL, title and visible text."""
    return json.dumps(_cmd(name, {"action": "content"}), indent=1)


@mcp.tool()
def drive_screenshot(name: str, path: str = "") -> str:
    """Screenshot the driven browser. Saves to `path` if given and
    returns the file path; otherwise returns size info only."""
    result = _cmd(name, {"action": "screenshot"})
    shot = result.pop("screenshot_b64", "")
    if path and shot:
        with open(path, "wb") as fh:
            fh.write(base64.b64decode(shot))
        result["saved_to"] = path
    result["bytes"] = len(shot) * 3 // 4 if shot else 0
    return json.dumps(result, indent=1)


@mcp.tool()
def drive_eval(name: str, script: str) -> str:
    """Run JavaScript in the page and return its (JSON-able) result.
    Use for anything the other drive tools cannot express."""
    return json.dumps(
        _cmd(name, {"action": "eval", "script": script}), indent=1)


if __name__ == "__main__":
    mcp.run()
