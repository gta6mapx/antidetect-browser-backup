# Agent Access — let AI agents run this browser

Any AI agent can fully operate the Antidetect Browser through its API:
create profiles, attach proxies, launch browsers, and **drive the pages**
(open sites, click, type, read content, screenshots, run JS) — e.g. to
manage accounts and publish content.

Two ways in, same API underneath:

| Who | How |
|---|---|
| An agent **on this PC** (Claude Code, OpenCode, VS Code) | the MCP server in this folder (below) — or the hosted MCP (next section), no install |
| An agent **on another machine** (e.g. Muse on the owner's server) | the hosted MCP or the same HTTP API over Tailscale — see "Hosted MCP" below; the tunnel address itself comes from the owner |

## Hosted MCP — no install

The dashboard itself serves MCP at **`/mcp`** (streamable HTTP). Any
MCP-capable agent connects with just the URL and its API key — no
script to install or run:

- On this PC: `http://127.0.0.1:8765/mcp`
- From another machine: `https://<tailscale-or-tunnel-address>/mcp`
  (the same address as the dashboard, with `/mcp` added)

Every request carries the key as a header:
`Authorization: Bearer <your-api-key>` (create the key as in step 1
below — the scopes decide what the agent may do).

**Claude Code:**

```bat
claude mcp add --transport http antidetect http://127.0.0.1:8765/mcp --header "Authorization: Bearer paste-your-key-here"
```

**Generic MCP config (JSON)** — for clients that take a server URL:

```json
{
  "mcpServers": {
    "antidetect": {
      "url": "http://127.0.0.1:8765/mcp",
      "headers": { "Authorization": "Bearer paste-your-key-here" }
    }
  }
}
```

The hosted server exposes the same tools as the local MCP script
(step 4), including profile edit/delete. One difference:
`drive_screenshot` returns the PNG as base64 in its result
(`screenshot_b64`) instead of saving a file — the browser runs on the
server, not on the agent's machine.

Prefer the hosted MCP whenever the agent supports remote/HTTP MCP
servers; use the local script below only for agents that can only run
stdio servers.

## 1. Create an API key

Dashboard → **API** page → tick scopes **read, write, launch, drive** →
create key. Copy the key (shown once).

## 2. Install the MCP server (once, on this PC)

```bat
cd agent
py -m pip install -r requirements-agent.txt
```

## 3. Register it with your agent

Set the key first (Windows, user environment):

```bat
setx ANTIDETECT_API_KEY "paste-your-key-here"
```

**Claude Code** — add to `.mcp.json` in your project (or run
`claude mcp add antidetect -- python C:\path\to\agent\mcp_server.py`):

```json
{
  "mcpServers": {
    "antidetect": {
      "command": "python",
      "args": ["C:\\path\\to\\antidetect-browser\\agent\\mcp_server.py"],
      "env": { "ANTIDETECT_API_KEY": "paste-your-key-here" }
    }
  }
}
```

**OpenCode** — add to `opencode.json`:

```json
{
  "mcp": {
    "antidetect": {
      "type": "local",
      "command": ["python", "C:\\path\\to\\antidetect-browser\\agent\\mcp_server.py"],
      "environment": { "ANTIDETECT_API_KEY": "paste-your-key-here" }
    }
  }
}
```

**VS Code** — add to `.vscode/mcp.json`:

```json
{
  "servers": {
    "antidetect": {
      "command": "python",
      "args": ["C:\\path\\to\\antidetect-browser\\agent\\mcp_server.py"],
      "env": { "ANTIDETECT_API_KEY": "paste-your-key-here" }
    }
  }
}
```

## 4. Tools the agent gets

Profiles: `list_profiles`, `get_profile`, `create_profile`,
`create_profiles_bulk` (pattern + proxy pool), `clone_profile` (fresh
identity, no session copied), `edit_profile`, `delete_profile`,
`launch_profile`, `stop_profile`, `profile_status`,
`list_extensions`, `set_proxies`, `check_proxy`, `check_profile_ip`
(geo cross-check), `check_fingerprint` (live leak probe).

Browser driving (a *drive session* launches the profile's browser under
agent control — the profile must not already be running in the
dashboard): `drive_open`, `drive_goto`, `drive_click`, `drive_fill`,
`drive_type` (real keystrokes), `drive_press`, `drive_wait_for`,
`drive_content` (read the page), `drive_screenshot`, `drive_eval`
(run JS), `drive_close`. Plus `drive_snapshot` (accessibility tree for
picking selectors), `drive_back`/`drive_forward`, tab tools
(`drive_tabs`, `drive_tab_new`, `drive_tab_select`, `drive_tab_close`),
`drive_scroll`, `drive_hover`, `drive_select`, `drive_upload` (paths on
the dashboard PC, restricted to the operator's upload allowlist —
`ANTIDETECT_UPLOAD_DIRS`/`ANTIDETECT_UPLOAD_EXTENSIONS`, media folders
by default), `drive_reload`, `drive_drag`, `drive_keyboard_type`,
`drive_click_at`, `drive_fill_form`, `drive_console_logs`,
`drive_network_log`, `drive_get_storage`/`drive_set_storage`, and
`drive_request_human`/`drive_human_status` for captcha/2FA handoffs.
Navigation is scheme-guarded (http/https/about:blank unless the
operator widens `ANTIDETECT_AGENT_ALLOW_SCHEMES`). Snapshot elements
carry refs (`e1`, `e2`, ...) usable as selectors; `changes=true` on
goto/click attaches an added/removed element diff; every drive result
carries a `challenge` field (captcha/Cloudflare detection). Clicks/typing/scrolling are humanized per profile
by default (`humanize: false` per command opts out).

Also: `list_adspower_profiles` / `import_adspower_full_session`,
`cookie_export` / `cookie_import` (stopped profile, write scope; results
are file-name/count only — cookie values are never returned), and
`warmup_run` / `warmup_status`. Both MCP surfaces expose the same 54
tools from one table (`src/api/v1.py` `MCP_TOOL_TABLE`); verify with
`python agent/sync_mcp.py`.

Typical flow for publishing in a profile:

```
drive_open("fb-page-1")
drive_goto("fb-page-1", "https://www.facebook.com/...")
drive_content("fb-page-1")            # see where you are
drive_click / drive_type ...          # do the work
drive_screenshot("fb-page-1", "proof.png")
drive_close("fb-page-1")
```

## Honest limits

- Creating brand-new accounts (Gmail, social) usually demands phone
  verification / CAPTCHA — the agent stops there and the human does
  that one step. Managing existing accounts and publishing works.
- One browser per profile: a profile open in the dashboard cannot be
  drive-opened, and vice versa (the API answers 409).

> **Security (deep10 F1):** the AdsPower-compat facade accepts DIRECT
> loopback connections only — requests arriving via Tailscale Serve /
> header-adding tunnels or reverse proxies are refused, because Host
> is then attacker-controlled. A raw TCP tunnel (ssh -R, frp) adds no
> headers and is indistinguishable from a local tool: never expose
> the dashboard that way while the facade is on. Remote AI uses the Bearer
> API / hosted MCP. Scope honesty: `profiles:drive` = full in-page
> control (eval/storage/screenshots — treat as full account access);
> `profiles:write` = create/edit/PERMANENT delete + cookie import/export;
> `profiles:read` is read-only (active proxy/IP checks need write).
> A key cannot answer its own human handoff.
