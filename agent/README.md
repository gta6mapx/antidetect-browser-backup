# Agent Access — let AI agents run this browser

Any AI agent can fully operate the Antidetect Browser through its API:
create profiles, attach proxies, launch browsers, and **drive the pages**
(open sites, click, type, read content, screenshots, run JS) — e.g. to
manage accounts and publish content.

Two ways in, same API underneath:

| Who | How |
|---|---|
| An agent **on this PC** (Claude Code, OpenCode, VS Code) | the MCP server in this folder (below) |
| An agent **on another machine** (e.g. Muse on the owner's server) | the same HTTP API over Tailscale — see `docs/TAILSCALE.md` in the repo root docs or ask the owner |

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

Profiles: `list_profiles`, `create_profile`, `launch_profile`,
`stop_profile`, `profile_status`.

Browser driving (a *drive session* launches the profile's browser under
agent control — the profile must not already be running in the
dashboard): `drive_open`, `drive_goto`, `drive_click`, `drive_fill`,
`drive_type` (real keystrokes), `drive_press`, `drive_wait_for`,
`drive_content` (read the page), `drive_screenshot`, `drive_eval`
(run JS), `drive_close`.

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
