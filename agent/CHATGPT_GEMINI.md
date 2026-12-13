# Give ANY AI access — ChatGPT, Gemini & co.

The antidetect browser itself only ever runs on **this PC**. An outside
AI (ChatGPT, Gemini, ...) reaches it through:

1. a **tunnel** from this PC to a public https address (below), and
2. its **own API key** (Dashboard → API page; scopes read/write/launch/
   drive — one key per AI, revoke it when that AI is done).

With that, the AI gets full control through the API: create / edit /
delete / launch profiles, and **drive** any profile's browser (open
pages, click, type, read, screenshot) to work in its accounts and
publish content.

> Agents on your own network or in your Tailscale tailnet do NOT need
> this tunnel — see `README.md`. The tunnel is only for cloud AIs
> (ChatGPT/Gemini servers), which cannot join Tailscale.

## Step 1 — Cloudflare Tunnel (on this PC)

Install cloudflared (one time):

```bat
winget install --id Cloudflare.cloudflared
```

Quick test tunnel (address changes every restart — testing only):

```bat
cloudflared tunnel --url http://127.0.0.1:8765
```

It prints an address like `https://random-words.trycloudflare.com`.
That is your tunnel address.

For a **stable** address: create a named tunnel in the Cloudflare
dashboard (Zero Trust → Networks → Tunnels) on a domain you own, route
it to `http://127.0.0.1:8765`, and — important hardening — add a
Cloudflare WAF rule that only allows paths starting with `/api/v1/`
and blocks everything else, so the dashboard's own pages stay
unreachable from the internet even on the tunnel address.

Keep the dashboard running (`run.bat`) and the tunnel running whenever
an outside AI should work.

## Step 2 — Point the schema at your tunnel

Open `agent/openapi.json` and replace `https://YOUR-TUNNEL-ADDRESS`
with your real tunnel address (or set it and re-run
`agent/make_openapi.py` after editing the placeholder there).

## Step 3a — ChatGPT (Custom GPT)

Requires a ChatGPT plan with GPT creation.

1. ChatGPT → Explore GPTs → **Create** → **Configure**.
2. Name it e.g. "Antidetect Operator". Paste these instructions:

   > You operate the user's antidetect browser through the provided
   > actions. You can list, create, edit and launch profiles, and
   > drive a profile's browser with drive_open / drive_cmd (actions:
   > goto, click, fill, type, press, wait_for, wait, screenshot,
   > content, eval) and drive_close. To publish or manage an account:
   > drive_open the profile, goto the site, use drive_content to see
   > the page before acting, then click/type as needed, and
   > drive_close when finished. Never invent profile names — list
   > profiles first. If a site asks for phone verification or a
   > CAPTCHA, stop and tell the user that step is theirs.
3. **Create new action** → paste the full contents of
   `agent/openapi.json`.
4. In the action's **Authentication**: type **API Key**, auth type
   **Bearer**, paste a key you created for ChatGPT in the dashboard
   (API page, all four scopes).
5. Save. Now chat with this GPT: "Create a profile called test-9",
   "Open profile fb-1 and post this text on my page: ...".

## Step 3b — Gemini

- **Hosted MCP (any MCP-capable client, incl. Gemini CLI):** the
  dashboard serves MCP at `/mcp` on the tunnel address — connect with
  the URL `https://<tunnel-address>/mcp` and the header
  `Authorization: Bearer <key>`; nothing to install (see
  `README.md`, "Hosted MCP — no install").
- **Gemini CLI** (stdio MCP only): use `agent/mcp_server.py`
  exactly as in `README.md`, but set
  `ANTIDETECT_API_URL` to the **tunnel address** (or the Tailscale
  address when the CLI runs on a tailnet machine).
- **Gemini app** (gemini.google.com): Google offers no way to attach
  your own tools there — use the CLI route, or a small app built on
  the Gemini API with these same REST endpoints as function calls.

## Security rules (do not skip)

- One API key **per AI/service**; name keys after their user
  ("chatgpt", "gemini-cli", ...). Revoke from the dashboard API page
  the moment one is no longer used.
- Never paste a key into a chat, email or document — only into the
  target service's own key field.
- The tunnel makes the API reachable from the internet; the key is
  the lock. Prefer the named-tunnel + `/api/v1/`-only WAF setup for
  anything beyond a quick test, and stop the tunnel when no outside
  AI needs access.

> **Security (deep10 F1):** never expose the AdsPower-compat facade
> through Serve/tunnel — it now refuses forwarded requests outright
> (direct 127.0.0.1 on the PC only). Use the Bearer API/MCP remotely.
