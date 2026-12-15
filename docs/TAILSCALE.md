# Remote agent access over Tailscale

The dashboard listens on `127.0.0.1:8765` on the owner's PC. To let
an authorized AI on another machine use the hosted MCP / Bearer API:

1. Install Tailscale on the PC and the agent machine; sign both into
   the same tailnet.
2. On the PC, expose only the dashboard port to the tailnet:

   ```
   tailscale serve --bg http://127.0.0.1:8765
   ```

   This gives an `https://<pc-name>.<tailnet>.ts.net` address.
3. Create an API key in the dashboard (sidebar -> API) with the
   scopes the agent needs, and give the agent the address + key.
   MCP endpoint: `https://<address>/mcp` with
   `Authorization: Bearer <key>`; REST: `https://<address>/api/v1/...`.
4. Never use a raw TCP tunnel (ssh -R / frp / bore) to expose the
   dashboard while the AdsPower-compat facade is enabled: it adds
   no forwarding headers, so facade requests through it look like
   local tools. Tailscale Serve adds forwarding headers and the
   facade refuses those requests; the Bearer API/MCP still work.

Stop sharing with `tailscale serve reset`.
