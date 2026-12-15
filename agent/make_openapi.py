#!/usr/bin/env python3
"""Generate agent/openapi.json: the /api/v1-only OpenAPI schema used by
ChatGPT Custom GPT Actions (and any other OpenAPI consumer).

Run from the repo root:  .venv/bin/python agent/make_openapi.py
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.gui.server import create_app  # noqa: E402

app = create_app()
spec = app.openapi()

# Keep only the external automation API — and only the Bearer-auth
# profile/drive routes. Key and webhook management stay dashboard-admin
# only and are deliberately NOT exposed to agents. The dashboard
# migrate routes (/api/migrate/*) are likewise excluded on purpose
# (D14): they are session-authenticated import tools, not Bearer API.
spec["paths"] = {
    p: ops for p, ops in spec["paths"].items()
    if p.startswith("/api/v1/profiles")
    or p.startswith("/api/v1/proxies")
    or p.startswith("/api/v1/migrate/adspower")}
spec["info"] = {
    "title": "Antidetect Browser — Agent API",
    "version": "1.0.0",
    "description": (
        "Full control of the owner's antidetect browser: create, edit, "
        "launch and delete profiles, and drive a profile's browser "
        "(open pages, click, type, read content, screenshots) to manage "
        "accounts and publish content. Every call needs the API key as "
        "a Bearer token."),
}
# Placeholder — replace with the real tunnel address before importing
# into a Custom GPT (see agent/CHATGPT_GEMINI.md).
spec["servers"] = [{"url": "https://YOUR-TUNNEL-ADDRESS"}]
components = spec.setdefault("components", {})
components["securitySchemes"] = {
    "bearerAuth": {"type": "http", "scheme": "bearer"}}
spec["security"] = [{"bearerAuth": []}]

out = os.path.join(os.path.dirname(__file__), "openapi.json")
with open(out, "w") as fh:
    json.dump(spec, fh, indent=1)
print("wrote", out, "with", len(spec["paths"]), "paths")
for path in sorted(spec["paths"]):
    print(" ", path, ",".join(sorted(spec["paths"][path])))
