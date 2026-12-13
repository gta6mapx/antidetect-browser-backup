# Anti-Detect Browser

Stronger and more secure than AdsPower. Modular build on an open-source core
(Camoufox + Patchright) for managing multiple client profiles without bans or
spam flags. Target: ~1,000 profiles, login-once persistence, strict isolation.

**Status (Dec 2026):** in testing on the Windows PC; 700+ automated tests
(bare `pytest` at the repo root runs the suite — `pytest.ini` keeps it out
of `vendor/`; full run takes ~16 minutes on the dev VM, so run targeted
files while iterating).

## Features

- **Profiles** — create/edit/delete, groups, bulk import/export (CSV),
  soft-delete with Trash + restore, 100/page server pagination, search
- **Fingerprinting** — consistency validator (26 Firefox / 27 Chromium
  checks), high-entropy persona generator, per-profile language/timezone
  modes (Based on IP / Custom), geoip from proxy exit IP (geoip2 +
  GeoLite2 database, downloaded by `pc\setup.bat`)
- **Proxies** — encrypted credential storage, health checks with protocol
  auto-detect (HTTP/SOCKS4/SOCKS5), bulk test/delete, per-profile assignment
- **Proxy Scraper** — 1,500+ free proxies hourly feed (proxy-scraper, MIT):
  filters (type/country/anonymity/Google-verified/latency), bulk test, copy
- **Engines** — Camoufox (Firefox) + Patchright (Chromium), per-profile choice
- **Synchronizer** — master window drives N followers (offsets/delays)
- **Warm-up** — human-behavior scenarios (ghost-cursor mouse, typing jitter)
- **RPA** — Playwright recipes run inside profiles, self-healing selectors
- **Session health** — Google cookie audit, trust score 0–100
- **Cookie/session import** — AdsPower/GoLogin profile import, session
  packages, cookie import/export (admin-gated)
- **Agent drive + MCP** — authorised AI agents drive profiles (hosted MCP
  at `/mcp`, API keys with scopes, AdsPower-compat facade, opt-in)
- **Team/RBAC** — admin / member / viewer roles (member cannot read stored
  secrets — see SECURITY.md), TOTP vault, activity log
- **Analytics** — premium dashboard (profiles, engines, health, issues)
- **Backup** — restic-based fleet backup/restore (`scripts/backup_fleet.sh`)
- **Preferences** — global defaults for new profiles
- **In-app update check** — banner when a newer build is on GitHub
- **Themes** — light + dark

## Architecture (modular — one job per module)

```
src/
  profiles/      Profile CRUD + SQLite storage (one profile = one client identity)
  fingerprints/  Consistency validator — 26/27 checks, profile launches only if clean
  fingerprint/   Injection/spoofer, CreepJS + TLS diagnostics
  proxy/         Per-profile proxy assignment, health checks, GeoIP
  browser/       Camoufox launcher (fingerprint + proxy + humanize)
  engines/       Camoufox + Patchright engine abstraction
  behavior/      Human behavior engine (typing, ghost-cursor mouse, scroll)
  health/        Detection-test harness (CreepJS, Pixelscan, BrowserLeaks, IPHey)
  gui/           FastAPI backend + dashboard (all features in the sidebar)
  api/           /api/v1 + AdsPower-compat facade, API keys
  mcp_host.py    Hosted MCP server for agent drive
  sync/          Multi-window synchronizer
  warmup/        Warm-up scenarios
  rpa/           RPA recipes + self-healing
  session/       Session backup/restore + cookie audit
  sessions/      Profile session packages/backup
  cookies/       Cookie manager + import formats
  migrate/       AdsPower/GoLogin importers, session extract/import
  bulk/          Bulk import/export
  extensions/    Per-profile extensions
  team/          Team activity
  security/      RBAC, encrypted credentials, key rotation
  drive.py       Agent drive sessions
  cli.py         Operator CLI (python -m src.cli)
vendor/          Vendored open-source components — see vendor/README.md
                 (executed core: patchright, camoufox, fpgen,
                 fingerprint-suite utils; the rest is reference/
                 attribution copies + cold-backup tarballs)
```

## Quick start (Windows)

Repo is private: clone with GitHub login first (see `pc/PARHO-MUJHE.md`),
then:

```bat
pc\setup.bat     :: first time: Python 3.12 + venv + deps + browsers + GeoIP
pc\update.bat    :: pull latest from GitHub (refuses while dashboard/profiles run)
pc\rollback.bat  :: back to the previous version
pc\run.bat       :: start dashboard at http://127.0.0.1:8765
```

Linux:

```bash
python3.12 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python setup_browser.py          # Camoufox binary
.venv/bin/python bin/download_geolite2.py  # GeoIP database
.venv/bin/python -m src.gui.server         # dashboard at http://127.0.0.1:8765
```

## Open-source integrations (license-verified)

| Project | License | Used for |
|---|---|---|
| camoufox | MIT (Python lib) / MPL-2.0 (browser) | Firefox anti-detect engine (vendored) |
| patchright | Apache-2.0 | Chromium engine (vendored) |
| fpgen | Apache-2.0 | Fingerprint ML model (vendored, via camoufox) |
| browserforge | Apache-2.0 | Fingerprint data (vendored; doctor check only) |
| fingerprint-suite | Apache-2.0 | Injector utils subset, adapted (vendored) |
| proxy-scraper | MIT | Free proxy feed (warm-up only) |
| python-ghost-cursor | MIT | Humanized mouse (requirements.txt) |
| geoip2 + maxminddb | Apache-2.0 | GeoIP for proxy exit-IP locale |
| PySocks | BSD | SOCKS proxy support |
| creepjs | MIT | In-browser lie detector (self-hosted) |
| rookie-cookies | MIT | Google session cookie audit |
| restic | BSD | Fleet backup |

Full vendored inventory, executed-vs-reference status, and the
dead-vendor decision point: `vendor/README.md`.

## Rules for contributors (agents included)

- Every module owns its files — never edit another module's files.
- Cross-module imports only through each module's public functions.
- Optimized code: no dead code, no duplicated logic, stdlib preferred.
- Every public function has a docstring.
- OSS-only: verify license before integrating; GPL never in core `src/`.
- Every feature belongs in the sidebar. No arbitrary limits.
- Never promise zero bans. Never touch user profiles/sessions without approval.
