# Anti-Detect Browser

Stronger and more secure than AdsPower. Modular build on an open-source core
(Camoufox + Patchright) for managing multiple client profiles without bans or
spam flags. Target: ~1,000 profiles, login-once persistence, strict isolation.

**Status (Dec 2026):** in testing on the Windows PC; ~950 automated tests
(bare `pytest` at the repo root runs the suite — `pytest.ini` keeps it out
of `vendor/`; full run takes ~12 minutes on the dev VM, so run targeted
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
- **Warm-up** — human-behavior scenarios (built-in bezier mouse, typing jitter)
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
  fingerprints/  Consistency validator — 26/27 checks, two-tier gate:
                 hard contradictions block launch; warn-tier findings and
                 an explicit per-profile validator_override launch anyway
  fingerprint/   Injection/spoofer, CreepJS + TLS diagnostics
  proxy/         Per-profile proxy assignment, health checks, GeoIP
  browser/       Camoufox launcher (fingerprint + proxy + humanize)
  engines/       Camoufox + Patchright engine abstraction
  behavior/      Human behavior engine (typing, built-in bezier mouse, scroll)
  health/        Detection-test harness (CreepJS, Pixelscan, BrowserLeaks, IPHey)
  gui/           FastAPI backend + dashboard (all features in the sidebar)
  api/           /api/v1 + AdsPower-compat facade, API keys
  mcp_host.py    Hosted MCP server for agent drive
  sync/          Multi-window synchronizer
  warmup/        Warm-up scenarios
  rpa/           RPA recipes + self-healing
  session/       Cookie audit only (Google login audit)
  sessions/      Profile session packages + backup. Canonical dashboard
                 backup is sessions/profile_backup.py; sessions/backup.py
                 is the legacy CLI-only path (src/cli.py) — do not add
                 dashboard features to it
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
pc\setup.bat     :: first time: Python 3.12-3.14 + venv + deps + browsers + GeoIP
pc\update.bat    :: pull latest from GitHub (refuses while dashboard/profiles run)
pc\rollback.bat  :: back to the previous version
pc\run.bat       :: start dashboard at http://127.0.0.1:8765
```

Linux:

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt  # Python 3.12-3.14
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
| python-ghost-cursor | MIT | REMOVED 2026-12-13 — its bezier dep breaks Python 3.14; built-in bezier fallback is used. Do not reinstall |
| geoip2 + maxminddb | Apache-2.0 | GeoIP for proxy exit-IP locale |
| PySocks | BSD | SOCKS proxy support |
| creepjs | MIT | In-browser lie detector (self-hosted) |
| rookie-cookies | MIT | Google session cookie audit |
| restic | BSD | Fleet backup |

Full vendored inventory, executed-vs-reference status, and the
dead-vendor decision point: `vendor/README.md`. The never-executed
vendor dirs (clearest removal candidates: rpaforge,
fingerprint-toolkit) are kept pending the owner's keep/delete
decision — do not delete them without that decision.

## Release gate (before pushing code the PC will update to)

The default suite is green without a real browser: the Camoufox
readback, live wire checks (JA3/DNS) and some render proofs are
opt-in/skipped when binaries are absent (`-rs` in pytest.ini keeps
the skips visible). Before a push that `pc\update.bat` will deliver:

1. Full suite green.
2. `REAL_BROWSER=1` and `WIRE_CHECKS_LIVE=1` runs green (or the skip
   reason recorded with the release note).
3. Windows smoke on the PC after update: dashboard starts via
   `pc\run.bat`, one existing profile launches, sidebar Build line
   shows the new commit. The `.bat` delivery surface cannot execute
   on the Linux dev VM, so this recorded PC check is its test.
   Nothing is "fixed" until this PC test confirms it.

## Rules for contributors (agents included)

- Every module owns its files — never edit another module's files.
- Cross-module imports only through each module's public functions.
- Optimized code: no dead code, no duplicated logic, stdlib preferred.
- New/changed public functions have docstrings (older gaps are backlog, not a licence to add more).
- OSS-only: verify license before integrating; GPL never in core `src/`.
- Every feature belongs in the sidebar. No arbitrary limits.
- Never promise zero bans. Never touch user profiles/sessions without approval.
