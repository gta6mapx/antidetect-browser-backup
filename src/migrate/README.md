# Phase 5 — Migration & Cookies

Import browser profiles from other anti-detect tools and move cookie
sessions between profiles. The field-matching helpers are vendored
(verbatim) from [persona-studio](https://github.com/anhnnp/persona-studio)
(MIT, Copyright 2025 Ahsan, commit `d46e984`) — see
`vendor/persona-import/ATTRIBUTION.md`. The mapping onto *our* stack
(`ProfileManager` / `ProxyManager` / Camoufox launch layer) is adapted.

## Profile import (`src/migrate`)

### Supported input shapes

The importer is deliberately *tolerant*: it looks a value up under every
name a field is known by (`_first` supports dotted paths like
`navigator.userAgent`) and fills gaps from our own coherent persona
generator. Supported aliases (from the persona-studio evaluation):

| Field | Accepted names |
|-------|----------------|
| Name | `name`, `title`, `profile_name` |
| OS | `os`, `os_type`, `osType`, `navigator.platform` (mac→macos, android→linux; inferred from UA when missing) |
| User agent | `navigator.userAgent`, `user_agent`, `ua`, `useragent`, `fingerprint.ua`, `fingerprint.userAgent` |
| Resolution | `navigator.resolution`, `screen_resolution`, `resolution`, `screen` (`"1920x1080"`) |
| Locale | `navigator.language`, `language`, `locale` |
| Timezone | `timezone.timezone`, `timezone`, `time_zone`, `fingerprint.timezone` |
| CPU cores | `navigator.hardwareConcurrency`, `hardware_concurrency`, `cores` |
| Memory | `navigator.deviceMemory`, `device_memory`, `memory` |
| WebGL | `webGLMetadata.vendor`/`renderer`, `webgl_vendor`/`webgl_renderer`, `fingerprint.webgl_vendor`/`webgl_renderer`, plus AdsPower's real `fingerprint_config.webgl_vendor`/`webgl_renderer` (added here — upstream's table missed it) |
| Proxy block | `proxy`, `proxyConfig`, `user_proxy_config` → host: `host`/`ip`/`proxy_host`/`addr`; port: `port`/`proxy_port`; user: `username`/`user`/`proxy_user`/`login`; pass: `password`/`pass`/`proxy_password`; mode: `mode`/`type`/`proxy_type`/`proxy_soft` (`"socks"` in mode → socks5, else http; `none`/`no_proxy`/`direct` → direct) |
| Tags/group | `tags` (list or comma string); `group_name`/`group`/`folder` → appended, and used as our `client_tag` |
| Notes | `notes`, `description` |

The export may be wrapped as: a bare list, `{"data"|"profiles"|"list"|
"items"|"rows": [...]}`, a single profile object, **or the real AdsPower
Local API nesting `{"data": {"list": [...]}}`** (`GET /api/v1/user/list` —
one level deeper than upstream handled; patched here).

### What gets mapped to what

* `ProfileManager.create(name, os, proxy_dict, client_tag=group_name, **overrides)`
  where `proxy_dict = {host, port, username, password, type}` and overrides
  are the export's own `user_agent`, `viewport`, `screen`, `timezone`,
  `locale`, `hardware_concurrency`, `device_memory`, `webgl_vendor`,
  `webgl_renderer`, `platform`, `notes`.
* Proxy also registered with `ProxyManager.add("import-<profile>", ...)`
  when it has a host (best-effort; duplicates/invalid entries are recorded
  as import notes, never fatal).
* `group_name`/`tags` → our `client_tag` (group = client). Export `notes`
  plus the tag list land in the persona's `notes` field.
* Duplicate profile name → **skipped** (not an error). Result shape:
  `{'created': int, 'skipped': [names], 'errors': [{'name','error'}]}`.

GoLogin (`navigator.userAgent`, `timezone.timezone`, `webGLMetadata`,
`proxy.mode/http`) and Multilogin (`os_type`, snake_case `navigator.*`)
shapes are handled best-effort through the same aliasing — `import_gologin`
documents that intent. Anything unmapped is filled from the generated base
and reported in the per-profile `issues` list (a starting point to review,
not a black box).

### Example usage

```python
from src.migrate import import_adspower, import_gologin, detect_source

# A dump of the AdsPower Local API, a plain list, a dict, or a JSON string:
result = import_adspower("adspower-export.json")
# {'created': 3, 'skipped': ['ADS-Store-7'], 'errors': []}

result = import_gologin("gologin-export.json")

# CLI (auto-detects source from the file):
#   python -m src.cli import-from export.json
#   python -m src.cli import-from export.json --source gologin

# GUI: dashboard → "Import" button → upload the JSON file.
```

## AdsPower free-plan `.txt` session import (`src/migrate/adspower_txt.py`)

The Local API full-session route is paid-plan only; the free-plan route
is the profile export `.txt` (profile fields incl. the cookie JSON
field). `import_adspower_txt_session(text_or_path)` parses it, builds a
session package (v2) in memory, and reuses
`session_import.import_session_package()` — new Patchright profile,
session cookies made persistent, counts-only result, duplicates
skipped. Endpoint-ready for `POST /api/migrate/adspower/txt-session`
(handler: read upload, call in a worker thread, return the dict).

⚠️ **Format UNPROVEN**: no real free-plan `.txt` sample was available;
the parser tolerantly accepts whole-file JSON (incl. Local API
nesting), JSON Lines, and `key: value`/`key=value` blocks with the
AdsPower field names this repo already knows (`cookie`/`cookie_json`,
`user_proxy_config`, `group_name`, …), tested on synthetic fixtures
only. Results carry `"format_proven": false` until one real export is
run through it and the mapping pinned.

Session packages are **version 2**: origins may carry `indexedDB`
(Playwright `storage_state(indexed_db=True)` shape), restored via
`set_storage_state()`. Version 1 packages still import. Live CDP
extraction from AdsPower returns no origins (verified, incl.
`indexed_db=True`), so live imports carry cookies + harvested
localStorage only; IndexedDB arrives via direct-context states such
as the cookie-lane Playwright export below.

## Cookies (`src/cookies`)

Format logic (`normalize`, `parse`, `parse_netscape`, `to_netscape`,
`dumps`, `read_file`) is vendored verbatim from persona-studio. Three
formats, auto-detected on import:

1. **Cookie-Editor / EditThisCookie extension JSON** — flat list
   (`expirationDate`, `sameSite: "no_restriction"`, …).
2. **Playwright storage state** — `{"cookies": [...], "origins": [...]}`.
3. **Netscape `cookies.txt`** — curl/wget/yt-dlp format.

Everything is normalised to Playwright's cookie shape on the way in
(session cookies → `expires=-1`; `SameSite=None` downgraded to `Lax` when
not `Secure`, because Chromium would reject it).

### Browser round-trip (adapted)

`export_cookies(profile_name, fmt='cookie-editor'|'netscape'|'playwright')`
launches the profile **headless through its own engine**
(`get_engine(persona["engine"])` — Patchright profiles read/write the
Chromium store, Camoufox profiles the Firefox store) and writes to
`~/.antidetect-browser/cookie-exports/<name>.<ext>`. The `playwright`
format is a full storage state with real `origins` (localStorage +
IndexedDB). Returns the file path, or `{'error': msg}` when the profile
is unknown, the format is unknown, or the engine's binary is missing
(checked *before* launching — no download is ever triggered).

`import_cookies(profile_name, path, clear=False)` parses the file
(auto-detect; storage-state origins kept), launches headless via the
profile's engine, and applies cookies + origins
(`set_storage_state()` merged over current state, or replacing it with
`clear=True`; localStorage origin-replay is the fallback). Session
cookies are made persistent (30 days) on both engines. Returns
`{'imported': n, ...}` or `{'error': msg}`. Importing an empty file is
a no-op (no browser launch, `{'imported': 0}`).

Both refuse with `{'error': ..., 'status': 409, 'conflict': True}`
while the profile is GUI-running / drive-held / sync-held, once the
server registers its registries via
`src.cookies.manager.set_running_check(make_running_check(...))`
(see that function's docstring for the exact wiring).

Three browser-layer quirks, all verified against our Camoufox/Firefox build
and handled inside `src/cookies/manager.py` (shared `src/browser/launcher`
is untouched):

* **url-form writes** — this build silently drops *domain*-based
  `add_cookies` calls and rejects `url` combined with `domain`/`path`, so
  cookies are rewritten as `url`-only (path embedded in the URL).
* **400-day expiry cap** — Firefox rejects any cookie `expires` beyond
  ~400 days; larger values are clamped to `now + 34560000` s.
* **geoip retry** — cookie I/O never visits a site, so when a launch fails
  only because camoufox's optional `geoip` extra is missing (proxied
  profiles set `geoip=True`), the launch is retried with the proxy stripped
  from a persona *copy*. The cookie jar is identical either way. The
  stripped launch is flagged internally: the navigation-based
  localStorage fallback is disabled for it, so origins are never visited
  from the real IP (counted as `origins_skipped`).
* **Session cookies** (`expires <= 0`) do not survive a profile close on
  either engine (verified), so imports convert them to 30-day persistent
  cookies (counted as `session_cookies_made_persistent` in apply/session
  summaries).
* **Firefox origin export** — the Playwright Firefox driver only reports
  `storage_state` origins loaded in the current launch, so a Camoufox
  `playwright` export enumerates stored origins from the profile dir
  (`storage/default/<scheme>+++<host>`) and visits each once through the
  profile's proxy before re-reading state. Chromium enumerates directly.

```python
from src.cookies.manager import export_cookies, import_cookies

path = export_cookies("client-acme", fmt="netscape")   # -> str path
res = import_cookies("client-acme", "cookies.txt", clear=True)  # {'imported': 12}

# CLI:
#   python -m src.cli cookies client-acme export --format netscape
#   python -m src.cli cookies client-acme import cookies.txt --clear

# GUI: profile row → "Cookies" button → export/import in the modal.
```

Note: cookie read/write goes through the browser rather than the profile's
data directory, because cookie values are only portably readable from the
live cookie store — a headless launch is required for both directions.
