# Debug Phase 4 — data integrity + security decisions (2026-12-12)

Scope: audit C4–C20, D3–D5, D7, D8. (Originally written as working-tree-only; committed with the Phase 4 debug work — decisions below are recorded in SECURITY.md.)

## Decisions (defaults chosen, Husnain to confirm)

1. **Vault (D5/C19): field-level encryption, no vault UX.** Proxy
   password + change_ip_url (store and persona copy), cookie_json,
   TOTP, webhook secrets, secret settings are Fernet `enc:` at rest
   with in-place migration of plaintext rows and reversible read.
   Single-user local install: a vault prompt adds lockout risk to
   every profile/login; the master key already sits beside the DBs.
   Protects a copied DB, not DB+key. Revisit if dashboard is ever
   exposed beyond localhost. See SECURITY.md.
2. **Roles (D4/D7/D8): admin everything incl. secret reads; member
   operator without secret reads/admin actions; viewer read-only
   trimmed.** No middle trusted tier — a member who must run
   accounts end-to-end (TOTP/cookie export) gets promoted to admin.
   Password change + session revocation + login throttle (5/IP+user
   → 60 s) added. Seeded admin password printed once, never written;
   `.admin_seed` is a marker, legacy plaintext seed scrubbed on boot.
3. **Agent guard (D3): eval stays full for authorized agents**
   (Dec 7 rule). Agent navigation to loopback/private/link-local/
   metadata hosts blocked by default, incl. landed-URL check after
   eval/click/keys/tab actions (parks on about:blank).
   `ANTIDETECT_AGENT_ALLOW_PRIVATE=1` is the explicit operator
   widening. DNS rebinding via public hostname not solved here.
4. **cookie_json (C5): apply-at-launch.** Pending payload applies on
   first launch (both engines + shared-browser path) and clears;
   failure keeps the column and reports in launch health. Default
   export excludes it; admin `include_cookies` warns plaintext
   credential.
5. **Copy/clone (C7): one semantics** (`src/profiles/clone.py`) for
   GUI copy + v1 clone: fresh fingerprint/canvas seed, config
   inherited, no session/cookies/TOTP/extensions/platform/remark/
   startup URLs, proxy only explicit opt-in (`copy_proxy` /
   `proxy_name`), notes in every result.

## Findings closed

- C4 backup password undecryptable → fail closed (error, paused,
  never plaintext); plain manifest strips change_ip_url/ip_checker.
- C6 manager column fields (remark/group/platform/startup/cookie)
  round-trip create+update; string tags/startup_urls rejected.
- C8 proxy collisions explicit everywhere (import/restore/AdsPower/
  competitor/custom-proxy save_name): suffixed registration +
  reported rename, never silent wrong-proxy attach.
- C9 cookie origins materialized (Firefox layout / Chromium jar
  domains, never on proxy-stripped launch), expired dropped+counted,
  verified readback count, empty+clear actually clears, ISO expiry,
  partition/hostOnly/storeId preserved, Netscape forgery refused,
  cookie-editor dialect, format+hash filenames 0600.
- C10 busy guards consistent (GUI/drive/sync/warmup + on-disk lock);
  cookie/session launches hold the profile lock (and release it —
  import success path leaked it, caught by suite).
- C11 profile JSON import per-item validation/reasons, engine alias
  normalized, allowlist fields, no partial-batch 500, trashed-name
  explicit, proxy_renamed reported.
- C12 extension family both unless proven chromium, corrupt
  manifest quarantined (never overwritten), remove paths confined,
  nested-manifest siblings preserved, manifest name authoritative,
  upload size cap.
- C13 backup cache exclusion only known roots + excluded reported,
  empty dirs round-trip, contains_session truthful, bad version →
  BackupError, retention per kind with same-second ordering,
  Argon2 params capped, encrypted backup streamed; legacy backup
  module locked/0600/no-symlink/new-format-refused/rollback.
- C14 TOTP ghost/HOTP rejected, padded base32 ok, label admin-only,
  legacy plaintext re-encrypted, totp_carried:false everywhere.
- C15/C16 AdsPower/GoLogin https/socks4/no_proxy/IPv6/fingerprint
  config/cookie/remark/group/tags/platform/open URLs preserved,
  issues returned, fakey→TOTP; txt remark/group/comma-URL/name/
  engine honoured, half-create rollback; full-session stop recheck
  + IndexedDB caveat; debug port validated.
- C17 bulk preview == import (proxy/engine/tags/screen/unknown
  column/duplicate-after-error/header case/semicolon), override
  allowlist (canvas_seed/cookie_json refused), export round-trips,
  trashed excluded.
- C18 competitor validation (engine/proxy type/URLs/name/nested
  AdsPower JSON/list fields) + apply route.
- C19/D5 at-rest encryption + migration (above); DB 0600, WAL,
  busy_timeout.
- C20 PUT validate-first/re-read, group partial-apply fixed,
  engine-switch warning, trashed not operable, counts exclude
  trashed, trash carries tags, bulk names/truncation reported,
  spares GET side-effect-free.
- D7 password change, logout revocation, revoke-sessions, throttle,
  unknown-user dummy hash, Secure cookie on HTTPS, seed marker.
- D8 viewer breadth trimmed; extension list shaped.

## Experiments

Encoded as `tests/test_phase4_data_security.py` (21 tests):
column round-trip + DB-bytes canary absence; seeded old-format DB
migration lossless + second-open no-op; clone diff; pending cookie
apply-once; backup/restore round-trip with session file; AdsPower/
bulk/competitor migration diffs; guard private-host matrix; live
dashboard role probes with canary (member/viewer detail, export
default vs include_cookies, viewer 403 breadth); import per-item
errors; password change + throttle.

## Windows-unproven

At-rest migration on Husnain's existing DB; login/password-change
flows in the real dashboard; pending-cookie first launch on both
engines; cookie origin export on Windows (Camoufox especially);
extension load with family=both; backup locked files/restore;
AdsPower real txt/full-session; eval landed-URL guard with real
browsers; role matrix vs team workflow; .admin_seed scrub on his
install. Nothing here is proven until his Windows test.
