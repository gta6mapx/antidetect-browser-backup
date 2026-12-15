# Security — encryption key model & rotation

## Key model

Sensitive values at rest are encrypted with a single **master Fernet key**
(AES-128-CBC + HMAC, via the `cryptography` package).

| Item | Detail |
|---|---|
| Key file | `<data home>/.master.key` — mode `0600` (owner read/write only) |
| Data home | `ANTIDETECT_HOME` when set; else legacy `~/.antidetect-browser` when it exists; else `~/.antidetect` (see `src/paths.py`) |
| Encrypted values | Field-level (Phase 4): proxy passwords + `change_ip_url`, pending `cookie_json`, TOTP secrets, webhook secrets, secret-shaped settings — stored as `"enc:" + <Fernet token>` (see "At-rest encryption scope" below) |
| Marker | `enc:` prefix — values without it are treated as legacy plaintext and never passed through decryption |
| Dashboard secrets | The dashboard session-signing secret (`.session.key`) and the users DB (`users.db`, pbkdf2_sha256 password hashes) live in the same data home but are **independent** of the master key |

Key handling rules:

- The master key is created once on first use (`get_or_create_key()`); never
  generate a second one "just in case".
- Never print, log, commit, or paste the key anywhere. The CLI only ever
  reports *counts* and *paths*, never key material.
- Guard `<data home>/.master.key` like the databases themselves: anyone who
  can read both the key file and `proxies.db` can recover every proxy
  password.

## Rotation procedure

Rotate when the key may have been exposed, when rotating staff out, or on a
schedule your policy requires. Rotation has two steps — **re-encrypt first,
replace second** — because the data must be migrated while the old key is
still known.

### Via the CLI (recommended)

```bash
# keys via flags (scripting) …
python -m src.cli key-rotate --old-key '<current key>' --new-key '<new key>'

# … or interactively with hidden prompts (nothing echoed):
python -m src.cli key-rotate
```

The command:

1. Validates both keys are well-formed Fernet keys.
2. Re-encrypts every `enc:` proxy password from old → new (`rotate_key()`),
   reporting the count. Plaintext/NULL values are left alone.
3. Copies the current key file to `.master.key.bak` (same dir, mode 0600).
4. Writes the new key to `.master.key` (mode 0600).

Verify afterwards:

```bash
python -m src.cli proxy list        # DB readable
python -m src.cli profile launch --name <one profile>   # proxy auth still works
```

Keep `.master.key.bak` until you are confident the new key works everywhere,
then delete it. Note the backup holds the OLD key: after a successful
rotation it can no longer decrypt the rotated data — it only helps if the
rotation was interrupted or the key file was swapped too early.

### Manual procedure (no CLI)

```python
from src.security.crypto import rotate_key, replace_master_key, get_or_create_key
import shutil, os
from src import paths

old = get_or_create_key()          # or read from your vault
new = Fernet.generate_key()        # cryptography.fernet.Fernet

n = rotate_key(old, new)           # 1. re-encrypt all enc: passwords
print("rotated", n)

shutil.copy2(paths.master_key_path(), paths.master_key_path() + ".bak")
os.chmod(paths.master_key_path() + ".bak", 0o600)
replace_master_key(new)            # 2. swap the key file
```

### What can go wrong

| Failure | Consequence | Recovery |
|---|---|---|
| Wrong `--old-key` | `rotate_key` raises `InvalidToken`; rows already rotated keep new ciphertext, the rest are untouched — **re-run with the correct old key** (idempotent) | re-run |
| Key file replaced before `rotate_key` | Old ciphertext becomes undecryptable ("orphaned") | restore from `.master.key.bak` (or your vault), then run `rotate_key` |
| Rotation interrupted between steps | DB partially re-encrypted; key file still old | safe: re-run `rotate_key` with the same keys |
| Lost key, no backup | All `enc:` passwords are unrecoverable; you must re-enter proxy passwords via `proxy add` | re-enter passwords |

### Generating a new key

```bash
python - <<'EOF'
from cryptography.fernet import Fernet
print(Fernet.generate_key().decode())
EOF
```

Store the new key in your password manager / vault before rotating. If the
key was ever pasted into chat, a ticket, or a log, treat it as exposed:
rotate immediately and delete the exposed copy.

## Phase 4 (debug 2026-12-12): field-level encryption, roles, agent guard

### At-rest encryption scope (D5/C19) — vault decision
Encrypted with the master key (`enc:` Fernet): proxy passwords (store
+ persona copy + `change_ip_url`), pending `cookie_json`, TOTP
secrets, webhook secrets, secret-shaped settings (AdsPower key,
backup password). Existing plaintext rows migrate in place on first
open; legacy plaintext still reads (reversible-read), undecryptable
values surface as unreadable, never as the ciphertext. **Decision:**
field-level encryption, not a full encrypted-vault UX — this is a
single-user local install; a vault password prompt would add lockout
risk to every profile/login while the key file already sits beside
the DBs. Field encryption protects a copied/leaked DB; it does not
protect against an attacker who can read both DB and `.master.key`.
Revisit if the dashboard is ever exposed beyond the local machine.

### Roles (D4/D7/D8) — safe default
Admin: everything, including reading stored secrets. Member:
operator — create/launch/edit, but cannot read stored secrets
(proxy password, cookie payload, TOTP, backup password) or run
admin actions (users, restore, cookie export/import, migration
apply). Viewer: read-only and trimmed (no users/activity/backups/
analytics/trash/relays/preferences). If a team member must operate
accounts end-to-end (TOTP codes, cookie export), promote them to
admin — there is deliberately no middle trusted tier. Password
change (`POST /api/me/password`) revokes all other sessions;
logout revokes its token; login throttles after 5 failures per
IP+username (60 s). The seeded admin password is printed once and
never written to disk; `.admin_seed` is a marker only.

### Agent guard (D3) — decision point
Authorized drive agents keep FULL access including `eval` (operator
rule). What changed: agent navigation to loopback/private/link-local/
metadata hosts is blocked by default; synchronous eval/click
navigation is caught by the landed-URL check (parks the page on
`about:blank`). Honest residual: async eval effects (fetch/iframe/
timer navigation to a private host) fire before any landed check
can see them — request-level interception is future work, so a
drive key must still be treated as full account access. Set
`ANTIDETECT_AGENT_ALLOW_PRIVATE=1` (or the admin Preferences
toggle) only if a legitimate agent workflow must browse
private-network pages. DNS rebinding via a public hostname is not
solved at this layer.

### Cookie payload, clone, backup honesty
`cookie_json` is a pending session: it applies at first launch and
clears. Default profile export excludes it; `include_cookies`
(admin) warns it is a plaintext credential. Copy/clone always mints
a fresh fingerprint identity, copies no session/TOTP/extensions,
and shares the source proxy only on explicit opt-in. An
undecryptable backup password pauses backups with an error — never
a silent plaintext downgrade. TOTP secrets never travel in
export/backup/clone; results say `totp_carried: false`.


### AdsPower-compat facade residual (D15) + CSRF (D16)
The facade is opt-in (default OFF), loopback-client + loopback-Host
gated, and Origin-checked — but while it is ON, any local process
or any web page that can reach loopback has full profile control
with no credential: that is the AdsPower ecosystem contract, not a
bug we can patch without breaking compat tools. Keep it off except
while a compat tool is actively driving profiles. Header-adding
tunnels/proxies are refused; a raw TCP tunnel adds no headers and
is indistinguishable from a local tool, so never expose the
dashboard that way while the facade is on. Dashboard API
mutations are cookie-authenticated with SameSite=lax plus an
Origin==Host check (Phase 5); there is no per-form CSRF token —
the Origin check plus SameSite is the documented mitigation for
this local single-user dashboard. API keys (D9) no longer borrow a
dashboard admin session: Bearer/compat requests carry an internal
auth context honoured only on /api/v1/*, /mcp and the exact compat
routes, and any dashboard cookie is stripped from those requests.
Binary integrity (D13) re-hashes the executable and sibling
payload libraries every launch; the manifest is unsigned and
local, so it catches corruption/casual replacement, not an
attacker who can rewrite both binary and manifest.
