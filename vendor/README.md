# Vendored open-source components

These are downloaded copies of open-source packages used by this project.
They are vendored (not pip-installed) so the project is self-contained.

"Executed" = imported or read as data by `src/` at runtime. Reference
copies are kept for attribution/provenance of adapted code in `src/`;
they never run. See "Dead-vendor decision point" below.

| Package | Version | License | Executed? | Upstream |
|---|---|---|---|---|
| camoufox | 0.5.8 (claimed; browser pin in `camoufox/browser-pin.json`) | MIT (Python library, see `camoufox/LICENSE` + `camoufox/NOTICE`); browser binary MPL-2.0 | **Yes** | https://github.com/daijro/camoufox |
| patchright | 1.63.0 | Apache-2.0 | **Yes** | https://github.com/Kaliiiiiiiiii-Vinyzu/patchright-python (patched Playwright driver; launches stock Chromium — the browser binary itself is NOT vendored, see `patchright/README.md`) |
| fpgen | 1.3.0 (claimed; model pin in `camoufox/fpgen-model.json`) | Apache-2.0 (see `fpgen/LICENSE` + `fpgen/NOTICE`) | **Yes, via camoufox** | https://github.com/daijro/fpgen (fingerprint ML model; model data downloads on first run via `ensure_fpgen_model()`) |
| fingerprint-suite (adapted subset) | 3.0.0 | Apache-2.0 | **Yes, as data** (`utils.js` read into injection script) | https://github.com/apify/fingerprint-suite (injector utils subset only, see `fingerprint-suite/NOTICE`; header-order-collector NOT included) |
| browserforge | 1.2.4 | Apache-2.0 (see `browserforge/LICENSE`) | Doctor-only (`src/cli.py` setup-check import; camoufox no longer uses it) | https://github.com/daijro/browserforge |
| rpaforge | (vendored 2026-10-09) | Apache-2.0 (see `rpaforge/LICENSE`) | **No** — `src/rpa/rpaforge.py` only checks the directory exists and returns a hardcoded activity list; the vendored code is never imported | https://github.com/chelslava/rpaforge |
| rpa-studio | d00f179 | Apache-2.0 | No — reference; adapted in `src/rpa/engine.py`/`inspector.py` (see `rpa-studio/ATTRIBUTION.md`) | https://github.com/anandhu1228/python_rpa_ui |
| nazak-sync | de06b50 | MIT | No — reference copy; `src/sync/` is a clean-room rewrite (see `nazak-sync/ATTRIBUTION.md`) | https://github.com/wwewtech/nazak-browser-studio |
| nazak-warmup | (see ATTRIBUTION) | MIT | No — adapted into `src/warmup/` | https://github.com/wwewtech/nazak-browser-studio |
| persona-import | d46e984 | MIT | No — adapted into `src/migrate/importers.py`, `src/cookies/manager.py` | AdsPower/GoLogin profile import (see `persona-import/ATTRIBUTION.md`) |
| fp-spoofer | — | MIT (see `fp-spoofer/LICENSE`) | No — superseded, attribution only (`src/fingerprint/spoofer.py`) | — |
| fingerprint-toolkit | 1.0.0 (pyproject) | MIT (see `fingerprint-toolkit/LICENSE`; reconstructed 2026-12-13 from its README/pyproject declaration — the vendored copy had no licence file) | **No** — zero references anywhere in src/tests/docs | — |
| upstream | 2026-10-08 | per-archive | **No** — cold-backup tarballs (camoufox/browserforge/fingerprint-generator full source; see `upstream/README.md`) | — |

Licence files for camoufox/fpgen were missing from the vendored copies
until 2026-12-13; they were restored from the `upstream/` tarballs
(the only in-repo source — no licence text was available in the audit
refs). Versions for camoufox/fpgen/browserforge have no in-tree
METADATA proof; the pins that matter at runtime are
`camoufox/browser-pin.json` and `camoufox/fpgen-model.json`.

## Dead-vendor decision point (2026-12-13 audit)

198 of 449 tracked vendor files (11.1 MB of 31.6 MB) are never
executed: `upstream/` tarballs (4 files, 9.65 MB), `rpaforge/`
(138 files, 1.13 MB), `fingerprint-toolkit/` (13), `fp-spoofer/` (4),
`nazak-sync/` (3), `nazak-warmup/` (6), `persona-import/` (4),
`rpa-studio/` (6), and `browserforge/` is doctor-only (20).

Nothing was deleted in the audit-fix lane, deliberately:

- `upstream/` is a *deliberate* cold backup ("so this project never
  depends on GitHub staying up", `upstream/README.md`) — deleting it
  removes the offline-rebuild guarantee. **Decision needed:** keep
  (clone stays ~10 MB heavier) or move tarballs out of git to the
  backups folder and keep only `upstream/README.md` pointers.
- The reference copies (nazak-*, persona-import, rpa-studio,
  fp-spoofer) carry the attribution for adapted `src/` code; deleting
  them weakens licence provenance for a few hundred KB. Recommend keep.
- `rpaforge/` (138 files) and `fingerprint-toolkit/` (13 files, zero
  references) are the only clear removal candidates if clone size
  matters. **Decision needed** before removal; `src/rpa/rpaforge.py`'s
  existence check + hardcoded catalogue would need updating with it
  (that file is product code, another lane).

## Updating a vendored package

```bash
pip download <pkg>==<version> --no-deps -d /tmp/vendor_dl
unzip -o /tmp/vendor_dl/<pkg>-<version>-*.whl -d /tmp/vendor_dl/x
rm -rf vendor/<pkg> && cp -r /tmp/vendor_dl/x/<pkg> vendor/<pkg>
```

Then update the version table above, and make sure the package's
LICENSE/NOTICE files came with it (wheels often omit them — check the
upstream repo / `upstream/` tarballs).

## Browser binary

The Camoufox *browser binary* (~200MB) is NOT vendored in git (too large).
Run `python setup_browser.py` once — it downloads the official release
binary via the vendored package's fetch routine.
