#!/usr/bin/env python3
"""Download the Camoufox browser binary (once). The binary (~200MB) is NOT
kept in git — this script fetches the official release via the vendored
package's own fetch routine into the Camoufox install dir.

Idempotent: if a browser is already installed it is left alone
(pass --force to re-fetch). Exits non-zero on any failure so callers
(pc/setup.bat) can report honestly instead of printing "complete".
"""
import os
import sys

# Resolve vendor/ relative to THIS file, not the caller's CWD.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor"))


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    force = "--force" in argv
    try:
        from camoufox.pkgman import CamoufoxFetcher, installed_verstr
    except Exception as exc:
        print("ERROR: vendored camoufox package not importable: %s" % exc,
              file=sys.stderr)
        return 1
    if not force:
        try:
            ver = installed_verstr()
        except Exception:
            ver = None
        if ver:
            print("Camoufox browser already installed: %s" % ver)
            return 0
    try:
        fetcher = CamoufoxFetcher()
        fetcher.install()
    except Exception as exc:
        print("ERROR: Camoufox browser download/install failed: %s" % exc,
              file=sys.stderr)
        return 1
    print("Camoufox browser binary ready.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
