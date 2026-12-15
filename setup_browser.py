#!/usr/bin/env python3
"""Download the Camoufox browser binary (once). The binary (~200MB) is NOT
kept in git — this script fetches the official release via the vendored
package's own fetch routine into the Camoufox install dir.

Idempotent: if a browser is already installed it is left alone
(pass --force to re-fetch). Exits non-zero on any failure so callers
(pc/setup.bat) can report honestly instead of printing "complete".

"Installed" is verified, not assumed from a version string: the
executable must exist and be executable, otherwise setup would print
complete and the first profile launch would fail (lane9 F11).
"""
import os
import sys

# Resolve vendor/ relative to THIS file, not the caller's CWD.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor"))


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    force = "--force" in argv
    try:
        from camoufox.pkgman import (
            CamoufoxFetcher, camoufox_path, installed_verstr, launch_path)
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
            problem = _verify_executable(camoufox_path, launch_path)
            if problem:
                print("ERROR: Camoufox %s is recorded as installed but "
                      "%s. Re-run with --force to re-fetch."
                      % (ver, problem), file=sys.stderr)
                return 1
            print("Camoufox browser already installed: %s" % ver)
            return 0
    try:
        fetcher = CamoufoxFetcher()
        fetcher.install()
    except Exception as exc:
        print("ERROR: Camoufox browser download/install failed: %s" % exc,
              file=sys.stderr)
        return 1
    problem = _verify_executable(camoufox_path, launch_path)
    if problem:
        print("ERROR: Camoufox download finished but %s." % problem,
              file=sys.stderr)
        return 1
    print("Camoufox browser binary ready.")
    return 0


def _verify_executable(camoufox_path, launch_path):
    """Return None if the browser executable is present, else why not.

    camoufox_path(download_if_missing=False) never triggers a download
    here, and installed_verstr() (called by the caller) already runs
    the vendored warn_if_unpaired check for explicitly chosen builds.
    """
    try:
        exe = launch_path(camoufox_path(download_if_missing=False))
    except Exception as exc:
        return "the install dir could not be resolved (%s)" % exc
    if not os.path.isfile(exe):
        return "the executable is missing (%s)" % exe
    if not os.access(exe, os.X_OK):
        return "the executable is not executable (%s)" % exe
    return None


if __name__ == "__main__":
    sys.exit(main())
