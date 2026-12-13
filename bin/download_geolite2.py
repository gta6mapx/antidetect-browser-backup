#!/usr/bin/env python3
"""Download the MaxMind GeoLite2-City database (free, CC BY-SA 4.0).

Required for IP geolocation ("Based on IP" fingerprint modes).
Run once after cloning: python3 bin/download_geolite2.py
(pc/setup.bat runs it automatically; --force re-downloads.)

Source note: MaxMind's own download needs a licence key, so this uses
the long-standing P3TERX GitHub mirror over HTTPS. The mirror
publishes no checksum we can pin, so integrity is checked by size +
the MaxMind DB metadata marker, and the file is written atomically
(.part then rename) — a truncated/interrupted download is never
accepted as complete, and an invalid existing file is re-downloaded.

Attribution: https://www.maxmind.com/en/geolite2/eula
"""

import os
import sys
import urllib.request

URL = ("https://github.com/P3TERX/GeoLite.mmdb/raw/download/"
       "GeoLite2-City.mmdb")
DEST = os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "data", "GeoLite2-City.mmdb")
# Every .mmdb carries this marker in its metadata section near EOF.
_MM_MARKER = b"\xab\xcd\xefMaxMind.com"
_MIN_SIZE = 10_000_000


def _valid(path):
    """True if path looks like a complete MaxMind DB (size + marker)."""
    try:
        size = os.path.getsize(path)
        if size < _MIN_SIZE:
            return False
        with open(path, "rb") as fh:
            fh.seek(max(0, size - 131072))
            return _MM_MARKER in fh.read()
    except OSError:
        return False


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    force = "--force" in argv
    os.makedirs(os.path.dirname(DEST), exist_ok=True)
    if not force and _valid(DEST):
        print("GeoLite2 database already present: %s" % DEST)
        return 0
    if os.path.exists(DEST) and not force:
        print("Existing GeoLite2 database is incomplete/invalid; "
              "re-downloading.")
    print("Downloading GeoLite2-City.mmdb (~50MB)...")
    part = DEST + ".part"
    try:
        urllib.request.urlretrieve(URL, part)
    except Exception as exc:
        print("Download failed: %s" % exc, file=sys.stderr)
        try:
            os.unlink(part)
        except OSError:
            pass
        return 1
    if not _valid(part):
        print("Download failed: file is truncated or not a MaxMind DB; "
              "not installing it.", file=sys.stderr)
        try:
            os.unlink(part)
        except OSError:
            pass
        return 1
    os.replace(part, DEST)
    print("Saved %s (%d bytes)" % (DEST, os.path.getsize(DEST)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
