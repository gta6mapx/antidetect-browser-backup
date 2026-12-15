#!/usr/bin/env python3
"""Verify installed packages match the exact pins in requirements.txt.

Used by pc/run.bat (self-heal probe), pc/update.bat and pc/rollback.bat
(post-install honesty gate). The old run.bat probe imported 9 modules
and ran ``pip check``: that passes when a package is absent entirely
and when installed versions are old-but-consistent, so a failed update
pip step left the dashboard running on mismatched deps (lane9 F7).

This compares every ``name==version`` pin in requirements.txt against
importlib.metadata. Hash continuation lines (``--hash=...``) and
comments are ignored. Exit 0 = every pin installed at the pinned
version; exit 1 = missing/mismatched (each printed); exit 2 = the
requirements file itself could not be read/parsed (never silently OK).
"""
import os
import re
import sys
from importlib import metadata

_PIN_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)")


def _normalise(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_pins(text):
    """Return {normalised_name: (display_name, version)} from pin lines."""
    pins = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("--"):
            continue
        match = _PIN_RE.match(line)
        if not match:
            # A non-pin requirement line means the lockfile changed shape;
            # refuse to guess rather than report a false OK.
            raise ValueError("unparseable requirement line: %r" % raw)
        name, version = match.groups()
        pins[_normalise(name)] = (name, version)
    return pins


def find_mismatches(pins, version_of=None):
    """Return [(name, pinned, installed_or_None)] for every mismatch."""
    if version_of is None:
        def version_of(name):
            try:
                return metadata.version(name)
            except metadata.PackageNotFoundError:
                return None
    bad = []
    for _key, (name, pinned) in sorted(pins.items()):
        installed = version_of(name)
        if installed != pinned:
            bad.append((name, pinned, installed))
    return bad


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv:
        req_path = argv[0]
    else:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        req_path = os.path.join(root, "requirements.txt")
    try:
        with open(req_path, encoding="utf-8") as fh:
            pins = parse_pins(fh.read())
    except (OSError, ValueError) as exc:
        print("check_deps: cannot verify dependencies: %s" % exc,
              file=sys.stderr)
        return 2
    if not pins:
        print("check_deps: no pins found in %s" % req_path, file=sys.stderr)
        return 2
    bad = find_mismatches(pins)
    for name, pinned, installed in bad:
        print("check_deps: %s pinned %s, installed %s"
              % (name, pinned, installed or "MISSING"))
    if bad:
        return 1
    print("check_deps: all %d pinned packages match." % len(pins))
    return 0


if __name__ == "__main__":
    sys.exit(main())
