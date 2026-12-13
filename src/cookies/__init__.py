"""Cookie import / export for browser profiles.

Public API lives in :mod:`src.cookies.manager`:

* Format logic (vendored from persona-studio, MIT; ``parse``/``dumps``
  adapted for storage-state origins): :func:`normalize`, :func:`parse`,
  :func:`parse_storage_state`, :func:`parse_netscape`,
  :func:`to_netscape`, :func:`dumps`, :func:`read_file`
* Browser round-trip through the profile's OWN engine (Camoufox or
  Patchright): :func:`export_cookies`, :func:`import_cookies` — the
  Playwright format carries full storage state (cookies + origins with
  localStorage and IndexedDB).
* Running-profile guard: :func:`set_running_check` /
  :func:`make_running_check` (the GUI server registers its registries;
  cookie I/O then refuses with a 409-shaped error while a profile is
  GUI-running / drive-held / sync-held).

Formats: Cookie-Editor / EditThisCookie extension JSON, Playwright
storage-state JSON, and Netscape ``cookies.txt`` — auto-detected on import.
"""

import src._vendor  # noqa: F401  (must stay first: keeps vendored deps importable)

from src.cookies.manager import (
    ProfileBusyError,
    apply_storage_state,
    dumps,
    export_cookies,
    import_cookies,
    make_running_check,
    normalize,
    normalize_origins,
    parse,
    parse_netscape,
    parse_storage_state,
    read_file,
    read_storage_state_file,
    set_running_check,
    to_netscape,
)

__all__ = [
    "ProfileBusyError",
    "apply_storage_state",
    "dumps",
    "export_cookies",
    "import_cookies",
    "make_running_check",
    "normalize",
    "normalize_origins",
    "parse",
    "parse_netscape",
    "parse_storage_state",
    "read_file",
    "read_storage_state_file",
    "set_running_check",
    "to_netscape",
]
