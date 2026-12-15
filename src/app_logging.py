"""File logging for the dashboard (Phase 5 / E17).

Before this, the product had no logging configuration at all: module
loggers reached the run.bat console through the last-resort handler at
WARNING+, info/debug vanished, and closing the console destroyed all
evidence — which is why every Windows failure needed a manual console
paste. Now the dashboard configures, once per process:

* a rotating file handler at ``<data home>/logs/antidetect.log``
  (5 MB x 5 backups) at INFO, so Husnain can send one file;
* a console handler at WARNING (the run.bat window stays readable);
* a redaction filter that masks secret-shaped ``key=value`` pairs and
  URL userinfo before anything reaches either sink — log lines must
  never carry credentials (D12).

Idempotent and failure-proof: if the log file cannot be opened
(read-only data home), console logging still works and startup never
fails over logging.
"""

import logging
import logging.handlers
import os
import re

from src import paths as _paths

_CONFIGURED_FOR = None

_SECRET_KEYS = (r"password|passwd|pwd|token|secret|api[_-]?key"
                r"|authorization|cookie_json|cookies?|session"
                r"|change_ip_url|private[_-]?key|access[_-]?token")
_SECRET_PAIR = re.compile(
    r"(?i)\b(" + _SECRET_KEYS + r")\b(\s*[:=]\s*)(\S+)")
# "password is X" / "passwd X" (no =/:) in exception text.
_SECRET_PROSE = re.compile(
    r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key)"
    r"(\s+(?:is\s+)?)(\S+)")
# Dict/JSON repr: 'password': 'x' / "token": "x" (quoted value).
_SECRET_QUOTED = re.compile(
    r"(?i)(['\"]?(?:" + _SECRET_KEYS + r")['\"]?\s*[:=]\s*)"
    r"(['\"])(?:(?!\2).)*\2")
_BEARER = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+")
_URL_USERINFO = re.compile(r"(://)[^/@\s:]+:[^/@\s]+@")


def redact(text):
    """Mask secret-shaped values in a log string (D12)."""
    if not isinstance(text, str):
        text = str(text)
    text = _BEARER.sub(lambda m: m.group(1) + " ***", text)
    text = _SECRET_QUOTED.sub(
        lambda m: m.group(1) + m.group(2) + "***" + m.group(2), text)
    text = _SECRET_PAIR.sub(lambda m: m.group(1) + m.group(2) + "***", text)
    text = _SECRET_PROSE.sub(
        lambda m: m.group(1) + m.group(2) + "***", text)
    return _URL_USERINFO.sub(r"\1***@", text)


class _RedactFormatter(logging.Formatter):
    """Redact the FULL formatted record incl. traceback (lane1):
    the filter only rewrote msg, so exc_info text carrying a
    credential reached antidetect.log verbatim."""

    def format(self, record):
        return redact(super().format(record))

    def formatException(self, exc_info):
        return redact(super().formatException(exc_info))


class _RedactFilter(logging.Filter):
    def filter(self, record):
        try:
            record.msg = redact(record.getMessage())
            record.args = ()
        except Exception:
            pass
        return True


def log_file_path():
    return os.path.join(_paths.data_dir(), "logs", "antidetect.log")


def setup_logging(level=logging.INFO):
    """Configure root logging once per data home; return the log path.

    Safe to call repeatedly (tests switch ANTIDETECT_HOME): when the
    data home changes, the file handler is re-pointed.
    """
    global _CONFIGURED_FOR
    path = log_file_path()
    if _CONFIGURED_FOR == path:
        return path
    root = logging.getLogger()
    root.setLevel(logging.DEBUG)
    # Drop handlers we installed for a previous data home.
    for handler in list(root.handlers):
        if getattr(handler, "_antidetect", False):
            root.removeHandler(handler)
            try:
                handler.close()
            except Exception:
                pass
    fmt = _RedactFormatter(
        "%(asctime)s %(levelname)s %(name)s: %(message)s")
    console = logging.StreamHandler()
    console.setLevel(logging.WARNING)
    console.setFormatter(fmt)
    console.addFilter(_RedactFilter())
    console._antidetect = True
    root.addHandler(console)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            path, maxBytes=5 * 1024 * 1024, backupCount=5,
            encoding="utf-8")
        file_handler.setLevel(level)
        file_handler.setFormatter(fmt)
        file_handler.addFilter(_RedactFilter())
        file_handler._antidetect = True
        root.addHandler(file_handler)
    except OSError as exc:
        # Console-only is degraded, not fatal — but NEVER silent:
        # "no logs folder" must be explainable from the console.
        print("[LOG] WARNING: could not open log file %s (%s); "
              "console logging only" % (path, exc), flush=True)
        path = None
    # Only mark configured on success: a failed file handler must
    # retry on the next call, not claim a nonexistent log path
    # for the process lifetime (lane1).
    _CONFIGURED_FOR = log_file_path() if path else None
    if path:
        # Visible in the run.bat window so the owner knows exactly
        # where the log lives (data home, NOT the install folder).
        print("[LOG] log file: %s" % path, flush=True)
    logging.getLogger("src.app_logging").info(
        "logging to %s", path or "console only (log file unavailable)")
    return path
