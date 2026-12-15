"""IP geolocation via MaxMind GeoLite2 (free).

Database: data/GeoLite2-City.mmdb (MaxMind, CC BY-SA 4.0 — attribution
required; see https://www.maxmind.com/en/geolite2/eula)

Used for "Based on IP" fingerprint modes: timezone, location, language.
"""

import os
import threading

_DB_PATH = os.path.join(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))),
    "data", "GeoLite2-City.mmdb")

_reader = None
_reader_mtime = None
_reader_failed_mtime = None
_reader_users = 0
_retired_readers = []
_reader_lock = threading.Lock()


def _get_reader_locked():
    """Current reader, refreshed when the DB file changes.

    Lane5 MED-14: a corrupt/partial new DB must not discard the
    working reader (every lookup then retried the open and
    returned None); keep serving the old reader and only retry
    when the file changes again. Caller holds ``_reader_lock``
    and must pair with :func:`_release_reader`.
    """
    global _reader, _reader_mtime, _reader_failed_mtime, _reader_users
    try:
        mtime = os.path.getmtime(_DB_PATH)
    except OSError:
        mtime = None
    if _reader is not None and mtime in (_reader_mtime,
                                         _reader_failed_mtime):
        _reader_users += 1
        return _reader
    if not os.path.exists(_DB_PATH):
        if _reader is not None:
            _reader_users += 1
            return _reader
        raise FileNotFoundError(
            "GeoLite2 database not found at %s" % _DB_PATH)
    try:
        import geoip2.database
        new_reader = geoip2.database.Reader(_DB_PATH)
    except Exception:
        if _reader is None:
            raise
        _reader_failed_mtime = mtime
        _reader_users += 1
        return _reader
    old_reader, _reader = _reader, new_reader
    _reader_mtime = mtime
    _reader_failed_mtime = None
    if old_reader is not None:
        # MED-14 race: never close a reader other threads may be
        # inside; retire it and close when the user count drains.
        _retired_readers.append(old_reader)
    _reader_users += 1
    return _reader


def _release_reader():
    global _reader_users
    to_close = []
    with _reader_lock:
        _reader_users = max(0, _reader_users - 1)
        if _reader_users == 0 and _retired_readers:
            to_close = list(_retired_readers)
            _retired_readers.clear()
    for reader in to_close:
        try:
            reader.close()
        except Exception:
            pass



def lookup(ip):
    """Look up an IP address.

    Returns dict with: country_code, country, country_source,
    city, timezone, latitude, longitude. ``country_code`` falls
    back to registered/represented country (MED-14: common for
    VPN/residential exits whose ``country`` is empty — geosync
    used to skip them entirely). Returns None on any failure.
    """
    reader = None
    try:
        with _reader_lock:
            reader = _get_reader_locked()
        resp = reader.city(ip)
        country = resp.country
        source = "country"
        if not country.iso_code:
            for attr in ("registered_country", "represented_country"):
                alt = getattr(resp, attr, None)
                if alt is not None and alt.iso_code:
                    country, source = alt, attr
                    break
        return {
            "country_code": country.iso_code,
            "country": country.name,
            "country_source": source if country.iso_code else None,
            "city": resp.city.name,
            "timezone": resp.location.time_zone,
            "latitude": resp.location.latitude,
            "longitude": resp.location.longitude,
        }
    except Exception:
        return None
    finally:
        if reader is not None:
            _release_reader()
