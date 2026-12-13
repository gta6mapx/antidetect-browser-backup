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
_reader_lock = threading.Lock()


def _get_reader():
    """Cached reader, refreshed when the DB file changes on disk.

    The old reader was never refreshed (stale DB until restart)
    and every lookup serialized under the creation lock.
    """
    global _reader, _reader_mtime
    try:
        mtime = os.path.getmtime(_DB_PATH)
    except OSError:
        mtime = None
    if _reader is not None and mtime == _reader_mtime:
        return _reader
    with _reader_lock:
        if _reader is not None and mtime == _reader_mtime:
            return _reader
        if not os.path.exists(_DB_PATH):
            raise FileNotFoundError(
                "GeoLite2 database not found at %s" % _DB_PATH)
        import geoip2.database
        new_reader = geoip2.database.Reader(_DB_PATH)
        old_reader, _reader = _reader, new_reader
        _reader_mtime = mtime
    if old_reader is not None:
        try:
            old_reader.close()
        except Exception:
            pass
    return _reader


def close_reader():
    """Close the cached GeoIP reader (tests/shutdown)."""
    global _reader, _reader_mtime
    with _reader_lock:
        reader, _reader, _reader_mtime = _reader, None, None
    if reader is not None:
        try:
            reader.close()
        except Exception:
            pass


def lookup(ip):
    """Look up an IP address.

    Returns dict with: country_code, country, city, timezone,
    latitude, longitude. Returns None on any failure (never raises).
    """
    try:
        reader = _get_reader()
        # maxminddb Reader.city is thread-safe; no lock here.
        resp = reader.city(ip)
        return {
            "country_code": resp.country.iso_code,
            "country": resp.country.name,
            "city": resp.city.name,
            "timezone": resp.location.time_zone,
            "latitude": resp.location.latitude,
            "longitude": resp.location.longitude,
        }
    except Exception:
        return None


# Minimal country -> language map for "Based on IP" language mode.
_COUNTRY_LANG = {
    "US": "en-US", "GB": "en-GB", "CA": "en-CA", "AU": "en-AU",
    "DE": "de-DE", "FR": "fr-FR", "ES": "es-ES", "IT": "it-IT",
    "NL": "nl-NL", "PT": "pt-PT", "BR": "pt-BR", "MX": "es-MX",
    "JP": "ja-JP", "KR": "ko-KR", "CN": "zh-CN", "TW": "zh-TW",
    "RU": "ru-RU", "UA": "uk-UA", "PL": "pl-PL", "SE": "sv-SE",
    "NO": "nb-NO", "DK": "da-DK", "FI": "fi-FI", "IN": "en-IN",
    "PK": "en-PK", "AE": "ar-AE", "SA": "ar-SA", "TR": "tr-TR",
}


def language_for_country(country_code):
    """Return a language tag for a country code (e.g. 'US' -> 'en-US')."""
    if not country_code:
        return "en-US"
    return _COUNTRY_LANG.get(country_code.upper(), "en-US")
