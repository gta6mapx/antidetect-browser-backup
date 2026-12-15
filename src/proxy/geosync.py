"""Proxy geo-sync: align a profile persona's locale/timezone/geo with the proxy.

Best-effort helpers that suggest timezone, locale and geolocation for a
profile persona based on the proxy's country. Network operations never
raise: every failure is caught and returned as a human-readable note.

:func:`sync_persona_to_ip` resolves the exit IP THROUGH the proxy
itself (``ProxyManager.check_endpoint``) and looks it up in the local
GeoIP database. It never does a direct machine-IP lookup (that wrote
this machine's country onto personas behind foreign proxies); when
the exit cannot be verified the persona is returned unchanged with
an explicit unverified note.
"""

import src._vendor  # noqa: F401  (first import: keep stdlib + venv only after this)

import copy

# Country -> primary IANA timezone / most-common UI locale. The first
# 25 entries are the original proxy-usage table (generator sampling
# pool, see generator._COUNTRY_CODES); the rest were added in Phase 2
# (A9) so ip-mode derivation no longer falls back to a stale stored
# locale for common exit countries (UA/PK/FI/PT/...). One locale per
# country is a deliberate simplification: multi-language countries
# (CH/BE/CA) get their most common web locale, and custom mode keeps
# the stored locale verbatim for anyone who needs another.
COUNTRY_TIMEZONES = {
    "US": "America/New_York", "GB": "Europe/London", "DE": "Europe/Berlin", "CA": "America/Toronto",
    "AU": "Australia/Sydney", "FR": "Europe/Paris", "NL": "Europe/Amsterdam", "SG": "Asia/Singapore",
    "AE": "Asia/Dubai", "IN": "Asia/Kolkata", "BR": "America/Sao_Paulo", "ES": "Europe/Madrid",
    "IT": "Europe/Rome", "SE": "Europe/Stockholm", "CH": "Europe/Zurich", "AT": "Europe/Vienna",
    "BE": "Europe/Brussels", "IE": "Europe/Dublin", "NZ": "Pacific/Auckland", "MX": "America/Mexico_City",
    "JP": "Asia/Tokyo", "KR": "Asia/Seoul", "PL": "Europe/Warsaw", "NO": "Europe/Oslo",
    "DK": "Europe/Copenhagen", "FI": "Europe/Helsinki", "PT": "Europe/Lisbon", "CZ": "Europe/Prague",
    "HU": "Europe/Budapest", "GR": "Europe/Athens", "RO": "Europe/Bucharest", "BG": "Europe/Sofia",
    "HR": "Europe/Zagreb", "SK": "Europe/Bratislava", "SI": "Europe/Ljubljana", "LT": "Europe/Vilnius",
    "LV": "Europe/Riga", "EE": "Europe/Tallinn", "IS": "Atlantic/Reykjavik", "LU": "Europe/Luxembourg",
    "MT": "Europe/Malta", "CY": "Asia/Nicosia", "UA": "Europe/Kyiv", "TR": "Europe/Istanbul",
    "RU": "Europe/Moscow", "PK": "Asia/Karachi", "BD": "Asia/Dhaka", "LK": "Asia/Colombo",
    "NP": "Asia/Kathmandu", "CN": "Asia/Shanghai", "HK": "Asia/Hong_Kong", "TW": "Asia/Taipei",
    "TH": "Asia/Bangkok", "VN": "Asia/Ho_Chi_Minh", "PH": "Asia/Manila", "ID": "Asia/Jakarta",
    "MY": "Asia/Kuala_Lumpur", "SA": "Asia/Riyadh", "QA": "Asia/Qatar", "KW": "Asia/Kuwait",
    "IL": "Asia/Jerusalem", "EG": "Africa/Cairo", "ZA": "Africa/Johannesburg", "NG": "Africa/Lagos",
    "KE": "Africa/Nairobi", "MA": "Africa/Casablanca", "AR": "America/Argentina/Buenos_Aires", "CL": "America/Santiago",
    "CO": "America/Bogota", "PE": "America/Lima", "VE": "America/Caracas", "UY": "America/Montevideo",
}

COUNTRY_LOCALES = {
    "US": "en-US", "GB": "en-GB", "DE": "de-DE", "CA": "en-CA",
    "AU": "en-AU", "FR": "fr-FR", "NL": "nl-NL", "SG": "en-SG",
    "AE": "ar-AE", "IN": "en-IN", "BR": "pt-BR", "ES": "es-ES",
    "IT": "it-IT", "SE": "sv-SE", "CH": "de-CH", "AT": "de-AT",
    "BE": "nl-BE", "IE": "en-IE", "NZ": "en-NZ", "MX": "es-MX",
    "JP": "ja-JP", "KR": "ko-KR", "PL": "pl-PL", "NO": "nb-NO",
    "DK": "da-DK", "FI": "fi-FI", "PT": "pt-PT", "CZ": "cs-CZ",
    "HU": "hu-HU", "GR": "el-GR", "RO": "ro-RO", "BG": "bg-BG",
    "HR": "hr-HR", "SK": "sk-SK", "SI": "sl-SI", "LT": "lt-LT",
    "LV": "lv-LV", "EE": "et-EE", "IS": "is-IS", "LU": "fr-LU",
    "MT": "en-MT", "CY": "el-CY", "UA": "uk-UA", "TR": "tr-TR",
    "RU": "ru-RU", "PK": "en-PK", "BD": "bn-BD", "LK": "si-LK",
    "NP": "ne-NP", "CN": "zh-CN", "HK": "zh-HK", "TW": "zh-TW",
    "TH": "th-TH", "VN": "vi-VN", "PH": "en-PH", "ID": "id-ID",
    "MY": "ms-MY", "SA": "ar-SA", "QA": "ar-QA", "KW": "ar-KW",
    "IL": "he-IL", "EG": "ar-EG", "ZA": "en-ZA", "NG": "en-NG",
    "KE": "en-KE", "MA": "ar-MA", "AR": "es-AR", "CL": "es-CL",
    "CO": "es-CO", "PE": "es-PE", "VE": "es-VE", "UY": "es-UY",
}

# Reverse lookup: IANA timezone -> country code. The full table is
# the public-domain tzdb zone.tab (418 zones; embedded because
# Windows has no /usr/share/zoneinfo). Phase 2 / A9: before this,
# only the 25 primary zones above resolved, so ip-mode personas in
# e.g. America/Los_Angeles, Europe/Kyiv or Asia/Karachi silently kept
# a stale stored locale. Aliases below cover renamed zones.
_TIMEZONE_TO_COUNTRY = {
    "Africa/Abidjan": "CI", "Africa/Accra": "GH", "Africa/Addis_Ababa": "ET", "Africa/Algiers": "DZ",
    "Africa/Asmara": "ER", "Africa/Bamako": "ML", "Africa/Bangui": "CF", "Africa/Banjul": "GM",
    "Africa/Bissau": "GW", "Africa/Blantyre": "MW", "Africa/Brazzaville": "CG", "Africa/Bujumbura": "BI",
    "Africa/Cairo": "EG", "Africa/Casablanca": "MA", "Africa/Ceuta": "ES", "Africa/Conakry": "GN",
    "Africa/Dakar": "SN", "Africa/Dar_es_Salaam": "TZ", "Africa/Djibouti": "DJ", "Africa/Douala": "CM",
    "Africa/El_Aaiun": "EH", "Africa/Freetown": "SL", "Africa/Gaborone": "BW", "Africa/Harare": "ZW",
    "Africa/Johannesburg": "ZA", "Africa/Juba": "SS", "Africa/Kampala": "UG", "Africa/Khartoum": "SD",
    "Africa/Kigali": "RW", "Africa/Kinshasa": "CD", "Africa/Lagos": "NG", "Africa/Libreville": "GA",
    "Africa/Lome": "TG", "Africa/Luanda": "AO", "Africa/Lubumbashi": "CD", "Africa/Lusaka": "ZM",
    "Africa/Malabo": "GQ", "Africa/Maputo": "MZ", "Africa/Maseru": "LS", "Africa/Mbabane": "SZ",
    "Africa/Mogadishu": "SO", "Africa/Monrovia": "LR", "Africa/Nairobi": "KE", "Africa/Ndjamena": "TD",
    "Africa/Niamey": "NE", "Africa/Nouakchott": "MR", "Africa/Ouagadougou": "BF", "Africa/Porto-Novo": "BJ",
    "Africa/Sao_Tome": "ST", "Africa/Tripoli": "LY", "Africa/Tunis": "TN", "Africa/Windhoek": "NA",
    "America/Adak": "US", "America/Anchorage": "US", "America/Anguilla": "AI", "America/Antigua": "AG",
    "America/Araguaina": "BR", "America/Argentina/Buenos_Aires": "AR", "America/Argentina/Catamarca": "AR", "America/Argentina/Cordoba": "AR",
    "America/Argentina/Jujuy": "AR", "America/Argentina/La_Rioja": "AR", "America/Argentina/Mendoza": "AR", "America/Argentina/Rio_Gallegos": "AR",
    "America/Argentina/Salta": "AR", "America/Argentina/San_Juan": "AR", "America/Argentina/San_Luis": "AR", "America/Argentina/Tucuman": "AR",
    "America/Argentina/Ushuaia": "AR", "America/Aruba": "AW", "America/Asuncion": "PY", "America/Atikokan": "CA",
    "America/Bahia": "BR", "America/Bahia_Banderas": "MX", "America/Barbados": "BB", "America/Belem": "BR",
    "America/Belize": "BZ", "America/Blanc-Sablon": "CA", "America/Boa_Vista": "BR", "America/Bogota": "CO",
    "America/Boise": "US", "America/Cambridge_Bay": "CA", "America/Campo_Grande": "BR", "America/Cancun": "MX",
    "America/Caracas": "VE", "America/Cayenne": "GF", "America/Cayman": "KY", "America/Chicago": "US",
    "America/Chihuahua": "MX", "America/Ciudad_Juarez": "MX", "America/Costa_Rica": "CR", "America/Coyhaique": "CL",
    "America/Creston": "CA", "America/Cuiaba": "BR", "America/Curacao": "CW", "America/Danmarkshavn": "GL",
    "America/Dawson": "CA", "America/Dawson_Creek": "CA", "America/Denver": "US", "America/Detroit": "US",
    "America/Dominica": "DM", "America/Edmonton": "CA", "America/Eirunepe": "BR", "America/El_Salvador": "SV",
    "America/Fort_Nelson": "CA", "America/Fortaleza": "BR", "America/Glace_Bay": "CA", "America/Goose_Bay": "CA",
    "America/Grand_Turk": "TC", "America/Grenada": "GD", "America/Guadeloupe": "GP", "America/Guatemala": "GT",
    "America/Guayaquil": "EC", "America/Guyana": "GY", "America/Halifax": "CA", "America/Havana": "CU",
    "America/Hermosillo": "MX", "America/Indiana/Indianapolis": "US", "America/Indiana/Knox": "US", "America/Indiana/Marengo": "US",
    "America/Indiana/Petersburg": "US", "America/Indiana/Tell_City": "US", "America/Indiana/Vevay": "US", "America/Indiana/Vincennes": "US",
    "America/Indiana/Winamac": "US", "America/Inuvik": "CA", "America/Iqaluit": "CA", "America/Jamaica": "JM",
    "America/Juneau": "US", "America/Kentucky/Louisville": "US", "America/Kentucky/Monticello": "US", "America/Kralendijk": "BQ",
    "America/La_Paz": "BO", "America/Lima": "PE", "America/Los_Angeles": "US", "America/Lower_Princes": "SX",
    "America/Maceio": "BR", "America/Managua": "NI", "America/Manaus": "BR", "America/Marigot": "MF",
    "America/Martinique": "MQ", "America/Matamoros": "MX", "America/Mazatlan": "MX", "America/Menominee": "US",
    "America/Merida": "MX", "America/Metlakatla": "US", "America/Mexico_City": "MX", "America/Miquelon": "PM",
    "America/Moncton": "CA", "America/Monterrey": "MX", "America/Montevideo": "UY", "America/Montserrat": "MS",
    "America/Nassau": "BS", "America/New_York": "US", "America/Nome": "US", "America/Noronha": "BR",
    "America/North_Dakota/Beulah": "US", "America/North_Dakota/Center": "US", "America/North_Dakota/New_Salem": "US", "America/Nuuk": "GL",
    "America/Ojinaga": "MX", "America/Panama": "PA", "America/Paramaribo": "SR", "America/Phoenix": "US",
    "America/Port-au-Prince": "HT", "America/Port_of_Spain": "TT", "America/Porto_Velho": "BR", "America/Puerto_Rico": "PR",
    "America/Punta_Arenas": "CL", "America/Rankin_Inlet": "CA", "America/Recife": "BR", "America/Regina": "CA",
    "America/Resolute": "CA", "America/Rio_Branco": "BR", "America/Santarem": "BR", "America/Santiago": "CL",
    "America/Santo_Domingo": "DO", "America/Sao_Paulo": "BR", "America/Scoresbysund": "GL", "America/Sitka": "US",
    "America/St_Barthelemy": "BL", "America/St_Johns": "CA", "America/St_Kitts": "KN", "America/St_Lucia": "LC",
    "America/St_Thomas": "VI", "America/St_Vincent": "VC", "America/Swift_Current": "CA", "America/Tegucigalpa": "HN",
    "America/Thule": "GL", "America/Tijuana": "MX", "America/Toronto": "CA", "America/Tortola": "VG",
    "America/Vancouver": "CA", "America/Whitehorse": "CA", "America/Winnipeg": "CA", "America/Yakutat": "US",
    "Antarctica/Casey": "AQ", "Antarctica/Davis": "AQ", "Antarctica/DumontDUrville": "AQ", "Antarctica/Macquarie": "AU",
    "Antarctica/Mawson": "AQ", "Antarctica/McMurdo": "AQ", "Antarctica/Palmer": "AQ", "Antarctica/Rothera": "AQ",
    "Antarctica/Syowa": "AQ", "Antarctica/Troll": "AQ", "Antarctica/Vostok": "AQ", "Arctic/Longyearbyen": "SJ",
    "Asia/Aden": "YE", "Asia/Almaty": "KZ", "Asia/Amman": "JO", "Asia/Anadyr": "RU",
    "Asia/Aqtau": "KZ", "Asia/Aqtobe": "KZ", "Asia/Ashgabat": "TM", "Asia/Atyrau": "KZ",
    "Asia/Baghdad": "IQ", "Asia/Bahrain": "BH", "Asia/Baku": "AZ", "Asia/Bangkok": "TH",
    "Asia/Barnaul": "RU", "Asia/Beirut": "LB", "Asia/Bishkek": "KG", "Asia/Brunei": "BN",
    "Asia/Chita": "RU", "Asia/Colombo": "LK", "Asia/Damascus": "SY", "Asia/Dhaka": "BD",
    "Asia/Dili": "TL", "Asia/Dubai": "AE", "Asia/Dushanbe": "TJ", "Asia/Famagusta": "CY",
    "Asia/Gaza": "PS", "Asia/Hebron": "PS", "Asia/Ho_Chi_Minh": "VN", "Asia/Hong_Kong": "HK",
    "Asia/Hovd": "MN", "Asia/Irkutsk": "RU", "Asia/Jakarta": "ID", "Asia/Jayapura": "ID",
    "Asia/Jerusalem": "IL", "Asia/Kabul": "AF", "Asia/Kamchatka": "RU", "Asia/Karachi": "PK",
    "Asia/Kathmandu": "NP", "Asia/Khandyga": "RU", "Asia/Kolkata": "IN", "Asia/Krasnoyarsk": "RU",
    "Asia/Kuala_Lumpur": "MY", "Asia/Kuching": "MY", "Asia/Kuwait": "KW", "Asia/Macau": "MO",
    "Asia/Magadan": "RU", "Asia/Makassar": "ID", "Asia/Manila": "PH", "Asia/Muscat": "OM",
    "Asia/Nicosia": "CY", "Asia/Novokuznetsk": "RU", "Asia/Novosibirsk": "RU", "Asia/Omsk": "RU",
    "Asia/Oral": "KZ", "Asia/Phnom_Penh": "KH", "Asia/Pontianak": "ID", "Asia/Pyongyang": "KP",
    "Asia/Qatar": "QA", "Asia/Qostanay": "KZ", "Asia/Qyzylorda": "KZ", "Asia/Riyadh": "SA",
    "Asia/Sakhalin": "RU", "Asia/Samarkand": "UZ", "Asia/Seoul": "KR", "Asia/Shanghai": "CN",
    "Asia/Singapore": "SG", "Asia/Srednekolymsk": "RU", "Asia/Taipei": "TW", "Asia/Tashkent": "UZ",
    "Asia/Tbilisi": "GE", "Asia/Tehran": "IR", "Asia/Thimphu": "BT", "Asia/Tokyo": "JP",
    "Asia/Tomsk": "RU", "Asia/Ulaanbaatar": "MN", "Asia/Urumqi": "CN", "Asia/Ust-Nera": "RU",
    "Asia/Vientiane": "LA", "Asia/Vladivostok": "RU", "Asia/Yakutsk": "RU", "Asia/Yangon": "MM",
    "Asia/Yekaterinburg": "RU", "Asia/Yerevan": "AM", "Atlantic/Azores": "PT", "Atlantic/Bermuda": "BM",
    "Atlantic/Canary": "ES", "Atlantic/Cape_Verde": "CV", "Atlantic/Faroe": "FO", "Atlantic/Madeira": "PT",
    "Atlantic/Reykjavik": "IS", "Atlantic/South_Georgia": "GS", "Atlantic/St_Helena": "SH", "Atlantic/Stanley": "FK",
    "Australia/Adelaide": "AU", "Australia/Brisbane": "AU", "Australia/Broken_Hill": "AU", "Australia/Darwin": "AU",
    "Australia/Eucla": "AU", "Australia/Hobart": "AU", "Australia/Lindeman": "AU", "Australia/Lord_Howe": "AU",
    "Australia/Melbourne": "AU", "Australia/Perth": "AU", "Australia/Sydney": "AU", "Europe/Amsterdam": "NL",
    "Europe/Andorra": "AD", "Europe/Astrakhan": "RU", "Europe/Athens": "GR", "Europe/Belgrade": "RS",
    "Europe/Berlin": "DE", "Europe/Bratislava": "SK", "Europe/Brussels": "BE", "Europe/Bucharest": "RO",
    "Europe/Budapest": "HU", "Europe/Busingen": "DE", "Europe/Chisinau": "MD", "Europe/Copenhagen": "DK",
    "Europe/Dublin": "IE", "Europe/Gibraltar": "GI", "Europe/Guernsey": "GG", "Europe/Helsinki": "FI",
    "Europe/Isle_of_Man": "IM", "Europe/Istanbul": "TR", "Europe/Jersey": "JE", "Europe/Kaliningrad": "RU",
    "Europe/Kirov": "RU", "Europe/Kyiv": "UA", "Europe/Lisbon": "PT", "Europe/Ljubljana": "SI",
    "Europe/London": "GB", "Europe/Luxembourg": "LU", "Europe/Madrid": "ES", "Europe/Malta": "MT",
    "Europe/Mariehamn": "AX", "Europe/Minsk": "BY", "Europe/Monaco": "MC", "Europe/Moscow": "RU",
    "Europe/Oslo": "NO", "Europe/Paris": "FR", "Europe/Podgorica": "ME", "Europe/Prague": "CZ",
    "Europe/Riga": "LV", "Europe/Rome": "IT", "Europe/Samara": "RU", "Europe/San_Marino": "SM",
    "Europe/Sarajevo": "BA", "Europe/Saratov": "RU", "Europe/Simferopol": "UA", "Europe/Skopje": "MK",
    "Europe/Sofia": "BG", "Europe/Stockholm": "SE", "Europe/Tallinn": "EE", "Europe/Tirane": "AL",
    "Europe/Ulyanovsk": "RU", "Europe/Vaduz": "LI", "Europe/Vatican": "VA", "Europe/Vienna": "AT",
    "Europe/Vilnius": "LT", "Europe/Volgograd": "RU", "Europe/Warsaw": "PL", "Europe/Zagreb": "HR",
    "Europe/Zurich": "CH", "Indian/Antananarivo": "MG", "Indian/Chagos": "IO", "Indian/Christmas": "CX",
    "Indian/Cocos": "CC", "Indian/Comoro": "KM", "Indian/Kerguelen": "TF", "Indian/Mahe": "SC",
    "Indian/Maldives": "MV", "Indian/Mauritius": "MU", "Indian/Mayotte": "YT", "Indian/Reunion": "RE",
    "Pacific/Apia": "WS", "Pacific/Auckland": "NZ", "Pacific/Bougainville": "PG", "Pacific/Chatham": "NZ",
    "Pacific/Chuuk": "FM", "Pacific/Easter": "CL", "Pacific/Efate": "VU", "Pacific/Fakaofo": "TK",
    "Pacific/Fiji": "FJ", "Pacific/Funafuti": "TV", "Pacific/Galapagos": "EC", "Pacific/Gambier": "PF",
    "Pacific/Guadalcanal": "SB", "Pacific/Guam": "GU", "Pacific/Honolulu": "US", "Pacific/Kanton": "KI",
    "Pacific/Kiritimati": "KI", "Pacific/Kosrae": "FM", "Pacific/Kwajalein": "MH", "Pacific/Majuro": "MH",
    "Pacific/Marquesas": "PF", "Pacific/Midway": "UM", "Pacific/Nauru": "NR", "Pacific/Niue": "NU",
    "Pacific/Norfolk": "NF", "Pacific/Noumea": "NC", "Pacific/Pago_Pago": "AS", "Pacific/Palau": "PW",
    "Pacific/Pitcairn": "PN", "Pacific/Pohnpei": "FM", "Pacific/Port_Moresby": "PG", "Pacific/Rarotonga": "CK",
    "Pacific/Saipan": "MP", "Pacific/Tahiti": "PF", "Pacific/Tarawa": "KI", "Pacific/Tongatapu": "TO",
    "Pacific/Wake": "UM", "Pacific/Wallis": "WF",
}
_TIMEZONE_TO_COUNTRY.update({
    "Europe/Kiev": "UA", "Asia/Calcutta": "IN", "Asia/Saigon": "VN",
    "America/Buenos_Aires": "AR", "US/Eastern": "US",
    "US/Central": "US", "US/Mountain": "US", "US/Pacific": "US",
    "Canada/Eastern": "CA", "Canada/Pacific": "CA",
    "Australia/NSW": "AU", "Europe/Belfast": "GB",
})
# Primary zones win for shared names (e.g. Europe/Berlin -> DE).
for _cc, _tz in COUNTRY_TIMEZONES.items():
    _TIMEZONE_TO_COUNTRY[_tz] = _cc

def suggest_timezone(country_code):
    """Return the primary IANA timezone for ``country_code``, or None.

    Falls back to the tzdb reverse table (lane5 LOW-16: AD and
    other countries outside the primary table kept a stale
    timezone while locale/coords synced — a mixed persona).
    """
    if not country_code:
        return None
    cc = str(country_code).strip().upper()
    if cc in COUNTRY_TIMEZONES:
        return COUNTRY_TIMEZONES[cc]
    zones = sorted(z for z, c in _TIMEZONE_TO_COUNTRY.items()
                   if c == cc)
    return zones[0] if zones else None


_EXTRA_LOCALES = {
    "AD": "ca-AD", "MC": "fr-MC", "SM": "it-SM", "LI": "de-LI",
    "GI": "en-GI", "FO": "fo-FO", "AX": "sv-AX", "GG": "en-GG",
    "JE": "en-JE", "IM": "en-IM", "VA": "it-VA", "ME": "sr-ME",
    "MK": "mk-MK", "AL": "sq-AL", "BA": "bs-BA", "MD": "ro-MD",
    "BY": "be-BY", "GE": "ka-GE", "AM": "hy-AM", "AZ": "az-AZ",
    "KZ": "kk-KZ", "UZ": "uz-UZ", "QA": "ar-QA", "KW": "ar-KW",
    "OM": "ar-OM", "BH": "ar-BH", "JO": "ar-JO", "LB": "ar-LB",
    "IQ": "ar-IQ", "IR": "fa-IR", "AF": "fa-AF", "MM": "my-MM",
    "KH": "km-KH", "LA": "lo-LA", "MN": "mn-MN", "BT": "dz-BT",
    "MV": "dv-MV", "FJ": "en-FJ", "PG": "en-PG", "WS": "sm-WS",
    "TO": "to-TO", "MU": "en-MU", "SC": "en-SC", "BS": "en-BS",
    "BB": "en-BB", "JM": "en-JM", "TT": "en-TT", "GY": "en-GY",
    "BZ": "en-BZ", "PA": "es-PA", "CR": "es-CR", "GT": "es-GT",
    "HN": "es-HN", "SV": "es-SV", "NI": "es-NI", "DO": "es-DO",
    "CU": "es-CU", "PR": "es-PR", "BO": "es-BO", "PY": "es-PY",
    "EC": "es-EC", "VE": "es-VE", "DZ": "ar-DZ", "TN": "ar-TN",
    "LY": "ar-LY", "SD": "ar-SD", "ET": "am-ET", "GH": "en-GH",
    "TZ": "sw-TZ", "UG": "en-UG", "AO": "pt-AO", "MZ": "pt-MZ",
    "ZM": "en-ZM", "ZW": "en-ZW", "BW": "en-BW", "NA": "en-NA",
    "SN": "fr-SN", "CI": "fr-CI", "CM": "fr-CM", "MG": "mg-MG",
}


def suggest_locale(country_code):
    """Return the locale for ``country_code`` (e.g. ``'de-DE'``).

    Unknown-but-valid countries get ``en-<CC>`` (region matches the
    exit; LOW-16) instead of None, which used to leave a stale
    foreign locale in a synced persona. None only for junk input.
    """
    if not country_code:
        return None
    cc = str(country_code).strip().upper()
    if len(cc) != 2 or not cc.isalpha():
        return None
    return COUNTRY_LOCALES.get(cc) or _EXTRA_LOCALES.get(cc) \
        or "en-%s" % cc


def country_from_timezone(tz):
    """Best-guess country code for an IANA timezone, or None."""
    if not tz:
        return None
    return _TIMEZONE_TO_COUNTRY.get(str(tz).strip())


def sync_persona_to_ip(persona, proxy_checker=None, geo_lookup=None):
    """Sync timezone/locale/geolocation from the PROXY EXIT country.

    Phase 3 / B7: this used to do a direct ip-api lookup and persist
    THIS machine's country onto the persona (a DE proxy on a PK
    machine wrote PK geo). Now the exit IP is resolved through the
    proxy itself (``ProxyManager.check_endpoint``) and looked up in
    the local GeoIP DB; when the exit cannot be verified the persona
    is returned UNCHANGED with an explicit unverified note — never
    machine-country geo. ``proxy_checker``/``geo_lookup`` are
    injectable for tests. Never raises; persona is never mutated.
    """
    synced = copy.deepcopy(persona)
    proxy = synced.get("proxy")
    if not proxy or not proxy.get("host"):
        return synced, "no proxy — nothing to sync"
    if proxy_checker is None:
        def proxy_checker(p):
            from src.proxy.manager import ProxyManager
            from src.proxy.relay import proxy_auth_string
            auth = proxy_auth_string(p)
            return ProxyManager().check_endpoint(
                p["host"], int(p["port"]),
                (p.get("type") or "http").lower(), timeout=10, auth=auth)
    if geo_lookup is None:
        from src.proxy.geoip import lookup as geo_lookup
    try:
        check = proxy_checker(proxy) or {}
    except Exception as exc:
        return synced, ("geo sync skipped: proxy exit unverified "
                        "(%s); persona unchanged" % str(exc)[:120])
    exit_ip = check.get("exit_ip")
    if not check.get("ok") or not exit_ip:
        return synced, ("geo sync skipped: proxy exit unverified "
                        "(%s); persona unchanged"
                        % (check.get("error") or "no exit IP"))
    try:
        geo = geo_lookup(exit_ip) or {}
    except Exception:
        geo = {}
    country_code = (geo.get("country_code") or "").upper() or None
    if not country_code:
        return synced, ("geo sync skipped: no GeoIP data for proxy "
                        "exit; persona unchanged")
    tz = geo.get("timezone") or suggest_timezone(country_code)
    locale = suggest_locale(country_code)
    if tz is not None:
        synced["timezone"] = tz
    if locale is not None:
        synced["locale"] = locale
    lat, lon = geo.get("latitude"), geo.get("longitude")
    if lat is not None and lon is not None:
        synced["geolocation"] = {"latitude": float(lat),
                                 "longitude": float(lon)}
    return synced, "synced to %s (proxy exit)" % country_code


class GeoSync:
    """Namespace class exposing the geo-sync helpers as static methods."""

    suggest_timezone = staticmethod(suggest_timezone)
    suggest_locale = staticmethod(suggest_locale)
    country_from_timezone = staticmethod(country_from_timezone)
    sync_persona_to_ip = staticmethod(sync_persona_to_ip)
