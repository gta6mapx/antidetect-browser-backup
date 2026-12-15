"""Competitor-export importer: header mapping + dry-run plan.

Pattern port (round-2 audit): CloutFox's competitor importer (MIT,
pattern reimplemented) — tolerant header-alias mapping over CSV/TSV/
JSON (xlsx via the already-declared openpyxl when present), split
proxy columns, groups, ignored-columns + per-row problems report,
and a dry-run plan BEFORE anything is created. Login/password columns
are deliberately dropped (counted, never carried into the plan);
a cookies column is reported by presence only.

dry_run() plans; apply_plan() executes a plan (Phase 4 / C18 —
the plan used to be a dead end with no apply path).
"""

import csv
import io
import json
import re

#: Canonical field -> accepted header aliases (EN + common RU export
#: headers, normalized: lowercased, non-alphanumerics stripped).
ALIASES = {
    "name": ("name", "profile", "profilename", "title", "account",
             "имя", "название", "профиль"),
    "os": ("os", "platform", "operatingsystem", "ос", "платформа"),
    "group_name": ("group", "groupname", "folder", "category",
                   "группа", "папка"),
    "tags": ("tags", "tag", "labels", "теги", "метки"),
    "remark": ("remark", "note", "notes", "comment", "description",
               "заметка", "комментарий"),
    "proxy": ("proxy", "proxyurl", "proxystring", "прокси"),
    "proxy_host": ("proxyhost", "host", "ip", "proxyip", "хост"),
    "proxy_port": ("proxyport", "port", "порт"),
    "proxy_user": ("proxyuser", "proxyusername", "proxylogin",
                   "пользовательпрокси"),
    "proxy_pass": ("proxypass", "proxypassword", "парольпрокси"),
    "proxy_type": ("proxytype", "protocol", "типрокси", "протокол"),
    "startup_urls": ("startupurls", "starturls", "urls", "url",
                     "homepage", "стартовыессылки"),
    "platform_acct": ("platformacct", "platformaccount", "site",
                      "website", "сайт"),
    "cookies": ("cookies", "cookie", "куки"),
    "engine": ("engine", "browser", "движок", "браузер"),
}
#: Credential columns dropped on purpose (never in the plan).
DROPPED = ("login", "username", "user", "email", "password", "pass",
           "pwd", "логин", "пароль", "почта")

_ALIAS_TO_FIELD = {}
for _field, _names in ALIASES.items():
    for _alias in _names:
        _ALIAS_TO_FIELD[_alias] = _field

_OS_ALIASES = {"windows": "windows", "win": "windows", "macos": "macos",
               "mac": "macos", "osx": "macos", "linux": "linux"}
_ENGINE_ALIASES = {"camoufox": "camoufox", "firefox": "camoufox",
                   "patchright": "patchright", "chromium": "patchright",
                   "chrome": "patchright"}


def _normalize_header(header):
    return re.sub(r"[^0-9a-zа-яё]+", "", str(header or "").strip().lower())


def map_headers(headers):
    """Map raw headers to canonical fields.

    Returns ``(mapping, ignored, dropped)``: mapping is
    ``{raw_header: field}``; ignored/dropped list the raw headers
    that carry no plan field / were credential columns.
    """
    mapping, ignored, dropped = {}, [], []
    taken = set()
    for header in headers or []:
        norm = _normalize_header(header)
        # L7: account_password / user_email etc. are credential
        # columns too, not merely "ignored". Known PROXY credential
        # aliases are exempt: they map to proxy_user/proxy_pass, the
        # plan reports presence only (has_*), and apply carries the
        # password into the proxy store — dropping the column here
        # silently imported passwordless proxies.
        if _ALIAS_TO_FIELD.get(norm) in ("proxy_user", "proxy_pass"):
            pass
        elif norm in DROPPED or any(
                m in norm for m in ("password", "passwd", "secret",
                                    "token", "credential")) \
                or norm.endswith("email") and "proxy" not in norm:
            dropped.append(header)
            continue
        field = _ALIAS_TO_FIELD.get(norm)
        if field is None or field in taken:
            ignored.append(header)
            continue
        mapping[header] = field
        taken.add(field)
    return mapping, ignored, dropped


def _rows_from_text(text, filename=""):
    text = text.lstrip("\ufeff")
    stripped = text.strip()
    if stripped.startswith(("[", "{")) or filename.lower().endswith(".json"):
        data = json.loads(text)
        if isinstance(data, dict):
            inner = data.get("data")
            if isinstance(inner, dict):
                for key in ("list", "profiles", "items", "rows"):
                    if isinstance(inner.get(key), list):
                        data = inner[key]
                        break
                else:
                    data = [data]
            else:
                for key in ("profiles", "data", "list", "items"):
                    if isinstance(data.get(key), list):
                        data = data[key]
                        break
                else:
                    data = [data]
        rows = [r if isinstance(r, dict) else {"__non_dict_row__": r}
                for r in data]
        headers = []
        for row in rows:
            for key in row:
                if key not in headers:
                    headers.append(key)
        return headers, rows
    first = stripped.splitlines()[0] if stripped else ""
    delimiter = "\t" if "\t" in first else (
        ";" if first.count(";") > first.count(",") else ",")
    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    return list(reader.fieldnames or []), list(reader)


def _rows_from_xlsx(data):
    try:
        import openpyxl
    except ImportError:
        raise ValueError(
            "xlsx import needs openpyxl (declared in requirements)")
    wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True,
                                data_only=True)
    ws = wb.active
    rows = list(ws.iter_rows(values_only=True))
    if not rows:
        return [], []
    headers = [str(h) if h is not None else "" for h in rows[0]]
    out = []
    for values in rows[1:]:
        out.append({headers[i]: ("" if v is None else str(v))
                    for i, v in enumerate(values) if i < len(headers)})
    return headers, out


def _plan_row(index, raw, mapping, existing_names):
    fields = {}
    for header, field in mapping.items():
        value = raw.get(header)
        if isinstance(value, (list, tuple)):
            # JSON exports carry real lists (startup_urls/tags);
            # stringifying them produced "['https://..']" (C18).
            value = ";".join(str(v) for v in value)
        if value is not None and str(value).strip() != "":
            fields[field] = str(value).strip()
    problems = []
    name = fields.get("name", "")
    if not name:
        problems.append("missing profile name")
    elif name in existing_names or name.casefold() in {
            str(e).casefold() for e in existing_names}:
        problems.append("profile already exists or is in trash "
                        "(would skip)")
    os_name = _OS_ALIASES.get(fields.get("os", "windows").lower())
    if os_name is None:
        problems.append("unknown os %r" % fields.get("os"))
        os_name = "windows"
    engine_raw = fields.get("engine", "camoufox").lower()
    engine = _ENGINE_ALIASES.get(engine_raw)
    if engine is None:
        problems.append("unknown engine %r" % fields.get("engine"))
        engine = "camoufox"
    if name:
        try:
            from src import paths as _paths
            _paths.validate_profile_name(name)
        except ValueError as exc:
            problems.append(str(exc))
    proxy = None
    if fields.get("proxy"):
        from src.proxy.bulk_tools import parse_proxy_lines
        parsed, invalid = parse_proxy_lines(fields["proxy"])
        if parsed:
            proxy = parsed[0]
        else:
            problems.append("unparseable proxy value")
    elif fields.get("proxy_host"):
        try:
            port = int(float(fields.get("proxy_port") or 0))
        except (ValueError, TypeError):
            port = 0
        if not 1 <= port <= 65535:
            problems.append("proxy host without a valid port")
        else:
            ptype = (fields.get("proxy_type") or "http").lower()
            if ptype not in ("http", "https", "socks5", "socks4"):
                problems.append("unknown proxy_type %r" % ptype)
            proxy = {"host": fields["proxy_host"], "port": port,
                     "type": ptype if ptype in (
                         "http", "https", "socks5", "socks4") else "http",
                     "username": fields.get("proxy_user") or None,
                     "password": fields.get("proxy_pass") or None}
    tags = [t.strip() for t in re.split(r"[,;|]", fields.get("tags", ""))
            if t.strip()]
    # L6-17: validate tags in the PLAN, before apply registers a
    # proxy / creates a group for a row that cannot create.
    try:
        from src.profiles.manager import ProfileManager as _PM
        _PM._normalize_tags(tags)
    except ValueError as exc:
        problems.append(str(exc))
    urls = [u.strip() for u in re.split(r"[\s;|]+",
                                        fields.get("startup_urls", ""))
            if u.strip()]
    bad_urls = [u for u in urls
                if not u.startswith(("http://", "https://"))]
    if bad_urls:
        problems.append("startup_urls must be http(s) URLs")
        urls = [u for u in urls if u not in bad_urls]
    public_proxy = None
    if proxy:
        public_proxy = {k: proxy.get(k)
                        for k in ("type", "host", "port")
                        if proxy.get(k) is not None}
        public_proxy["has_username"] = bool(proxy.get("username"))
        public_proxy["has_password"] = bool(proxy.get("password"))
    return {
        "row": index, "name": name or None, "os": os_name,
        "engine": engine, "group_name": fields.get("group_name"),
        "tags": tags, "remark": fields.get("remark"),
        "platform_acct": fields.get("platform_acct"),
        "startup_urls": urls, "proxy": public_proxy,
        "has_cookies": bool(fields.get("cookies")),
        "problems": problems,
        "action": "skip" if problems else "create",
    }


def dry_run(data, filename="", existing_names=None):
    """Build an import plan from competitor export bytes/text.

    ``data`` is bytes (xlsx/CSV/TSV/JSON) or str. Returns
    ``{headers, mapping, ignored_columns, dropped_columns, rows,
    summary}`` — no profiles are created and no credential values
    appear anywhere in the plan.
    """
    if isinstance(data, (bytes, bytearray)):
        if filename.lower().endswith(".xlsx") or bytes(data[:2]) == b"PK":
            headers, rows = _rows_from_xlsx(bytes(data))
        else:
            headers, rows = _rows_from_text(
                bytes(data).decode("utf-8-sig", "replace"), filename)
    else:
        headers, rows = _rows_from_text(str(data), filename)
    mapping, ignored, dropped = map_headers(headers)
    existing = set(existing_names or [])
    seen_names = set()
    planned = []
    for i, raw in enumerate(rows, start=1):
        if "__non_dict_row__" in raw:
            planned.append({
                "row": i, "name": None, "os": "windows",
                "engine": "camoufox", "group_name": None, "tags": [],
                "remark": None, "platform_acct": None,
                "startup_urls": [], "proxy": None,
                "has_cookies": False,
                "problems": ["row is not an object"],
                "action": "skip"})
            continue
        if not any(str(v or "").strip() for v in raw.values()):
            continue
        row = _plan_row(i, raw, mapping, existing)
        if row["name"] and row["name"].casefold() in seen_names:
            row["problems"].append("duplicate name in file")
            row["action"] = "skip"
        if row["name"]:
            seen_names.add(row["name"].casefold())
        planned.append(row)
    return {
        "headers": headers, "mapping": mapping,
        "ignored_columns": ignored, "dropped_columns": dropped,
        "rows": planned,
        "summary": {
            "total": len(planned),
            "create": sum(1 for r in planned if r["action"] == "create"),
            "skip": sum(1 for r in planned if r["action"] == "skip"),
            "with_proxy": sum(1 for r in planned if r["proxy"]),
            "with_cookies": sum(1 for r in planned if r["has_cookies"]),
        },
    }


def apply_plan(data, filename="", profile_manager=None,
               proxy_manager=None):
    """Execute a competitor import (the apply half, C18).

    Re-plans from the raw export (so proxy passwords/cookies never
    ride through a serialized plan), creates every ``create`` row,
    registers proxies collision-explicitly (C8), stores cookie
    payloads as pending cookie_json (applied at first launch, C5).
    Returns ``{created, skipped, errors, plan_summary}``.
    """
    from src.profiles.manager import ProfileManager
    from src.proxy.manager import ProxyManager
    pm = profile_manager or ProfileManager()
    pxm = proxy_manager or ProxyManager()
    existing = [p["name"] for p in pm.list(include_deleted=True)]
    plan = dry_run(data, filename=filename, existing_names=existing)
    # Raw rows again for secrets the plan deliberately omits.
    if isinstance(data, (bytes, bytearray)):
        if filename.lower().endswith(".xlsx") or bytes(data[:2]) == b"PK":
            headers, raw_rows = _rows_from_xlsx(bytes(data))
        else:
            headers, raw_rows = _rows_from_text(
                bytes(data).decode("utf-8-sig", "replace"), filename)
    else:
        headers, raw_rows = _rows_from_text(str(data), filename)
    mapping, _ignored, _dropped = map_headers(headers)
    raw_by_row = {}
    idx = 0
    for raw in raw_rows:
        idx += 1
        if any(str(v or "").strip() for v in raw.values()):
            raw_by_row[idx] = raw
    created, skipped, errors = [], [], []
    for row in plan["rows"]:
        if row["action"] != "create":
            skipped.append({"name": row["name"],
                            "problems": row["problems"]})
            continue
        raw = raw_by_row.get(row["row"], {})
        fields = {}
        for header, field in mapping.items():
            value = raw.get(header)
            if value is None:
                continue
            if field == "cookies" and isinstance(value, (dict, list)):
                # L7: str(dict) is Python repr, not cookie JSON.
                fields[field] = json.dumps(value)
            elif str(value).strip() != "":
                fields[field] = str(value).strip()
        proxy = None
        _proxy_created = None
        _group_created = None
        if row["proxy"]:
            proxy = {"host": row["proxy"]["host"],
                     "port": row["proxy"]["port"],
                     "type": row["proxy"].get("type") or "http",
                     "username": fields.get("proxy_user") or None,
                     "password": fields.get("proxy_pass") or None}
            if fields.get("proxy") and not fields.get("proxy_pass"):
                from src.proxy.bulk_tools import parse_proxy_lines
                parsed, _bad = parse_proxy_lines(fields["proxy"])
                if parsed:
                    proxy = parsed[0]
            # Collision-explicit registration (M1): double
            # collision or a registration failure must never attach
            # an unregistered proxy silently.
            from src.proxy.bulk_tools import identity_hash
            base = "import-%s" % row["name"]
            candidate = dict(proxy, name=base)
            registered = None
            reg_error = None
            for attempt in (base, "%s-%s" % (
                    base, (identity_hash(candidate) or "")[:8])):
                try:
                    existing_px = pxm.get(attempt)
                except KeyError:
                    existing_px = None
                if existing_px is not None:
                    if identity_hash(existing_px) == \
                            identity_hash(candidate):
                        registered = existing_px
                        break
                    continue
                try:
                    registered = pxm.add(
                        attempt, proxy["host"], proxy["port"],
                        username=proxy.get("username"),
                        password=proxy.get("password"),
                        ptype=proxy.get("type") or "http")
                    _proxy_created = attempt
                except Exception as exc:
                    reg_error = str(exc)
                break
            if registered is None:
                errors.append({
                    "name": row["name"],
                    "error": "proxy could not be registered without "
                             "colliding with a different existing "
                             "proxy%s; profile not created"
                             % (": " + reg_error if reg_error else "")})
                continue
            proxy = registered
        overrides = {}
        for key in ("remark", "group_name", "platform_acct"):
            if row.get(key):
                overrides[key] = row[key]
        if row.get("startup_urls"):
            overrides["startup_urls"] = row["startup_urls"]
        if fields.get("cookies"):
            overrides["cookie_json"] = fields["cookies"]
        if row.get("group_name"):
            try:
                pm.create_group(row["group_name"])
                _group_created = row["group_name"]
            except ValueError:
                pass
        try:
            pm.create(row["name"], os=row["os"], proxy=proxy,
                      engine=row["engine"],
                      tags=row.get("tags") or None, **overrides)
            created.append(row["name"])
        except Exception as exc:
            # L6-17: roll back THIS row's proxy/group orphans.
            if _proxy_created:
                try:
                    pxm.delete(_proxy_created)
                except Exception:
                    pass
            if _group_created:
                try:
                    if not pm.list_by_group(_group_created):
                        pm.delete_group(_group_created)
                except Exception:
                    pass
            errors.append({"name": row["name"], "error": str(exc)})
    return {"created": created, "skipped": skipped,
            "errors": errors, "plan_summary": plan["summary"]}
