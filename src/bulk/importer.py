import src._vendor  # noqa: F401  -- vendored deps shim; must stay first

from src import paths as _paths

"""Bulk CSV import/export of profiles, plus reusable profile templates.

CSV format for :func:`bulk_import`
----------------------------------
Columns:

    name (required), os, proxy_name, client_tag, template

plus any extra columns, which are treated as persona overrides.  Override
values stay strings, except ``hardware_concurrency``, ``device_memory``,
``touch_points`` and ``color_depth``, which are converted to ``int`` when
possible.  Blank cells are treated as "not set".

Precedence on each row: the row's own ``template`` column (its fields
ARE loaded and applied, M7) beats the ``bulk_import()`` template
argument.  For ``client_tag``: row beats template beats the argument.
For ``os``: row beats template beats ``'windows'``.  Explicit CSV
override columns always beat template fields.

Export round-trip (M7, fail-closed): a profile with an embedded
proxy exports its ``proxy_name`` after ensuring that proxy exists in
the proxy store (registering an unnamed embedded proxy under a
stable name; credentials stay encrypted in the store, never in the
CSV).  Re-import therefore restores the proxy — it can never
silently become a direct profile.

Templates are plain JSON files under ``~/.antidetect-browser/templates/``.
"""

import csv
import json
import os
import re

def _template_dir() -> str:
    """Templates dir, honoring ANTIDETECT_HOME (see src.paths)."""
    return _paths.templates_dir(create=True)

# Template names become file names: keep them filesystem-safe.
_TEMPLATE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]+$")

# CSV columns with reserved meaning; everything else is a persona override.
_RESERVED_COLUMNS = ("name", "os", "proxy_name", "client_tag", "template",
                     "proxy", "engine", "tags", "group_name", "remark",
                     "platform_acct", "startup_urls")

#: Persona override columns a CSV may set, with coercion. Anything
#: else is an ERROR row (C17: arbitrary columns used to become
#: persona overrides verbatim — canvas_seed/cookie_json honoured,
#: structured fields corrupted to strings).
_OVERRIDE_TYPES = {
    "timezone": str, "locale": str, "user_agent": str,
    "platform": str, "webgl_vendor": str, "webgl_renderer": str,
    "hardware_concurrency": int, "device_memory": int,
    "touch_points": int, "color_depth": int,
    "timezone_mode": str, "language_mode": str, "webrtc_mode": str,
    "location_mode": str, "screen_mode": str, "fonts_mode": str,
    "webgl_mode": str, "webgpu_mode": str, "ext_mode": str,
}
_BOOL_FIELDS = ("noise_canvas", "noise_webgl", "noise_audio",
                "noise_mediadevice", "noise_clientrects",
                "noise_speech", "random_fingerprint")

# Override fields that should be integers when the CSV gives a number.
_INT_FIELDS = ("hardware_concurrency", "device_memory", "touch_points",
               "color_depth")

# L6-20: export every identity field the import allowlist can
# carry, so a round-trip does not silently regenerate identity.
_EXPORT_COLUMNS = ("name", "os", "engine", "client_tag", "template",
                   "timezone", "locale", "proxy_name", "tags",
                   "group_name", "remark", "platform_acct",
                   "startup_urls", "user_agent", "platform", "screen",
                   "webgl_vendor", "webgl_renderer",
                   "hardware_concurrency", "device_memory",
                   "touch_points", "color_depth",
                   "timezone_mode", "language_mode", "webrtc_mode",
                   "location_mode", "screen_mode", "fonts_mode",
                   "webgl_mode", "webgpu_mode", "ext_mode",
                   "noise_canvas", "noise_webgl", "noise_audio",
                   "noise_mediadevice", "noise_clientrects",
                   "noise_speech", "random_fingerprint")
#: Identity fields a CSV cannot carry (reported on export, L6-20).
_NON_EXPORTED_IDENTITY = ("canvas_seed", "fonts", "geolocation",
                          "viewport", "cookie_json")


def _template_path(name):
    """Return the JSON file path for ``name``, validating the name.

    :raises ValueError: if ``name`` contains anything outside
        ``[A-Za-z0-9_-]``.
    """
    if not isinstance(name, str) or not _TEMPLATE_NAME_RE.match(name):
        raise ValueError(
            "template name must match [A-Za-z0-9_-]+, got %r" % (name,))
    return os.path.join(_template_dir(), name + ".json")


def save_template(name, fields):
    """Save ``fields`` (a dict of persona overrides) as template ``name``.

    Overwrites an existing template with the same name.

    :return: a copy of the saved fields dict.
    :raises ValueError: on an invalid template name.
    """
    path = _template_path(name)
    os.makedirs(_template_dir(), exist_ok=True)
    data = dict(fields)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
    return data


def list_templates():
    """Return the sorted names of all saved templates."""
    tmpl = _template_dir()
    return sorted(
        fname[:-len(".json")]
        for fname in os.listdir(tmpl)
        if fname.endswith(".json")
    )


def get_template(name):
    """Return the fields dict stored for template ``name``.

    :raises ValueError: on an invalid template name.
    :raises KeyError: if no template named ``name`` exists.
    """
    path = _template_path(name)
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        raise KeyError(name)


def _cell(row, column):
    """Return a CSV cell stripped of whitespace; missing/None -> ''."""
    return (row.get(column) or "").strip()


def _coerce_override(key, value):
    """Coerce one override cell to its field type or raise.

    ``screen: 800x600`` becomes the dict shape personas carry;
    bool strings become real bools ("false" was truthy); unknown
    columns raise so preview and import agree it is an error.
    """
    if key == "screen":
        if isinstance(value, dict):
            try:
                w, h = int(value["width"]), int(value["height"])
            except (KeyError, TypeError, ValueError):
                raise ValueError("screen must look like 1920x1080")
            if w <= 0 or h <= 0:
                raise ValueError("screen must look like 1920x1080")
            return {"width": w, "height": h}
        m = re.match(r"^(\d+)\s*x\s*(\d+)$", str(value).strip())
        if not m:
            raise ValueError("screen must look like 1920x1080")
        return {"width": int(m.group(1)), "height": int(m.group(2))}
    if key in _BOOL_FIELDS:
        if isinstance(value, bool):
            return value
        v = str(value).strip().lower()
        if v in ("1", "true", "yes", "on"):
            return True
        if v in ("0", "false", "no", "off"):
            return False
        raise ValueError("%s must be true/false" % key)
    if key not in _OVERRIDE_TYPES:
        raise ValueError(
            "unknown CSV column '%s' (not a persona field)" % key)
    if _OVERRIDE_TYPES[key] is int:
        if isinstance(value, bool):
            raise ValueError("%s must be a number" % key)
        try:
            return int(value)
        except (TypeError, ValueError):
            raise ValueError("%s must be a number" % key)
    if not isinstance(value, str):
        raise ValueError("%s must be a string" % key)
    return value


def _row_to_item(row, template_fields, arg_client_tag, arg_template,
                 proxy_manager):
    """Convert one CSV row into a :meth:`ProfileManager.bulk_create` item.

    :raises ValueError: on an empty name or an unknown ``proxy_name``.
    """
    name = _cell(row, "name")
    if not name:
        raise ValueError("missing required 'name' column value")

    # M7: a per-row template's fields are actually loaded (they
    # used to be recorded/previewed but never applied). Row
    # template beats the function-argument template; an unknown
    # row template is a row error, never silently ignored.
    row_template = _cell(row, "template")
    if row_template:
        try:
            template_fields = dict(get_template(row_template))
        except KeyError:
            raise ValueError(
                "unknown template '%s'" % row_template)

    # Reserved columns: row value (non-blank) beats template field beats
    # function argument / default.
    os_name = (_cell(row, "os")
               or str(template_fields.get("os") or "").strip()
               or "windows")
    client_tag = (_cell(row, "client_tag")
                  or str(template_fields.get("client_tag") or "").strip()
                  or arg_client_tag)
    template_name = (_cell(row, "template") or arg_template)

    proxy = None
    proxy_name = (_cell(row, "proxy_name")
                  or str(template_fields.get("proxy_name") or "").strip())
    proxy_cell = _cell(row, "proxy")
    if proxy_cell and proxy_name:
        raise ValueError("give either proxy or proxy_name, not both")
    if proxy_cell:
        from src.proxy.bulk_tools import parse_proxy_lines
        parsed, _bad = parse_proxy_lines(proxy_cell)
        if not parsed:
            raise ValueError("unparseable proxy value")
        proxy = parsed[0]
    elif proxy_name:
        try:
            proxy = proxy_manager.get(proxy_name)
        except KeyError:
            raise ValueError("unknown proxy_name '%s'" % proxy_name)
    engine = _cell(row, "engine") or str(
        template_fields.get("engine") or "").strip() or "camoufox"
    from src.engines import normalize_engine_name
    engine = normalize_engine_name(engine)  # raises on unknown
    # L6-20: export writes tags/startup_urls as JSON cells so a
    # ';' inside a tag/URL survives; legacy ';'-joined cells
    # still parse the old way.
    def _list_cell(column):
        cell = _cell(row, column)
        if cell.startswith("["):
            try:
                parsed = json.loads(cell)
            except ValueError:
                parsed = None
            if isinstance(parsed, list):
                return [str(v) for v in parsed]
        return None
    _tags_json = _list_cell("tags")
    tags = _tags_json if _tags_json is not None else [
        t.strip() for t in re.split(r"[,;|]", _cell(row, "tags"))
        if t.strip()]
    from src.profiles.manager import ProfileManager as _PM
    _PM._normalize_tags(tags)  # length validation, shared with create

    # Template fields are the base overrides; explicit non-blank CSV columns
    # win over them.  Reserved columns never become overrides.
    overrides = {}
    for k, v in template_fields.items():
        if k in _RESERVED_COLUMNS:
            continue
        # L6-19: allowlist-check template keys regardless of
        # value type — non-string canvas_seed/geolocation/fonts
        # used to pass verbatim though CSV columns are errors.
        overrides[k] = _coerce_override(k, v)
    for column, value in row.items():
        if column in _RESERVED_COLUMNS or column is None:
            continue
        value = (value or "").strip()
        if value:
            overrides[column] = _coerce_override(column, value)

    item = {
        "name": name,
        "os": os_name,
        "proxy": proxy,
        "client_tag": client_tag,
        "template": template_name,
        "engine": engine,
        "tags": tags or None,
        **overrides,
    }
    for key in ("group_name", "remark", "platform_acct"):
        value = _cell(row, key)
        if value:
            item[key] = value
    startup = _cell(row, "startup_urls")
    if startup:
        _urls_json = _list_cell("startup_urls")
        _urls = _urls_json if _urls_json is not None else [
            u.strip() for u in re.split(r"[\s;|]+", startup)]
        item["startup_urls"] = [
            u for u in _urls
            if u.startswith(("http://", "https://"))]
    return item


def _read_csv_rows(csv_path):
    """Rows with normalized headers (case/space) + delimiter sniff.

    ``;``-delimited and ``Name``/`` name `` headers used to import
    as nameless/unknown columns (C17).
    """
    with open(csv_path, newline="", encoding="utf-8-sig") as fh:
        sample = fh.read(8192)
        fh.seek(0)
        first = sample.splitlines()[0] if sample.splitlines() else ""
        delimiter = "\t" if "\t" in first else (
            ";" if first.count(";") > first.count(",") else ",")
        reader = csv.DictReader(fh, delimiter=delimiter)
        rows = []
        for raw in reader:
            row = {}
            for key, value in raw.items():
                if key is None:
                    continue
                row[str(key).strip().lower()] = value
            rows.append(row)
        return rows


def bulk_import_preview(csv_path, client_tag=None, template=None,
                        db_path=None, profile_manager=None,
                        proxy_manager=None):
    """Dry-run a CSV bulk import without creating anything (#17).

    Returns ``{"dry_run": True, "rows": [...], "summary": {...}}``
    where each row is ``{"row": n, "name": ..., "action":
    "create"|"skip_duplicate"|"error", "os": ..., "client_tag": ...,
    "proxy_name": ..., "error": str|None}`` — the exact per-row
    outcome :func:`bulk_import` would produce (duplicate detection
    includes duplicates WITHIN the file, which bulk_create would
    skip on the second occurrence). No profile is created and no
    proxy is written; only reads happen.
    """
    from src.profiles.manager import ProfileManager
    from src.proxy.manager import ProxyManager  # lazy: avoids cycles

    pm = profile_manager or ProfileManager(db_path=db_path)
    px = proxy_manager or ProxyManager()
    template_fields = dict(get_template(template)) if template else {}
    # L6-11: bulk_create SKIPS trashed names (H4) and create
    # errors on case-variants; preview must mirror both, not
    # promise 'create' for every trashed/case-variant row.
    existing = {p.get("name") for p in pm.list(include_deleted=True)}
    existing_folded = {str(n).casefold() for n in existing if n}
    seen_in_file = set()
    seen_folded = set()
    rows = []
    summary = {"create": 0, "skip_duplicate": 0, "error": 0, "total": 0}
    for index, row in enumerate(_read_csv_rows(csv_path), start=1):
        if True:
            summary["total"] += 1
            name = _cell(row, "name")
            try:
                item = _row_to_item(row, template_fields, client_tag,
                                    template, px)
            except ValueError as exc:
                rows.append({"row": index, "name": name,
                             "action": "error", "error": str(exc)})
                summary["error"] += 1
                continue
            proxy = item.get("proxy") or {}
            entry = {
                "row": index,
                "name": item["name"],
                "os": item.get("os"),
                "client_tag": item.get("client_tag"),
                "template": item.get("template"),
                "proxy_name": (proxy.get("name") if proxy else None),
                "engine": item.get("engine"),
                "error": None,
            }
            from src import paths as _paths2
            try:
                _paths2.validate_profile_name(item["name"])
                _name_error = None
            except ValueError as exc:
                _name_error = str(exc)
            if _name_error:
                entry["action"] = "error"
                entry["error"] = _name_error
                summary["error"] += 1
            elif item["name"] in existing \
                    or item["name"] in seen_in_file:
                entry["action"] = "skip_duplicate"
                summary["skip_duplicate"] += 1
            elif item["name"].casefold() in existing_folded \
                    or item["name"].casefold() in seen_folded:
                entry["action"] = "error"
                entry["error"] = (
                    "profile name collides with an existing "
                    "profile differing only by case")
                summary["error"] += 1
            elif item.get("os") not in ("windows", "macos", "linux"):
                entry["action"] = "error"
                entry["error"] = "os must be one of windows/macos/linux"
                summary["error"] += 1
            else:
                entry["action"] = "create"
                summary["create"] += 1
                # Only a row that will actually create blocks a
                # later same-name row (duplicate-after-error, C17).
                seen_in_file.add(item["name"])
                seen_folded.add(item["name"].casefold())
            rows.append(entry)
    return {"dry_run": True, "rows": rows, "summary": summary}


def bulk_import(csv_path, client_tag=None, template=None, db_path=None,
                dry_run=False, profile_manager=None, proxy_manager=None):
    """Import profiles from a CSV file; never raises on row errors.

    :param csv_path: path to the CSV file (see module docstring for format).
    :param client_tag: default ``client_tag`` for rows that leave the column
        blank.
    :param template: name of a saved template whose fields are applied as
        base overrides (explicit CSV columns win); also recorded on each
        profile unless the row names its own template.
    :param db_path: profiles database path; defaults to
        ``~/.antidetect-browser/profiles.db``.
    :return: ``{'created': int, 'skipped': list, 'errors': list}`` where
        ``skipped`` holds duplicate profile names and ``errors`` holds
        ``{'name': ..., 'error': str}`` dicts, one per bad row.  Only file
        level problems (missing/unreadable CSV) raise.
    """
    if dry_run:
        # M7: injected managers must reach the preview — it used
        # to preview against the real DB instead.
        return bulk_import_preview(
            csv_path, client_tag=client_tag, template=template,
            db_path=db_path, profile_manager=profile_manager,
            proxy_manager=proxy_manager)
    from src.profiles.manager import ProfileManager
    from src.proxy.manager import ProxyManager  # lazy: avoids import cycles

    profile_manager = profile_manager or ProfileManager(db_path=db_path)
    proxy_manager = proxy_manager or ProxyManager()
    template_fields = dict(get_template(template)) if template else {}

    result = {"created": 0, "skipped": [], "errors": []}
    items = []
    for row in _read_csv_rows(csv_path):
        try:
            items.append(_row_to_item(row, template_fields, client_tag,
                                      template, proxy_manager))
        except ValueError as exc:
            result["errors"].append(
                {"name": _cell(row, "name"), "error": str(exc)})

    # L6-17: groups are created only for rows that actually
    # create — pre-creating for every row orphaned groups for
    # duplicates/errors.
    for item in items:
        group_name = item.pop("group_name", None)
        outcome = profile_manager.bulk_create([item])
        result["created"] += outcome["created"]
        result["skipped"].extend(outcome["skipped"])
        result["errors"].extend(outcome["errors"])
        if group_name and outcome["created"]:
            try:
                profile_manager.create_group(group_name)
            except ValueError:
                pass  # exists (maybe case-variant; assign resolves)
            try:
                profile_manager.assign_group(item["name"], group_name)
            except Exception as exc:
                result["errors"].append({
                    "name": item["name"],
                    "error": "profile created but group assignment "
                             "failed: %s" % exc})
    return result


def bulk_export(csv_path, client_tag=None, db_path=None,
                profile_manager=None, proxy_manager=None):
    """Export profiles to a CSV file.

    :param csv_path: destination path (parent directories are created).
    :param client_tag: when given, only profiles with this tag are
        exported; otherwise all profiles are exported.
    :param db_path: profiles database path; defaults to
        ``~/.antidetect-browser/profiles.db``.
    :param profile_manager/proxy_manager: injectable stores (tests).
    :return: number of rows written (excluding the header).

    Fail-closed round-trip (M7): every embedded proxy is ensured in
    the proxy store and exported by its stored ``proxy_name`` —
    credentials never enter the CSV, and re-import restores the
    proxy instead of silently creating a direct profile. A proxy
    that cannot be registered (invalid/unreadable credentials)
    fails the export loudly rather than exporting a blank.
    """
    from src.profiles.manager import ProfileManager
    from src.proxy.manager import ProxyManager

    profile_manager = profile_manager or ProfileManager(db_path=db_path)
    proxy_manager = proxy_manager or ProxyManager()
    if client_tag is not None:
        profiles = profile_manager.list_by_tag(client_tag)
    else:
        profiles = profile_manager.list()

    # Resolve every proxy BEFORE writing anything: a failure must
    # not leave a half-written CSV that re-imports as direct.
    from src.proxy.bulk_tools import BulkProxyTools, _validate_target
    registrar = BulkProxyTools(proxy_manager, profile_manager)
    export_names = {}
    for persona in profiles:
        proxy = persona.get("proxy") or {}
        if not proxy or not proxy.get("host"):
            export_names[persona.get("name")] = ""
            continue
        invalid = _validate_target(proxy)
        if invalid:
            raise ValueError(
                "profile '%s' has an unexportable proxy (%s); "
                "export refused rather than writing a blank "
                "proxy_name that would re-import as direct"
                % (persona.get("name"), invalid))
        stored = registrar._register_target(dict(proxy))
        export_names[persona.get("name")] = stored["name"]

    parent = os.path.dirname(os.path.abspath(csv_path))
    os.makedirs(parent, exist_ok=True)
    non_exported = {}
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=_EXPORT_COLUMNS)
        writer.writeheader()
        for persona in profiles:
            values = dict(persona)
            values["proxy_name"] = export_names.get(
                persona.get("name"), "")
            # L6-20: JSON cells — ';' inside a tag/URL survives.
            values["tags"] = json.dumps(persona.get("tags") or [])
            values["startup_urls"] = json.dumps(
                persona.get("startup_urls") or [])
            screen = persona.get("screen")
            if isinstance(screen, dict) and screen.get("width"):
                values["screen"] = "%sx%s" % (
                    screen["width"], screen.get("height"))
            else:
                values["screen"] = ""
            for field in _BOOL_FIELDS:
                if isinstance(persona.get(field), bool):
                    values[field] = "true" if persona[field] else "false"
            missing = [f for f in _NON_EXPORTED_IDENTITY
                       if persona.get(f) not in (None, "", [], {})]
            if missing:
                non_exported[persona.get("name")] = missing
            writer.writerow({
                column: (values.get(column)
                         if values.get(column) is not None else "")
                for column in _EXPORT_COLUMNS
            })
    result = _ExportResult(len(profiles))
    result.report = {
        "rows": len(profiles),
        "non_exported_identity_fields": non_exported,
        "note": "canvas_seed/fonts/geolocation/viewport/"
                "cookie_json are not carried by CSV; re-import "
                "regenerates them",
    }
    return result


class _ExportResult(int):
    """Row count (historic return) carrying an export ``report``."""
    report = None
