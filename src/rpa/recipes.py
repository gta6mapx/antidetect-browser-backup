"""RPA recipe storage.

Recipe schema (``Recipe`` / ``FlowStep`` / ``DelayConfig``) ported from
python_rpa_ui (https://github.com/anandhu1228/python_rpa_ui, Apache-2.0)
``backend/routers/recipe_router.py`` — model fields are verbatim; only the
storage layer changed.

DEVIATION from upstream: recipes were stored as flat JSON files
(``storage/recipes/<8-char-uuid>.json``). Here they live in our existing
SQLite database (same file ``ProfileManager`` uses) in the ``rpa_recipes``
table: ``id TEXT PK, name TEXT, description TEXT, recipe_json TEXT,
created_at TEXT, updated_at TEXT``.
"""

import json
import os
import sqlite3
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


# ──────────────────────────────────────────────────────────────
#  Recipe schema — field-for-field port of upstream's Pydantic models
#  (backend/routers/recipe_router.py). Kept verbatim so recipes stay
#  interchangeable with the upstream format.
# ──────────────────────────────────────────────────────────────

ACTIVITY_TYPES = frozenset({
    "goto", "click", "fill", "get_text", "wait_for", "screenshot",
    "evaluate", "select", "check", "upload", "dialog", "get_attribute",
    "scroll", "hover", "press",
})
ON_ERROR_VALUES = frozenset({"fail", "retry", "ask"})
FIELD_TYPES = frozenset({
    "text", "password", "email", "tel", "number", "textarea", "select",
    "radio", "checkbox", "click", "human_input", "split_fill",
    "file_upload",
})
VALUE_SOURCES = frozenset({"csv_column", "literal", "human_input"})
_SELECTOR_TYPES = frozenset({
    "click", "fill", "get_text", "wait_for", "select", "check",
    "upload", "get_attribute", "scroll", "hover",
})
_MAPPING_KEYS = frozenset({
    "selector", "field_type", "source", "csv_column", "literal_value",
    "value_map", "human_input_question", "split_boxes", "file_source",
    "file_accept", "file_max_mb", "radio_name", "fallbacks",
    "heal_hints", "promote_repairs", "optional", "allow_empty",
    "allow_private_url", "_healed", "discard_answer",
})


class FlowStep(BaseModel):
    # F7/M2: unknown keys are rejected, not silently dropped — a typo'd
    # key used to vanish on save and the recipe ran differently than
    # the author wrote it.
    model_config = ConfigDict(extra="forbid")

    step_id: str
    label: str
    url: str = ""                     # page URL (can be relative)

    # Field mappings: { field_selector -> csv_column | literal_value }
    field_mappings: List[Dict[str, Any]] = []

    # Steps to execute just for the inspector to reach this page
    inspection_steps: Optional[List[Dict[str, Any]]] = None

    # CAPTCHA / Human Handoff
    captcha_image_selector: Optional[str] = None
    captcha_input_selector: Optional[str] = None

    submit_selector: Optional[str] = None
    wait_for_url: Optional[str] = None      # URL substring to wait for after submit
    wait_for_selector: Optional[str] = None
    skip_if_no_data: bool = False           # skip step if all mapped columns are empty
    opens_new_tab: bool = False             # click opens a new browser tab — switch to it

    # Error handling
    error_selector: Optional[str] = None           # CSS selector for an element that signals failure
    error_text_contains: Optional[str] = None       # only match error_selector when its text contains this string
    on_error: Optional[str] = "fail"               # "fail" | "retry" | "ask"
    max_retries: Optional[int] = 2                 # max retry attempts when on_error is retry or ask
    dismiss_dialogs: Optional[bool] = False        # auto-dismiss native alert/confirm/prompt dialogs
    dialog_action: Optional[str] = "accept"        # "accept" | "dismiss" — used when dismiss_dialogs is true

    # Self-healing (improvement #4, src/rpa/self_healing.py): alternative
    # selectors tried, in order, when this step's submit/wait selector (or a
    # field_mapping's selector, via that mapping's own ``fallbacks``) misses.
    # Entries are selector specs: CSS/XPath strings or {role|text|testid: ...}.
    fallbacks: List[Any] = []
    # Target-specific fallbacks (F7/M4): submit and wait are different
    # elements; one shared list forced each target's healing to try the
    # other's selectors. Legacy ``fallbacks`` still applies to both.
    submit_fallbacks: List[Any] = []
    wait_fallbacks: List[Any] = []
    submit_heal_hints: Dict[str, Any] = {}
    wait_heal_hints: Dict[str, Any] = {}
    # Deterministic repair hints: {text_hint, role, name} re-query keys used
    # when primary + fallbacks all miss (sandbox-probed, never mutating).
    heal_hints: Dict[str, Any] = {}
    # False (default): a validated repair needs operator approval via the
    # pending-action handoff before use, and is never written back to the
    # stored recipe. True: use it immediately and promote it into the DB
    # recipe as a new version (old selector demoted to fallbacks).
    promote_repairs: bool = False

    # Activity-step fields (Phase 5 / E12): workflow-builder steps
    # execute inside flow via engine._execute_activity_step. They
    # must be DECLARED here or pydantic silently drops them on save
    # (the builder could never produce a runnable recipe).
    type: Optional[str] = None
    selector: Optional[str] = None
    value: Optional[Any] = None
    timeout: Optional[int] = None
    path: Optional[str] = None
    script: Optional[str] = None
    file: Optional[str] = None
    attribute: Optional[str] = None
    key: Optional[str] = None
    action: Optional[str] = None
    checked: Optional[bool] = None
    humanize: Optional[bool] = None   # activity click/fill via behavior primitives
    optional: Optional[bool] = None
    allow_empty: Optional[bool] = None

    @field_validator("type")
    @classmethod
    def _check_type(cls, v):
        if v is not None and v not in ACTIVITY_TYPES:
            raise ValueError(
                "unknown step type %r (supported: %s, or omit type "
                "for a legacy field-mapping step)"
                % (v, sorted(ACTIVITY_TYPES)))
        return v

    @field_validator("on_error")
    @classmethod
    def _check_on_error(cls, v):
        if v is not None and v not in ON_ERROR_VALUES:
            raise ValueError("on_error must be one of %s, got %r"
                             % (sorted(ON_ERROR_VALUES), v))
        return v

    @field_validator("dialog_action", "action")
    @classmethod
    def _check_dialog_action(cls, v):
        if v is not None and v not in ("accept", "dismiss"):
            raise ValueError("dialog action must be accept|dismiss, got %r" % v)
        return v

    @field_validator("max_retries")
    @classmethod
    def _check_max_retries(cls, v):
        # Bounded: on_error=ask parks a worker up to 5 min per retry.
        if v is not None and not (0 <= v <= 5):
            raise ValueError("max_retries must be 0..5, got %r" % v)
        return v

    @field_validator("timeout")
    @classmethod
    def _check_timeout(cls, v):
        if v is not None and not (100 <= v <= 120000):
            raise ValueError("timeout must be 100..120000 ms, got %r" % v)
        return v

    @model_validator(mode="after")
    def _check_shape(self):
        if self.type is not None:
            if self.type in _SELECTOR_TYPES and not self.selector:
                raise ValueError("%s step needs a selector" % self.type)
            if self.type == "goto":
                if not self.url:
                    raise ValueError("goto step needs a url")
                _check_url_scheme(self.url, "goto url")
            if self.type == "fill" and self.value is None:
                raise ValueError(
                    "fill step needs a value (use \"\" to clear a field)")
            if self.type == "evaluate" and not (self.script or "").strip():
                raise ValueError("evaluate step needs a script")
            if self.type == "press" and not (self.key or "").strip():
                raise ValueError("press step needs a key")
            if self.type == "screenshot" and not (self.path or "").strip():
                raise ValueError("screenshot step needs a path")
            if self.type == "upload" and not (self.file or "").strip():
                raise ValueError("upload step needs a file")
            if self.type == "get_attribute" and not (self.attribute or "").strip():
                raise ValueError("get_attribute step needs an attribute")
            if self.type == "select" and self.value is None:
                raise ValueError("select step needs a value")
            return self
        if self.url:
            _check_url_scheme(self.url, "step url")
        for fm in self.field_mappings:
            _validate_field_mapping(fm)
        return self


def _check_url_scheme(url, what):
    from urllib.parse import urlparse
    u = str(url).strip()
    if u.lower() == "about:blank":
        return
    scheme = urlparse(u).scheme.lower()
    if scheme and scheme not in ("http", "https"):
        raise ValueError(
            "%s scheme must be http/https/about:blank, got %r"
            % (what, url))


def _validate_field_mapping(fm):
    if not isinstance(fm, dict):
        raise ValueError("field_mapping must be an object")
    unknown = set(fm) - _MAPPING_KEYS
    if unknown:
        raise ValueError("field_mapping has unknown keys %s" % sorted(unknown))
    ftype = fm.get("field_type", "text")
    if ftype not in FIELD_TYPES:
        raise ValueError("unknown field_type %r (supported: %s)"
                         % (ftype, sorted(FIELD_TYPES)))
    source = fm.get("source", "csv_column")
    if source not in VALUE_SOURCES:
        raise ValueError("unknown value source %r" % source)
    if ftype != "human_input" and not fm.get("selector") \
            and ftype != "split_fill":
        raise ValueError("%s field_mapping needs a selector" % ftype)
    if source == "csv_column" and ftype not in ("human_input", "checkbox", "click") \
            and not fm.get("csv_column"):
        raise ValueError("csv_column field_mapping needs csv_column")
    if fm.get("file_source") not in (None, "server_path", "local_disk",
                                     "external_url"):
        raise ValueError("unknown file_source %r" % fm.get("file_source"))
    if fm.get("file_accept") not in (None, "image", "pdf", "any"):
        raise ValueError("unknown file_accept %r" % fm.get("file_accept"))
    max_mb = fm.get("file_max_mb")
    if max_mb is not None and not (0 <= float(max_mb) <= 100):
        raise ValueError("file_max_mb must be 0..100, got %r" % max_mb)
    if fm.get("fallbacks") is not None and not isinstance(
            fm["fallbacks"], list):
        raise ValueError("field_mapping fallbacks must be a list")
    if fm.get("heal_hints") is not None and not isinstance(
            fm["heal_hints"], dict):
        raise ValueError("field_mapping heal_hints must be an object")
    for _bk in ("optional", "allow_empty", "promote_repairs",
                "allow_private_url", "discard_answer"):
        if _bk in fm and fm[_bk] is not None and not isinstance(
                fm[_bk], bool):
            # Strings like "false" are coerced by the engine, but at
            # save time require real booleans so stored recipes are
            # unambiguous.
            if not (isinstance(fm[_bk], str) and fm[_bk].strip()
                    .lower() in ("true", "false", "yes", "no")):
                raise ValueError(
                    "field_mapping %s must be a boolean" % _bk)
    if ftype == "human_input" and not fm.get("selector") \
            and not fm.get("discard_answer"):
        raise ValueError(
            "human_input field_mapping needs a selector (or "
            "discard_answer=true)")
    if ftype == "split_fill":
        boxes = fm.get("split_boxes") or []
        if not boxes:
            raise ValueError("split_fill field_mapping needs split_boxes")
        for box in boxes:
            if not isinstance(box, dict) or not box.get("selector"):
                raise ValueError("split_fill box needs a selector")
            try:
                if int(box.get("length", 1)) <= 0:
                    raise ValueError("split_fill box length must be > 0")
            except (TypeError, ValueError):
                raise ValueError(
                    "split_fill box length must be a positive integer")


class DelayConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Bounded (F7/M2): action_timeout_ms=0 means "no timeout" to
    # Playwright — a stuck selector hung the job forever. Negative
    # delays are likewise refused at save time.
    between_records_ms: int = Field(800, ge=0, le=60000)
    between_fields_ms: int = Field(100, ge=0, le=60000)
    between_steps_ms: int = Field(300, ge=0, le=60000)
    char_delay_ms: int = Field(0, ge=0, le=2000)
    page_load_timeout_ms: int = Field(15000, ge=1000, le=120000)
    action_timeout_ms: int = Field(8000, ge=500, le=60000)


def _validate_login_steps(login_steps):
    if login_steps is None:
        return
    if not isinstance(login_steps, list):
        raise ValueError("login_steps must be a list")
    for i, step in enumerate(login_steps):
        if not isinstance(step, dict):
            raise ValueError("login step %d must be an object" % i)
        unknown = set(step) - {"url", "fields", "submit_selector",
                               "wait_for_url"}
        if unknown:
            raise ValueError(
                "login step %d has unknown keys %s"
                % (i, sorted(unknown)))
        if step.get("url"):
            _check_url_scheme(step["url"], "login url")
        fields = step.get("fields") or []
        if not isinstance(fields, list):
            raise ValueError("login step %d fields must be a list" % i)
        for fm in fields:
            _validate_field_mapping(fm)
            if fm.get("source", "csv_column") == "csv_column" \
                    and fm.get("field_type") not in (
                        "human_input", "checkbox", "click"):
                # Login runs with no data row: a csv_column login
                # field can only ever be blank (lane8 H1).
                raise ValueError(
                    "login field %r uses csv_column but login has "
                    "no data row; use a literal value"
                    % fm.get("selector"))
        if not (step.get("url") or fields
                or step.get("submit_selector")
                or step.get("wait_for_url")):
            raise ValueError("login step %d does nothing" % i)


class Recipe(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    engine: Optional[str] = None  # "rpaforge" for builder recipes
    description: Optional[str] = ""
    base_url: str = ""
    flow: List[FlowStep] = []
    delay: DelayConfig = DelayConfig()
    # Login steps (executed once before the flow loop)
    login_steps: Optional[List[Dict[str, Any]]] = None
    # Storage metadata (present on re-validation during update/promote).
    recipe_id: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None

    @field_validator("name")
    @classmethod
    def _check_name(cls, v):
        if not str(v or "").strip():
            raise ValueError("recipe name must not be empty")
        return str(v).strip()

    @model_validator(mode="after")
    def _check_base_url(self):
        if self.base_url:
            _check_url_scheme(self.base_url, "base_url")
        # Duplicate step_ids break repair promotion targeting (M9).
        seen = set()
        for step in self.flow:
            if step.step_id in seen:
                raise ValueError(
                    "duplicate step_id %r" % step.step_id)
            seen.add(step.step_id)
        _validate_login_steps(self.login_steps)
        for step in self.flow:
            if step.type is None and not (
                    step.url or step.field_mappings
                    or step.submit_selector
                    or step.captcha_image_selector
                    or step.wait_for_url or step.wait_for_selector):
                raise ValueError(
                    "legacy step %r does nothing (no url, "
                    "field_mappings, submit, captcha or wait)"
                    % step.step_id)
        # Lane8 M9: base_url-less recipes are valid (builder
        # click-on-current-page flows could never be saved). An
        # empty flow is still refused in _validate.
        return self


# ──────────────────────────────────────────────────────────────
#  SQLite storage — same database file our ProfileManager uses.
# ──────────────────────────────────────────────────────────────

def _default_db_path() -> str:
    """Reuse the profile DB path convention (see src/profiles/manager.py)."""
    from src.profiles.manager import _default_db_path as _profiles_db_path
    return _profiles_db_path()


def _connect(db_path: Optional[str]):
    path = db_path or _default_db_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path, timeout=10)
    conn.execute("PRAGMA busy_timeout = 10000")
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_table(db_path: Optional[str] = None):
    with _connect(db_path) as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS rpa_recipes (
                   id TEXT PRIMARY KEY,
                   name TEXT NOT NULL,
                   description TEXT DEFAULT '',
                   recipe_json TEXT NOT NULL,
                   created_at TEXT NOT NULL,
                   updated_at TEXT
               )"""
        )
        conn.commit()


def _now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _validate(data: Dict[str, Any]) -> Dict[str, Any]:
    """Validate a recipe dict; return the normalized dict.

    Builder/import shape ``{name, engine, steps}`` is converted to a
    real Recipe via the bridge (E12). An empty flow is refused: it
    used to run to "done" doing nothing (E11).
    """
    data = dict(data or {})
    if "steps" in data and "flow" in data:
        raise ValueError(
            "recipe has both 'steps' and 'flow' — ambiguous, send one")
    if "steps" in data:
        from src.rpa.bridge import steps_to_recipe
        data = steps_to_recipe(
            data.get("name") or "untitled", data.get("steps"),
            description=data.get("description") or "",
            base_url=data.get("base_url"))
    recipe = Recipe(**data).model_dump()
    if not recipe.get("flow"):
        # Login-only recipes validated, logged in, then errored
        # "no flow steps" after side effects (lane8 M9).
        raise ValueError(
            "recipe has no flow steps — add at least one flow step "
            "(login_steps alone do not make a runnable recipe)")
    return recipe


# ──────────────────────────────────────────────────────────────
#  CRUD
# ──────────────────────────────────────────────────────────────

def _check_name_free(name, db_path, exclude_id=None):
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT id FROM rpa_recipes WHERE lower(name) = lower(?)",
            (name,)).fetchall()
    for row in rows:
        if row[0] != exclude_id:
            raise ValueError(
                "a recipe named %r already exists (id %s); names must "
                "be unique so resolve-by-name is unambiguous"
                % (name, row[0]))


def create_recipe(data: Dict[str, Any], db_path: Optional[str] = None) -> str:
    """Validate and store a recipe; return its new id (8-char uuid, upstream format)."""
    _ensure_table(db_path)
    recipe = _validate(data)
    _check_name_free(recipe["name"], db_path)
    recipe["created_at"] = _now_iso()
    for _attempt in range(10):
        recipe_id = str(uuid.uuid4())[:8]
        recipe["recipe_id"] = recipe_id
        try:
            with _connect(db_path) as conn:
                conn.execute(
                    "INSERT INTO rpa_recipes (id, name, description,"
                    " recipe_json, created_at) VALUES (?, ?, ?, ?, ?)",
                    (recipe_id, recipe["name"],
                     recipe.get("description", ""),
                     json.dumps(recipe), recipe["created_at"]),
                )
                conn.commit()
            return recipe_id
        except sqlite3.IntegrityError:
            continue  # id collision: retry with a fresh id (F7/M12)
    raise RuntimeError("could not allocate a unique recipe id")


def get_recipe(recipe_id: str, db_path: Optional[str] = None) -> Dict[str, Any]:
    """Return the full recipe dict. Raises KeyError if not found."""
    _ensure_table(db_path)
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT recipe_json FROM rpa_recipes WHERE id = ?", (recipe_id,)
        ).fetchone()
    if row is None:
        raise KeyError(recipe_id)
    return json.loads(row["recipe_json"])


def list_recipes(db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Return recipe metadata (id, name, description, base_url, created_at, step_count)."""
    _ensure_table(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT id, name, description, recipe_json, created_at, updated_at"
            " FROM rpa_recipes ORDER BY created_at"
        ).fetchall()
    out = []
    for row in rows:
        corrupt = None
        try:
            data = json.loads(row["recipe_json"])
        except Exception as exc:
            data = {}
            corrupt = "corrupt recipe_json: %s" % exc
        out.append({
            "id": row["id"],
            "name": row["name"],
            "description": row["description"] or "",
            "base_url": data.get("base_url", ""),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "step_count": len(data.get("flow", [])),
            # E13: self-healing opt-in visible in the list, not
            # buried in recipe JSON.
            "promote_repairs": any(
                step.get("promote_repairs")
                for step in data.get("flow", [])
                if isinstance(step, dict)),
            "error": corrupt,
            "has_fallbacks": any(
                step.get("fallbacks") or step.get("heal_hints")
                for step in data.get("flow", [])
                if isinstance(step, dict)),
        })
    return out


def update_recipe(recipe_id: str, data: Dict[str, Any],
                  db_path: Optional[str] = None) -> Dict[str, Any]:
    """Replace a recipe's content (validates first). Preserves created_at."""
    _ensure_table(db_path)
    existing = get_recipe(recipe_id, db_path)  # raises KeyError if missing
    recipe = _validate(data)
    _check_name_free(recipe["name"], db_path, exclude_id=recipe_id)
    recipe["recipe_id"] = recipe_id
    recipe["created_at"] = existing.get("created_at", _now_iso())
    recipe["updated_at"] = _now_iso()
    with _connect(db_path) as conn:
        conn.execute(
            "UPDATE rpa_recipes SET name = ?, description = ?, recipe_json = ?,"
            " updated_at = ? WHERE id = ?",
            (recipe["name"], recipe.get("description", ""),
             json.dumps(recipe), recipe["updated_at"], recipe_id),
        )
        conn.commit()
    return recipe


def delete_recipe(recipe_id: str, db_path: Optional[str] = None) -> bool:
    """Delete a recipe. Returns True if one was deleted."""
    _ensure_table(db_path)
    with _connect(db_path) as conn:
        cur = conn.execute("DELETE FROM rpa_recipes WHERE id = ?", (recipe_id,))
        conn.commit()
    return cur.rowcount > 0
