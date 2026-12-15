"""RPAForge ↔ Legacy engine bridge.

Connects RPAForge's WebUI activity model
(https://github.com/chelslava/rpaforge, Apache-2.0)
with our proven python_rpa_ui-based run engine (src/rpa/engine.py).

This lets users build workflows from RPAForge's 17 WebUI activities
in the Activities tab, and execute them through our Camoufox/Patchright
profile pages via the existing battle-tested engine.

Activity → Step mapping:
  RPAForge activity      →  engine step type
  ─────────────────────────────────────────
  Navigate To            →  goto
  Click                  →  click
  Input Text             →  fill
  Get Text               →  get_text
  Wait For Element       →  wait_for
  Screenshot             →  screenshot
  Execute JavaScript     →  evaluate
  Select Option          →  select
  Check Checkbox         →  check
  Upload File            →  upload
  Handle Dialog          →  dialog
  Get Attribute          →  get_attribute
  Scroll To              →  scroll
  Hover                  →  hover
  Press Key              →  press
  Open Browser           →  (handled by profile launch)
  Close Browser          →  (handled by profile stop)
"""

# RPAForge activity name → our engine step type.
ACTIVITY_TO_STEP = {
    "Navigate To": "goto",
    "Click": "click",
    "Input Text": "fill",
    "Get Text": "get_text",
    "Wait For Element": "wait_for",
    "Screenshot": "screenshot",
    "Execute JavaScript": "evaluate",
    "Select Option": "select",
    "Check Checkbox": "check",
    "Upload File": "upload",
    "Handle Dialog": "dialog",
    "Get Attribute": "get_attribute",
    "Scroll To": "scroll",
    "Hover": "hover",
    "Press Key": "press",
}

# RPAForge activity → our step field mapping.
# Each entry: {activity_param: step_field}
ACTIVITY_PARAMS = {
    "Navigate To": {"url": "url"},
    "Click": {"selector": "selector"},
    "Input Text": {"selector": "selector", "text": "value"},
    "Get Text": {"selector": "selector"},
    "Wait For Element": {"selector": "selector", "timeout": "timeout"},
    "Screenshot": {"path": "path"},
    "Execute JavaScript": {"script": "script"},
    "Select Option": {"selector": "selector", "value": "value"},
    "Check Checkbox": {"selector": "selector", "checked": "checked"},
    "Upload File": {"selector": "selector", "file": "file"},
    "Handle Dialog": {"action": "action"},
    "Get Attribute": {"selector": "selector", "attribute": "attribute"},
    "Scroll To": {"selector": "selector"},
    "Hover": {"selector": "selector"},
    "Press Key": {"key": "key"},
}


def activity_to_step(activity_name, params=None):
    """Convert an RPAForge activity + params to an engine step dict.

    Returns None for browser lifecycle activities (handled by profile
    launch/stop, not by the step engine).
    """
    params = params or {}
    if activity_name in ("Open Browser", "Close Browser"):
        return None
    step_type = ACTIVITY_TO_STEP.get(activity_name)
    if not step_type:
        raise ValueError(f"Unknown activity: {activity_name}")
    field_map = ACTIVITY_PARAMS.get(activity_name, {})
    step = {"type": step_type}
    for act_param, step_field in field_map.items():
        if act_param in params:
            step[step_field] = params[act_param]
    # Self-healing / humanize authoring surface (F7/M2): these used to
    # be unreachable from the builder/import path.
    for key in ("fallbacks", "heal_hints", "promote_repairs", "humanize",
                "step_id", "label", "on_error", "max_retries",
                "optional", "allow_empty"):
        if key in params:
            step[key] = params[key]
    _validate_activity_step(step, 1)
    return step


ACTIVITY_STEP_TYPES = frozenset(ACTIVITY_TO_STEP.values())

_SELECTOR_TYPES = frozenset({
    "click", "fill", "get_text", "wait_for", "select", "check",
    "upload", "get_attribute", "scroll", "hover",
})
_STEP_KEYS = frozenset({
    "type", "selector", "value", "url", "timeout", "path", "script",
    "file", "attribute", "key", "action", "checked", "humanize",
    "fallbacks", "heal_hints", "promote_repairs", "step_id", "label",
    "on_error", "max_retries", "submit_fallbacks", "wait_fallbacks",
    "submit_heal_hints", "wait_heal_hints", "optional", "allow_empty",
})


def _validate_activity_step(raw, index):
    """Refuse no-op/default activity steps at save time (F7/M2).

    evaluate-without-script, press-without-key (used to default to
    Enter), screenshot-without-path and fill-without-value (the UI
    dropping empty params turned "clear field" into fill-missing)
    are all rejected; an explicit ``value: ""`` is a real clear.
    """
    stype = raw.get("type")
    unknown = set(raw) - _STEP_KEYS
    if unknown:
        raise ValueError("step %d: unknown keys %s" % (index, sorted(unknown)))
    if stype in _SELECTOR_TYPES and not raw.get("selector"):
        raise ValueError("step %d (%s) needs a selector" % (index, stype))
    if stype == "goto" and not raw.get("url"):
        raise ValueError("step %d (goto) needs a url" % index)
    if stype == "fill" and raw.get("value") is None:
        raise ValueError(
            'step %d (fill) needs a value (use "" to clear a field)' % index)
    if stype == "evaluate" and not str(raw.get("script") or "").strip():
        raise ValueError("step %d (evaluate) needs a script" % index)
    if stype == "press" and not str(raw.get("key") or "").strip():
        raise ValueError("step %d (press) needs a key" % index)
    if stype == "screenshot" and not str(raw.get("path") or "").strip():
        raise ValueError("step %d (screenshot) needs a path" % index)
    if stype == "upload" and not str(raw.get("file") or "").strip():
        raise ValueError("step %d (upload) needs a file" % index)
    if stype == "get_attribute" and not str(raw.get("attribute") or "").strip():
        raise ValueError("step %d (get_attribute) needs an attribute" % index)
    if stype == "select" and raw.get("value") is None:
        raise ValueError("step %d (select) needs a value" % index)
    if stype == "dialog" and raw.get("action", "accept") not in (
            "accept", "dismiss"):
        raise ValueError(
            "step %d (dialog) action must be accept|dismiss" % index)
    if stype == "goto" and raw.get("url"):
        from urllib.parse import urlparse
        _scheme = urlparse(str(raw["url"])).scheme.lower()
        if str(raw["url"]).strip().lower() != "about:blank" \
                and _scheme and _scheme not in ("http", "https"):
            raise ValueError(
                "step %d: goto url scheme %r refused"
                % (index, _scheme))
    for _bk in ("checked", "humanize", "promote_repairs",
                "optional", "allow_empty"):
        if _bk in raw and raw[_bk] is not None:
            _v = raw[_bk]
            if isinstance(_v, str):
                _lv = _v.strip().lower()
                if _lv in ("true", "yes", "1", "on"):
                    raw[_bk] = True
                elif _lv in ("false", "no", "0", "off", ""):
                    raw[_bk] = False
                else:
                    raise ValueError(
                        "step %d: %s must be a boolean" % (index, _bk))
            elif not isinstance(_v, bool):
                raise ValueError(
                    "step %d: %s must be a boolean" % (index, _bk))
    if raw.get("fallbacks") is not None and not isinstance(
            raw["fallbacks"], list):
        raise ValueError("step %d: fallbacks must be a list" % index)
    if raw.get("on_error") not in (None, "fail", "retry", "ask"):
        raise ValueError("step %d: unknown on_error %r"
                         % (index, raw.get("on_error")))


def steps_to_recipe(name, steps, description="", base_url=None):
    """Convert builder/import ``steps`` to a real, runnable Recipe.

    Phase 5 / E12: the workflow builder produced
    ``{name, engine: "rpaforge", steps: [...]}`` which Recipe
    validation always rejected (no ``base_url``, no ``steps`` field)
    — the no-code on-ramp could never save. The engine already
    executes activity steps inside ``flow``; conversion wraps each
    step as a FlowStep (step_id/label/url + the activity fields,
    which FlowStep now declares) and derives ``base_url`` from the
    first goto. Unknown step types and selector-less selector steps
    are refused loudly instead of saving a recipe that fails at run.
    """
    if not isinstance(steps, list) or not steps:
        raise ValueError("workflow needs at least one step")
    flow = []
    derived_base = base_url or ""
    _seen_ids = set()
    for i, raw in enumerate(steps):
        if not isinstance(raw, dict):
            raise ValueError("step %d is not an object" % (i + 1))
        stype = raw.get("type")
        if stype not in ACTIVITY_STEP_TYPES:
            raise ValueError(
                "step %d: unknown activity type %r (supported: %s)"
                % (i + 1, stype, sorted(ACTIVITY_STEP_TYPES)))
        _validate_activity_step(raw, i + 1)
        if stype == "goto" and not derived_base:
            derived_base = raw["url"]
        step = dict(raw)
        step.setdefault("step_id", "step-%d" % (i + 1))
        step.setdefault("label", "%s %s" % (
            stype, raw.get("selector") or raw.get("url") or ""))
        step.setdefault("url", raw.get("url") or "")
        if step["step_id"] in _seen_ids:
            raise ValueError(
                "duplicate step_id %r" % step["step_id"])
        _seen_ids.add(step["step_id"])
        flow.append(step)
    return {
        "name": name,
        "engine": "rpaforge",
        "description": description or (
            "Built from workflow activities (%d steps)" % len(flow)),
        "base_url": derived_base,
        "flow": flow,
    }


def activities_to_recipe(name, activities, description=""):
    """Build a runnable recipe dict from RPAForge activities.

    Each activity: {"name": "Click", "params": {"selector": "#btn"}}.
    Browser lifecycle activities are dropped (profile launch/stop
    handles them). Returns a Recipe-compatible dict (E12).
    """
    steps = []
    for act in activities:
        step = activity_to_step(act["name"], act.get("params", {}))
        if step:
            steps.append(step)
    return steps_to_recipe(name, steps, description=description)


def recipe_uses_rpaforge(recipe):
    """Check if a recipe was built from RPAForge activities."""
    return recipe.get("engine") == "rpaforge"
