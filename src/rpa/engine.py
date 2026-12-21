"""
RPA run engine.

Adapted from python_rpa_ui (https://github.com/anandhu1228/python_rpa_ui,
Apache-2.0; vendored commit d00f179) ``backend/workers/playwright_worker.py``.
See ``vendor/rpa-studio/ATTRIBUTION.md`` and the verbatim copy at
``vendor/rpa-studio/playwright_worker.py``.

DEVIATIONS from upstream (all documented inline):
 1. ``run_job(..., page=None, log_cb=None)`` — when a Playwright ``page`` is
    injected (our Camoufox profile page), browser launch and teardown are
    skipped and no video is recorded. When ``page`` is None, falls back to
    upstream behavior (stock headless Chromium + video recording).
 2. Job state lives in a small in-process, thread-safe registry in this
    module (pending actions with <=5min operator handoff, stop requests,
    per-job logs/summaries/statuses/outputs) AND write-through persists
    to SQLite via ``src/rpa/job_store.py`` when a store is registered
    (status/summary/pending/progress survive a restart; logs do not).
 3. ``data_path`` may be None: the flow then runs once with an empty row
    (upstream required a CSV/XLSX file).
 4. Storage dirs moved from the repo-local ``storage/`` to
    ``~/.antidetect-browser/rpa/``.
 5. The ``local_disk`` file_source caveat about Docker temp mounts is
    rewritten: paths are resolved against this machine's filesystem.

Step/field failures are honest (F7): a failed field, unknown step type,
unknown ``on_error``, failed select/file_upload/captcha handoff or login
step fails the step/row instead of reporting success. Pending-action
payloads carry everything the dashboard needs to render the handoff
(question, options, error_text, captcha image_b64 in-memory only).
"""
import csv
import json
import os
import threading
import time
import random
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional


# ──────────────────────────────────────────────────────────────
#  DEVIATION from upstream: in-process job registry.
#  Replaces upstream's backend/workers/job_store.py (in-memory + disk
#  log files) with a small thread-safe registry. Same public protocol:
#  pending human actions with a <=5-minute operator handoff, stop
#  requests, per-job logs / summaries / statuses. Nothing is written to
#  disk here — the RPAManager/GUI layers handle any persistence.
# ──────────────────────────────────────────────────────────────

PENDING_ACTION_TIMEOUT_S = 300  # 5 minutes, same as upstream's polling loop

_lock = threading.Lock()

# ──────────────────────────────────────────────────────────────
#  Lane8 honesty helpers: strict booleans, URL schemes, error classes
# ──────────────────────────────────────────────────────────────

def _as_bool(value, default=False, name="value"):
    """Coerce a config boolean strictly (lane8 M7).

    Direct/engine/CLI dicts bypass pydantic, so ``"false"`` used to be
    truthy: ``checked:"false"`` checked the box and
    ``promote_repairs:"false"`` auto-promoted repairs.
    """
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        v = value.strip().lower()
        if v in ("true", "yes", "1", "on"):
            return True
        if v in ("false", "no", "0", "off", ""):
            return False
    raise ValueError("%s must be a boolean, got %r" % (name, value))


def _is_optional(cfg) -> bool:
    return _as_bool(cfg.get("optional"), False, "optional") or \
        _as_bool(cfg.get("allow_empty"), False, "allow_empty")


def _validate_goto_url(url, what="goto"):
    """Scheme-allowlist navigation (lane8 M7): http/https/about:blank
    or a relative path. file:/javascript:/data:/about:config refused."""
    import urllib.parse
    u = str(url or "").strip()
    if not u:
        raise ValueError("%s needs a url" % what)
    if u.lower() == "about:blank":
        return u
    scheme = urllib.parse.urlparse(u).scheme.lower()
    if scheme and scheme not in ("http", "https"):
        raise ValueError(
            "%s url scheme %r refused (http/https/about:blank only): %r"
            % (what, scheme, u))
    return u


_UNKNOWN_OUTCOME_MARKERS = (
    "execution context was destroyed", "target closed",
    "frame was detached", "page closed", "browser has been closed",
    "waiting for navigation", "navigation timeout",
    "net::err_aborted",  # download/navigation raced the click
)
_NOT_FOUND_MARKERS = (
    "waiting for locator", "waiting for selector", "no element",
    "not found", "not visible", "element is not visible",
    "strict mode violation", "timeout", "timed out", "missing",
    "no such element", "unable to find", "could not find",
    "element not found", "not attached",
)


def _error_class(exc) -> str:
    """Classify an action error for heal-retry safety (lane8 M10).

    "unknown_outcome": the action may have dispatched (submit clicked,
    then navigation/context died) — retrying can double-submit.
    "not_found": element missing/hidden — safe to heal-retry.
    "other": neither (validation, truncation, ...) — no heal retry.
    """
    msg = str(exc).lower()
    if any(m in msg for m in _UNKNOWN_OUTCOME_MARKERS):
        return "unknown_outcome"
    if any(m in msg for m in _NOT_FOUND_MARKERS):
        return "not_found"
    return "other"


def _verify_value(el, expected, what):
    """Read back a filled value; mismatch (maxlength truncation,
    readonly swallow) is a failure (lane8 H5). Unknown readback
    (fake locators without input_value) does not block."""
    try:
        actual = el.input_value(timeout=2000)
    except Exception:
        return
    if actual is not None and str(actual) != str(expected):
        raise FieldError(
            "%s value readback mismatch: expected %r, field holds %r "
            "(truncated or swallowed)" % (what, expected, actual))





def _heal_selector(page, primary, fallbacks, heal_hints, job_id,
                   promote_repairs=False, step_id="", target="field",
                   timeout_s=PENDING_ACTION_TIMEOUT_S):
    """Self-healing lookup (improvement #4), inside the lookup path —
    before the step's on_error policy ever decides the row's fate
    (placement pattern: Healenium, Apache-2.0; own implementation in
    src/rpa/self_healing.py).

    Author-declared fallbacks are used immediately. A *repair* candidate
    (derived, not declared) needs operator approval through the existing
    pending-action handoff unless ``promote_repairs`` is True — the
    default is False, so nothing is silently rewritten: approval lets
    this run use the repaired selector; promotion into the stored DB
    recipe happens only when promote_repairs=True (patch recorded for
    the manager). Returns the selector to use, or None.
    """
    if not primary or not (fallbacks or heal_hints):
        return None
    try:
        from src.rpa.self_healing import resolve_selector
        selector, patch, attempts = resolve_selector(
            page, primary, fallbacks, heal_hints)
    except Exception:
        return None
    if selector is None or selector == primary:
        return None
    if patch is None:
        if job_id:
            log(job_id, f"    🩹 healed via fallback: {primary!r} -> {selector!r}")
            ulog(job_id, "healed_fallback", step_id=step_id,
                 old_selector=primary, new_selector=selector)
        return selector
    # Repair candidate: approval gate.
    patch_dict = {
        "step_id": step_id, "target": target,
        "old_selector": primary, "new_selector": selector,
        "strategy": patch.strategy, "reason": patch.reason,
    }
    if _as_bool(promote_repairs, False, "promote_repairs"):
        _record_repair_patch(job_id, patch_dict)
        if job_id:
            # Promotion into the stored recipe happens after the run
            # (manager); do not claim it already happened (F7/H3).
            log(job_id, f"    🩹 repair recorded for promotion "
                        f"({patch.strategy}): {primary!r} -> {selector!r}")
            ulog(job_id, "repair_recorded", **patch_dict)
        return selector
    if not job_id:
        return None  # no operator channel: never use an unapproved repair
    log(job_id, f"    🩹 repair proposed ({patch.strategy}): "
                f"{primary!r} -> {selector!r} — awaiting operator approval")
    ulog(job_id, "repair_approval", **patch_dict,
         options=["approve", "reject"])
    set_pending_action(job_id, {
        "type": "repair_approval", **patch_dict,
        "question": ("Approve repaired selector %r (was %r)?"
                     % (selector, primary)),
        "input_type": "choice",
        "options": ["approve", "reject"]})
    resp = _wait_for_answer(job_id, timeout_s)
    clear_action(job_id)
    if resp is not None and resp.strip().lower() in (
            "approve", "approved", "yes", "y"):
        log(job_id, "    🩹 operator approved repair for this run "
                    "(recipe unchanged; promote_repairs=False)")
        return selector
    log(job_id, "    🩹 repair rejected / approval timed out")
    return None


ACTIVITY_TYPES = frozenset({
    "goto", "click", "fill", "get_text", "wait_for", "screenshot",
    "evaluate", "select", "check", "upload", "dialog", "get_attribute",
    "scroll", "hover", "press",
})


def _execute_activity_step(page, step: Dict, job_id: str):
    """Execute an RPAForge-style activity step.

    Simple format: {"type": "click", "selector": "#btn", ...}.
    See src/rpa/bridge.py for the activity → step mapping.
    Returns (success: bool, active_page). Unknown types and no-op
    shapes (evaluate without script, press without key, fill without
    value...) fail honestly instead of succeeding by default (F7/H2/M2).
    ``get_text``/``get_attribute``/``screenshot`` results are recorded
    as job outputs (retrievable in the summary), not only log lines.
    """
    stype = step.get("type")
    sel = step.get("selector", "")
    if stype not in ACTIVITY_TYPES:
        log(job_id, f"    ✗ unknown activity type {stype!r}")
        return False, page
    try:
        if stype == "goto":
            _validate_goto_url(step.get("url"), "goto step")
            resp = page.goto(step["url"])
            status = getattr(resp, "status", None)
            if isinstance(status, int) and status >= 400:
                raise RuntimeError("goto %s returned HTTP %s"
                                   % (step["url"], status))
            page.wait_for_load_state("networkidle", timeout=15000)
        elif stype == "click":
            if _as_bool(step.get("humanize"), False, "humanize"):
                from src.behavior.human import ghost_click
                if not ghost_click(page, sel):
                    raise RuntimeError("humanized click failed for %r" % sel)
            else:
                page.locator(sel).first.click(timeout=8000)
        elif stype == "fill":
            if step.get("value") is None:
                raise ValueError('fill step needs a value ("" clears)')
            if _as_bool(step.get("humanize"), False, "humanize") \
                    and step.get("value"):
                from src.behavior.human import human_type
                page.locator(sel).first.fill("", timeout=8000)
                if not human_type(page, sel, str(step["value"])):
                    raise RuntimeError("humanized fill failed for %r" % sel)
            else:
                page.locator(sel).first.fill(step.get("value", ""),
                                             timeout=8000)
            _verify_value(page.locator(sel).first, step.get("value", ""),
                          "fill %r" % sel)
        elif stype == "get_text":
            loc = page.locator(sel).first
            try:
                tag = loc.evaluate(
                    "el => (el.tagName || '').toLowerCase()")
            except Exception:
                tag = None
            if tag in ("input", "textarea", "select"):
                txt = loc.input_value(timeout=8000)
            else:
                txt = loc.inner_text(timeout=8000)
            _record_output(job_id, step, "get_text", txt)
            if not str(txt or "").strip() and not _is_optional(step):
                raise ValueError(
                    "get_text %r returned empty text (set optional/"
                    "allow_empty if empty is expected)" % sel)
            log(job_id, f"    → Got text ({len(txt or '')} chars)")
        elif stype == "wait_for":
            _t = int(step.get("timeout", 8000))
            if not (100 <= _t <= 120000):
                raise ValueError("wait_for timeout must be "
                                 "100..120000 ms, got %r" % _t)
            page.locator(sel).first.wait_for(
                state="visible", timeout=_t)
        elif stype == "screenshot":
            if not str(step.get("path") or "").strip():
                raise ValueError("screenshot step needs a path")
            # Confined to the RPA data dir (basename only), job-scoped
            # and unique so repeats never silently overwrite (F7/L3).
            import os as _os
            import time as _time
            from src import paths as _paths
            _dir = _os.path.join(_paths.rpa_dir(create=True),
                                 "screenshots")
            _os.makedirs(_dir, exist_ok=True)
            _base = _os.path.basename(str(step["path"])) or "rpa_shot.png"
            _stem, _ext = _os.path.splitext(_base)
            import re as _re2
            _safe_job = _re2.sub(r"[^A-Za-z0-9_-]+", "_",
                                 str(job_id or "job")) or "job"
            _name = "%s_%s_%d%s" % (_safe_job, _stem,
                                    _time.time_ns(), _ext or ".png")
            _path = _os.path.join(_dir, _name)
            page.screenshot(path=_path)
            _record_output(job_id, step, "screenshot", _path)
            log(job_id, f"    → Screenshot: {_path}")
        elif stype == "evaluate":
            if not str(step.get("script") or "").strip():
                raise ValueError("evaluate step needs a script")
            _result = page.evaluate(step["script"])
            try:
                json.dumps(_result)
                _recorded = _result
            except (TypeError, ValueError):
                _recorded = repr(_result)[:500]
            _record_output(job_id, step, "evaluate", _recorded)
        elif stype == "select":
            if step.get("value") is None:
                raise ValueError("select step needs a value")
            try:
                _chosen = page.locator(sel).first.select_option(
                    value=step["value"], timeout=8000)
            except Exception:
                _chosen = page.locator(sel).first.select_option(
                    label=step["value"], timeout=8000)
            if _chosen is not None and len(_chosen) == 0:
                raise ValueError("select %r chose nothing" % sel)
        elif stype == "check":
            loc = page.locator(sel).first
            if _as_bool(step.get("checked"), True, "checked"):
                loc.check(timeout=8000)
            else:
                loc.uncheck(timeout=8000)
        elif stype == "upload":
            if not str(step.get("file") or "").strip():
                raise ValueError("upload step needs a file")
            if not Path(str(step["file"])).exists():
                raise ValueError("upload file not found: %s" % step["file"])
            page.locator(sel).first.set_input_files(step["file"],
                                                    timeout=8000)
        elif stype == "dialog":
            _action = step.get("action", "accept")
            if _action not in ("accept", "dismiss"):
                raise ValueError("dialog action must be accept|dismiss")
            # One-shot handler for the NEXT dialog, with expiry so it
            # cannot fire on an unrelated dialog much later (F7/M7).
            _timer = [None]
            def _handle(dialog, _a=_action):
                if _timer[0] is not None:
                    _timer[0].cancel()
                try:
                    dialog.accept() if _a == "accept" else dialog.dismiss()
                    _record_output(job_id, step, "dialog_handled", _a)
                except Exception:
                    pass
            page.once("dialog", _handle)
            _expiry = float(step.get("timeout", 30000)) / 1000.0
            def _expire():
                try:
                    page.remove_listener("dialog", _handle)
                except Exception:
                    pass
            _timer[0] = threading.Timer(max(1.0, _expiry), _expire)
            _timer[0].daemon = True
            _timer[0].start()
            # Honest reporting (lane8 M7): the step ARMS a handler;
            # no dialog has been handled yet.
            _record_output(job_id, step, "dialog_handler_armed",
                           _action)
            log(job_id, f"    → Dialog handler armed: next dialog "
                        f"will be {_action} (expires in "
                        f"{_expiry:.0f}s; not yet handled)")
        elif stype == "get_attribute":
            if not str(step.get("attribute") or "").strip():
                raise ValueError("get_attribute step needs an attribute")
            val = page.locator(sel).first.get_attribute(
                step["attribute"], timeout=8000)
            _record_output(job_id, step, "get_attribute", val)
            if val is None and not _is_optional(step):
                raise ValueError(
                    "attribute %r missing on %r (set optional/"
                    "allow_empty if absence is expected)"
                    % (step["attribute"], sel))
            log(job_id, f"    → Attribute {step['attribute']!r} recorded")
        elif stype == "scroll":
            page.locator(sel).first.scroll_into_view_if_needed(timeout=8000)
        elif stype == "hover":
            page.locator(sel).first.hover(timeout=8000)
        elif stype == "press":
            if not str(step.get("key") or "").strip():
                raise ValueError("press step needs a key")
            page.keyboard.press(step["key"])
        log(job_id, f"    ✓ [{stype}] {sel or step.get('url', '')}")
        return True, page
    except Exception as e:
        # Lane8 M10: heal-retry only when the element was not found.
        # A post-dispatch failure (navigation/context died after the
        # click) has unknown outcome — retrying can double-submit.
        if sel and not step.get("_healed") and \
                _error_class(e) == "not_found" and (
                step.get("fallbacks") or step.get("heal_hints")):
            healed = _heal_selector(
                page, sel, step.get("fallbacks"), step.get("heal_hints"),
                job_id,
                promote_repairs=_as_bool(
                    step.get("promote_repairs"), False,
                    "promote_repairs"),
                step_id=step.get("step_id") or step.get("id") or "",
                target="activity")
            if healed:
                retry = dict(step, selector=healed, _healed=True)
                return _execute_activity_step(page, retry, job_id)
        log(job_id, f"    ✗ [{stype}] failed: {e}")
        return False, page


_logs: Dict[str, List[str]] = {}
_status: Dict[str, str] = {}
_summaries: Dict[str, Dict] = {}
_pending: Dict[str, Dict[str, Any]] = {}  # job_id -> {"action": dict, "answer": ...}
_stop_flags: set = set()
_log_callbacks: Dict[str, Callable[[str], None]] = {}
# Improvement #12: optional write-through JobStore per job (see job_store.py).
_job_stores: Dict[str, Any] = {}
# Improvement #4: repair patches recorded for promotion (promote_repairs=True).
_repair_patches: Dict[str, List[Dict]] = {}
# get_text/get_attribute/screenshot results per job (summary outputs).
_outputs: Dict[str, List[Dict]] = {}
_store_warned: set = set()

# Bounded in-process state (F7/M6): logs per job and retained finished
# jobs are capped; live jobs are never evicted.
MAX_LOG_LINES = 2000
MAX_RETAINED_JOBS = 100
_TERMINAL = ("done", "error", "stopped", "interrupted")

#: Poll interval while waiting for an operator handoff answer.
PENDING_POLL_S = 1.0


def register_job_store(job_id: str, store) -> None:
    """Attach a JobStore so status/summary/pending/progress persist."""
    if store is not None:
        with _lock:
            _job_stores[job_id] = store


def _store_for(job_id):
    with _lock:
        return _job_stores.get(job_id)


def get_repair_patches(job_id: str) -> List[Dict]:
    """Repair patches recorded during a job (for DB promotion)."""
    with _lock:
        return list(_repair_patches.get(job_id, []))


def _record_repair_patch(job_id, patch: Dict):
    if job_id:
        with _lock:
            _repair_patches.setdefault(job_id, []).append(dict(patch))


def _rpa_home() -> Path:
    """Our data dir, honoring ANTIDETECT_HOME (see src.paths).

    DEVIATION: upstream used the repo-local ``storage/``.
    """
    from src import paths as _paths
    home = Path(_paths.rpa_dir(create=True))
    return home


def append_log(job_id: str, msg: str):
    """Store a log line for a job and fan it out to any live callback."""
    with _lock:
        lines = _logs.setdefault(job_id, [])
        lines.append(msg)
        if len(lines) > MAX_LOG_LINES:
            del lines[:len(lines) - MAX_LOG_LINES]
        cb = _log_callbacks.get(job_id)
    store = _store_for(job_id)
    if store is not None:
        try:
            store.append_log(job_id, msg)
        except Exception:
            pass
    if cb is not None:
        try:
            cb(msg)
        except Exception:
            pass


def get_logs(job_id: str) -> List[str]:
    """Return all stored log lines for a job (oldest first)."""
    with _lock:
        return list(_logs.get(job_id, []))


def _store_write(job_id, fn, what):
    """Write through to the JobStore; surface failures once per job.

    F7/M11: store failures used to be swallowed, so persistence could
    silently stop while the job looked healthy.
    """
    store = _store_for(job_id)
    if store is None:
        return
    try:
        fn(store)
    except Exception as exc:
        with _lock:
            first = job_id not in _store_warned
            _store_warned.add(job_id)
        if first:
            append_log(job_id, "⚠ job persistence failed (%s): %s — "
                               "status may not survive a restart"
                       % (what, exc))


def _prune_finished(protect=None):
    """Evict oldest finished jobs beyond MAX_RETAINED_JOBS (F7/M6).

    ``protect`` is the job that just became terminal: lane8 L7, it
    could be evicted immediately (oldest insertion) and its summary
    lost before the manager ever read it.
    """
    with _lock:
        finished = [j for j, st in _status.items()
                    if st in _TERMINAL and j != protect]
        excess = len(_status) - MAX_RETAINED_JOBS
        for job_id in finished[:max(0, excess)]:
            _logs.pop(job_id, None)
            _status.pop(job_id, None)
            _summaries.pop(job_id, None)
            _pending.pop(job_id, None)
            _stop_flags.discard(job_id)
            _log_callbacks.pop(job_id, None)
            _job_stores.pop(job_id, None)
            _repair_patches.pop(job_id, None)
            _outputs.pop(job_id, None)
            _store_warned.discard(job_id)


def set_status(job_id: str, status: str):
    with _lock:
        _status[job_id] = status
    _store_write(job_id, lambda st: st.set_status(job_id, status),
                 "set_status")
    if status in _TERMINAL:
        _prune_finished(protect=job_id)


def get_status(job_id: str) -> str:
    with _lock:
        return _status.get(job_id, "unknown")


def set_summary(job_id: str, summary: Dict):
    with _lock:
        _summaries[job_id] = summary
    _store_write(job_id, lambda st: st.set_summary(job_id, summary),
                 "set_summary")


def get_summary(job_id: str) -> Dict:
    with _lock:
        return dict(_summaries.get(job_id, {}))


def request_stop(job_id: str):
    """Ask a running job to stop after the current row (checked per row)."""
    with _lock:
        _stop_flags.add(job_id)


def is_stop_requested(job_id: str) -> bool:
    with _lock:
        return job_id in _stop_flags


def set_pending_action(job_id: str, action: Dict):
    """Register a human-handoff question; the worker polls for an answer."""
    with _lock:
        _pending[job_id] = {"action": dict(action), "answer": None}
    _store_write(
        job_id,
        lambda st: st.set_pending_action(job_id, dict(action)),
        "set_pending_action")


def get_pending_action(job_id: str) -> Optional[Dict]:
    """Return the current pending action dict (or None). For GUI/CLI polling."""
    with _lock:
        entry = _pending.get(job_id)
        return dict(entry["action"]) if entry else None


def get_action_response(job_id: str):
    with _lock:
        entry = _pending.get(job_id)
        answer = entry.get("answer") if entry else None
    if answer is not None:
        return answer
    # Lane8 L6: cross-process answer (CLI `rpa answer` in another
    # process writes pending_answer to the store).
    store = _store_for(job_id)
    if store is not None:
        try:
            return store.get_pending_answer(job_id)
        except Exception:
            return None
    return None


def answer_action(job_id: str, answer: str) -> bool:
    """Operator answers a pending human-handoff question.

    Returns False when no action is pending for the job.
    """
    with _lock:
        entry = _pending.get(job_id)
        if entry is not None:
            entry["answer"] = answer
    store = _store_for(job_id)
    if store is not None:
        try:
            store.set_pending_answer(job_id, answer)
        except Exception:
            pass
    return entry is not None or store is not None


def clear_action(job_id: str):
    with _lock:
        _pending.pop(job_id, None)
    _store_write(job_id,
                 lambda st: st.set_pending_action(job_id, None),
                 "clear_pending_action")


def _wait_for_answer(job_id: str, timeout_s: float):
    """Poll for an operator answer; None on timeout or stop request.

    An empty-string answer IS an answer (F7/M4: ``if resp:`` polling
    made blank answers unanswerable). Stop is honoured during the
    wait instead of after up to 5 minutes (F7/M3).
    """
    waited = 0.0
    while waited < timeout_s:
        resp = get_action_response(job_id)
        if resp is not None:
            return resp
        if is_stop_requested(job_id):
            return None
        time.sleep(PENDING_POLL_S)
        waited += PENDING_POLL_S
    return get_action_response(job_id)


def _record_output(job_id, step, kind, value):
    if not job_id:
        return
    with _lock:
        _outputs.setdefault(job_id, []).append({
            "step_id": step.get("step_id") or step.get("id") or "",
            "type": kind,
            "selector": step.get("selector", ""),
            "value": value,
        })


def get_outputs(job_id: str) -> List[Dict]:
    with _lock:
        return list(_outputs.get(job_id, []))


def reset_job_state(job_id: str, preserve_stop: bool = False):
    """Clear any stale registry state for a job id before a fresh run.

    ``preserve_stop`` (lane8 M5): run_job passes True so a stop
    requested while the profile was still launching — before engine
    entry — is honoured instead of silently discarded.
    """
    with _lock:
        _logs.pop(job_id, None)
        _status.pop(job_id, None)
        _summaries.pop(job_id, None)
        _pending.pop(job_id, None)
        if not preserve_stop:
            _stop_flags.discard(job_id)
        _repair_patches.pop(job_id, None)
        _outputs.pop(job_id, None)
        _log_callbacks.pop(job_id, None)
        _job_stores.pop(job_id, None)
        _store_warned.discard(job_id)

# DEVIATION from upstream: temp uploads live under our rpa home dir,
# not the repo-local storage/ (no Docker bind-mount here).
TEMP_ATTACHMENTS_DIR = _rpa_home() / "temp_attachments"
# Lane8 L7: no mkdir at import time; created on first use
# (_safe_temp_dest). Importing the engine must not touch the disk
# beyond paths resolution.

try:
    import openpyxl
    HAS_OPENPYXL = True
except ImportError:
    HAS_OPENPYXL = False


# ──────────────────────────────────────────────────────────────
#  Structured log helpers
#  Every line is either a plain string (developer log) OR a
#  JSON-encoded envelope:  {"_t": "<type>", ...fields}
#  The frontend detects lines starting with {"_t": and routes
#  them into the "user" view; everything else goes to "dev" view.
# ──────────────────────────────────────────────────────────────

def log(job_id: str, msg: str):
    """Raw developer log line (registry + callback; not stdout)."""
    append_log(job_id, msg)


def ulog(job_id: str, event_type: str, **kwargs):
    """Structured user-friendly log event (JSON envelope)."""
    payload = json.dumps({"_t": event_type, **kwargs}, ensure_ascii=False)
    append_log(job_id, payload)


def load_data_file(path: str) -> List[Dict[str, str]]:
    """Load CSV/XLSX rows as dicts. Malformed shapes fail loudly (F7/M9):
    duplicate headers, extra CSV columns. Short rows pad with ""."""
    p = Path(path)
    if p.suffix.lower() == ".xls":
        raise ValueError(
            ".xls is not supported (openpyxl reads .xlsx only); "
            "convert the file to .xlsx or .csv")
    if p.suffix.lower() == ".xlsx":
        if not HAS_OPENPYXL:
            raise RuntimeError("openpyxl not installed — cannot read Excel files")
        wb = openpyxl.load_workbook(p, read_only=True, data_only=True)
        try:
            ws = wb.active
            rows = list(ws.iter_rows(values_only=True))
        finally:
            wb.close()
        if not rows:
            return []
        headers = [str(h).strip() if h is not None else "" for h in rows[0]]
        _check_headers(headers)
        result = []
        for row in rows[1:]:
            if row is None or all(v is None for v in row):
                continue
            if len(row) > len(headers) and any(
                    v is not None and str(v) != ""
                    for v in row[len(headers):]):
                raise ValueError(
                    "data file row has more columns than the header: "
                    "%r" % (row[len(headers):],))
            result.append({
                headers[i]: (str(row[i]) if i < len(row)
                             and row[i] is not None else "")
                for i in range(len(headers))
            })
        return result
    # utf-8-sig: a BOM must not corrupt the first header (lane8 L7).
    with open(p, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        _check_headers(list(reader.fieldnames or []))
        result = []
        for row in reader:
            if None in row and row[None]:
                raise ValueError(
                    "data file row has more columns than the header: %r"
                    % (row[None],))
            result.append({k: (v if v is not None else "")
                           for k, v in row.items() if k is not None})
        return result


def _check_headers(headers):
    seen = set()
    for h in headers:
        if h in seen:
            raise ValueError("data file has duplicate header %r" % h)
        seen.add(h)


def resolve_value(mapping: Dict, row: Dict[str, str]) -> str:
    """Resolve a field mapping's value. Unknown sources and missing
    CSV columns raise instead of silently resolving to "" (F7/M9: a
    renamed column used to turn a run into a silent no-op success)."""
    source = mapping.get("source", "csv_column")
    if source == "literal":
        val = mapping.get("literal_value", "")
        val = "" if val is None else str(val)
    elif source == "human_input":
        return ""
    elif source == "csv_column":
        col = mapping.get("csv_column", "")
        if col not in row:
            if _is_optional(mapping):
                return ""
            # Even for an empty row (no-data run / login): resolving
            # to "" silently skipped the field and submitted a blank
            # form as success (lane8 H1).
            raise FieldError(
                "data file has no column %r (columns: %s)"
                % (col, sorted(row)))
        raw = row.get(col)
        val = "" if raw is None else str(raw).strip()
    else:
        raise FieldError("unknown value source %r" % source)

    value_map = mapping.get("value_map", [])
    if value_map:
        for vmap in value_map:
            if val == vmap.get("from_val"):
                mapped = vmap.get("to_val")
                return "" if mapped is None else str(mapped)
    return val


def human_delay(ms: int, jitter_pct: float = 0.2):
    """Sleep ~ms with a wide lognormal spread (F7/M1).

    The old ±20% uniform meant 300ms steps always landed in 240–360ms.
    Lognormal factor (sigma 0.45, clamped 0.3–3x) gives occasional
    short and long pauses like a person between actions.
    """
    try:
        ms = float(ms)
    except (TypeError, ValueError):
        return
    ms = max(0.0, min(ms, 60000.0))  # lane8 L9: unbounded direct dicts
    if ms <= 0:
        return
    import math
    factor = math.exp(random.gauss(-0.1, 0.45))
    factor = max(0.3, min(3.0, factor))
    time.sleep(max(0.005, ms * factor / 1000.0))


# ──────────────────────────────────────────────────────────────
#  iframe resolution helper
#  Returns the page/frame object that owns the given selector.
#  Checks the main page first, then all frames (iframes).
# ──────────────────────────────────────────────────────────────

def _frames(page):
    try:
        return [fr for fr in page.frames if fr != page.main_frame]
    except Exception:
        return []


def resolve_frame(page, selector: str, timeout_ms: int = 4000):
    """Return (frame_or_page, locator) owning the selector.

    F7/M7: the full timeout used to be spent per frame sequentially —
    many iframes multiplied an 8s timeout into minutes. Now an instant
    count() probe checks every frame first, and any waiting happens
    once, inside the single ``timeout_ms`` budget.
    """
    contexts = [page] + _frames(page)
    for ctx in contexts:
        try:
            loc = ctx.locator(selector).first
            if loc.count() > 0:
                return ctx, loc
        except Exception:
            continue
    # Nothing attached yet: wait once on the main page within budget,
    # then re-probe frames instantly.
    try:
        loc = page.locator(selector).first
        loc.wait_for(state="attached", timeout=timeout_ms)
        return page, loc
    except Exception:
        pass
    for ctx in contexts[1:]:
        try:
            loc = ctx.locator(selector).first
            if loc.count() > 0:
                return ctx, loc
        except Exception:
            continue
    return page, page.locator(selector).first


def check_error(page, step: Dict, action_to: int):
    """Check for a page error after submit using error_selector.
    Returns (found: bool, error_text: str). Instant visibility probes
    across frames first, then one bounded wait on the main page
    (F7/M7: no per-frame timeout multiplication)."""
    error_sel = step.get("error_selector", "")
    if not error_sel:
        return False, ""
    text_contains = step.get("error_text_contains", "")
    short_to = min(action_to, 3000)
    contexts = [page] + _frames(page)

    def _visible_text(ctx):
        loc = ctx.locator(error_sel).first
        try:
            if loc.count() == 0 or loc.is_visible() is False:
                return None
        except Exception:
            return None
        try:
            return loc.inner_text(timeout=1000).strip()
        except Exception:
            return ""

    for ctx in contexts:
        inner = _visible_text(ctx)
        if inner is not None and (not text_contains
                                  or text_contains in inner):
            return True, inner
    # Give the main page a bounded chance to render the error.
    try:
        loc = page.locator(error_sel).first
        loc.wait_for(state="visible", timeout=short_to)
        inner = ""
        try:
            inner = loc.inner_text(timeout=1000).strip()
        except Exception:
            pass
        if not text_contains or text_contains in inner:
            return True, inner
    except Exception:
        pass
    for ctx in contexts[1:]:
        inner = _visible_text(ctx)
        if inner is not None and (not text_contains
                                  or text_contains in inner):
            return True, inner
    return False, ""


# ──────────────────────────────────────────────────────────────
#  Field-filling logic
# ──────────────────────────────────────────────────────────────

# ── file_upload download bounds (F7/H8) ──────────────────────────────
DEFAULT_UPLOAD_MAX_MB = 25.0
ABSOLUTE_UPLOAD_MAX_MB = 100.0
DOWNLOAD_TIMEOUT_S = 15.0


def _effective_max_bytes(field_cfg) -> int:
    max_mb = float(field_cfg.get("file_max_mb", 0) or 0)
    if max_mb <= 0:
        max_mb = DEFAULT_UPLOAD_MAX_MB
    return int(min(max_mb, ABSOLUTE_UPLOAD_MAX_MB) * 1024 * 1024)


def _validate_download_url(url: str, allow_private: bool = False):
    """Refuse non-http(s) and private/loopback download targets (SSRF).

    A recipe/CSV value must not make the dashboard host fetch internal
    services. ``allow_private_url`` on the field opts in explicitly
    (e.g. a deliberate localhost file server).
    """
    import ipaddress
    import socket
    import urllib.parse
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise FieldError("file_upload external_url scheme must be "
                         "http/https, got %r" % parsed.scheme)
    host = parsed.hostname or ""
    if not host:
        raise FieldError("file_upload external_url has no host")
    if allow_private:
        return
    if host.lower() in ("localhost",) or host.lower().endswith(".local"):
        raise FieldError("file_upload external_url host %r is local; "
                         "set allow_private_url to permit" % host)
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception as exc:
        raise FieldError("file_upload external_url DNS failed for %r: %s"
                         % (host, exc))
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast
                or ip.is_unspecified):
            raise FieldError(
                "file_upload external_url host %r resolves to "
                "non-public %s; set allow_private_url to permit"
                % (host, ip))


def _safe_temp_dest(job_id, filename: str) -> Path:
    """Job-scoped temp path confined to TEMP_ATTACHMENTS_DIR.

    The filename comes from Content-Disposition/URL and may contain
    ``../`` segments — basename + sanitise + confinement check (F7/H8).
    """
    import re as _re
    import uuid as _uuid
    name = Path(str(filename or "attachment")).name
    name = _re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._") \
        or "attachment"
    name = name[:120]
    TEMP_ATTACHMENTS_DIR.mkdir(parents=True, exist_ok=True)
    import re as _re3
    _safe_job = _re3.sub(r"[^A-Za-z0-9_-]+", "_",
                         str(job_id or "job")) or "job"
    dest = (TEMP_ATTACHMENTS_DIR
            / ("%s_%s_%s" % (_safe_job, _uuid.uuid4().hex[:8], name)))
    if dest.resolve().parent != TEMP_ATTACHMENTS_DIR.resolve():
        raise FieldError("file_upload temp path escapes attachments dir")
    return dest


def _download_bounded(url: str, dest: Path, max_bytes: int,
                      allow_private: bool = False) -> str:
    """Stream ``url`` to ``dest`` with timeout + size cap.

    Redirect targets are re-validated. Returns the suggested filename.
    Partial files are removed on failure.
    """
    import urllib.parse
    import urllib.request

    class _GuardedRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            _validate_download_url(newurl, allow_private)
            return super().redirect_request(req, fp, code, msg,
                                            headers, newurl)

    _validate_download_url(url, allow_private)
    opener = urllib.request.build_opener(_GuardedRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    filename = None
    try:
        with opener.open(req, timeout=DOWNLOAD_TIMEOUT_S) as resp:
            _validate_download_url(resp.geturl(), allow_private)
            disposition = resp.headers.get("Content-Disposition", "")
            if disposition:
                import re
                m = re.search(
                    r'filename\*?=["\']?(?:UTF-8\'\')?([^"\';\r\n]+)',
                    disposition, re.IGNORECASE)
                if m:
                    filename = urllib.parse.unquote(
                        m.group(1).strip().strip('"\''))
            if not filename:
                filename = Path(
                    urllib.parse.urlparse(resp.geturl()).path).name \
                    or "attachment"
            length = resp.headers.get("Content-Length")
            if length and int(length) > max_bytes:
                raise FieldError(
                    "file_upload download is %s bytes, over the %d-byte cap"
                    % (length, max_bytes))
            written = 0
            with open(dest, "wb") as fh:
                while True:
                    chunk = resp.read(64 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_bytes:
                        raise FieldError(
                            "file_upload download exceeds the %d-byte cap"
                            % max_bytes)
                    fh.write(chunk)
    except FieldError:
        dest.unlink(missing_ok=True)
        raise
    except Exception as exc:
        dest.unlink(missing_ok=True)
        raise FieldError("file_upload (external_url): download failed "
                         "for %r: %s" % (url, exc))
    return filename


def _ask_operator(job_id, action: Dict, timeout_s=PENDING_ACTION_TIMEOUT_S):
    """Register a pending handoff and wait for the answer.

    Returns the answer (possibly ""); raises FieldError on timeout or
    stop. Answers are never logged (F7/M6).
    """
    if not job_id:
        raise FieldError("human handoff needs a job_id/operator channel")
    set_pending_action(job_id, action)
    resp = _wait_for_answer(job_id, timeout_s)
    clear_action(job_id)
    if resp is None:
        raise FieldError("operator handoff timed out or job stopped: %s"
                         % action.get("type"))
    return resp


_FIELD_TYPES = frozenset({
    "text", "password", "email", "tel", "number", "textarea", "select",
    "radio", "checkbox", "click", "human_input", "split_fill",
    "file_upload",
})


def fill_field(page, field_cfg: Dict, row: Dict[str, str], delay: Dict, job_id: str = None, temp_files: list = None, step_id: str = "", promote_repairs: bool = False):
    selector   = field_cfg.get("selector", "")
    field_type = field_cfg.get("field_type", "text")
    # Validate type BEFORE empty-value handling (lane8 M8: unknown
    # type + empty value used to skip to success).
    if field_type not in _FIELD_TYPES:
        raise FieldError("unknown field_type %r" % field_type)
    value      = resolve_value(field_cfg, row)
    char_delay = delay.get("char_delay_ms", 0)
    action_to  = delay.get("action_timeout_ms", 8000)

    # ── human_input ──
    if field_type == "human_input":
        if not selector and not _as_bool(
                field_cfg.get("discard_answer"), False,
                "discard_answer"):
            # Asking then discarding the answer is fake success (M8).
            raise FieldError(
                "human_input field needs a selector (or explicit "
                "discard_answer=true)")
        question = field_cfg.get("human_input_question",
                                 "Please provide the required input:")
        log(job_id, f"    → [Human Input] Waiting for operator: {question}")
        ulog(job_id, "ask", question=question)
        resp = _ask_operator(job_id, {
            "type": "human_input", "question": question,
            "input_type": "text", "options": []})
        log(job_id, f"    ✓ [Human Input] Received ({len(resp)} chars). "
                    f"Filling '{selector}'...")
        ulog(job_id, "answer", question=question,
             answer_length=len(resp))
        if not resp and not _is_optional(field_cfg):
            raise FieldError("human_input answer was empty")
        if selector:
            frame, el = resolve_frame(page, selector, action_to)
            el.wait_for(state="visible", timeout=action_to)
            el.click(timeout=action_to)
            el.fill("", timeout=action_to)
            el.fill(resp, timeout=action_to)
            _verify_value(el, resp, "human_input %r" % selector)
        return

    # ── split_fill ──
    if field_type == "split_fill":
        source = field_cfg.get("source", "csv_column")
        if source == "human_input":
            question = field_cfg.get("human_input_question",
                                     "Please provide the required input:")
            log(job_id, f"    → [Human Input] Waiting for operator: {question}")
            ulog(job_id, "ask", question=question)
            source_value = _ask_operator(job_id, {
                "type": "human_input", "question": question,
                "input_type": "text", "options": []})
            log(job_id, "    ✓ [Human Input] Received. Splitting "
                        "across boxes...")
            ulog(job_id, "answer", question=question,
                 answer_length=len(source_value))
        else:
            source_value = resolve_value(field_cfg, row)
        boxes = field_cfg.get("split_boxes", [])
        if not boxes:
            raise FieldError("split_fill field has no split_boxes")
        if not source_value:
            if _is_optional(field_cfg):
                return
            raise FieldError("split_fill value is empty")
        _total_len = 0
        for _box in boxes:
            try:
                _bl = int(_box.get("length", 1))
            except (TypeError, ValueError):
                raise FieldError("split_fill box length must be an "
                                 "integer, got %r" % _box.get("length"))
            if _bl <= 0:
                raise FieldError("split_fill box length must be > 0")
            _total_len += _bl
        if len(source_value) != _total_len:
            # Silent truncation/padding corrupts codes (lane8 M8).
            raise FieldError(
                "split_fill value length %d does not match total "
                "box length %d" % (len(source_value), _total_len))
        pos = 0
        errors = []
        for box in boxes:
            box_sel = box.get("selector", "")
            box_len = int(box.get("length", 1))
            chunk = source_value[pos:pos + box_len]
            pos += box_len
            if not box_sel:
                errors.append("split_fill box without selector")
                continue
            try:
                frame, el = resolve_frame(page, box_sel, action_to)
                el.wait_for(state="visible", timeout=action_to)
                el.click(timeout=action_to)
                el.fill("", timeout=action_to)
                el.fill(chunk, timeout=action_to)
                _verify_value(el, chunk,
                              "split_fill box %r" % box_sel)
                human_delay(delay.get("between_fields_ms", 100))
            except Exception as e:
                errors.append("split_fill box %r: %s" % (box_sel, e))
        if errors:
            raise FieldError("; ".join(errors))
        return

    # ── file_upload ──
    # Constraints: file_accept image|pdf|any; file_max_mb size cap
    # (default 25 MB, absolute 100 MB — downloads are streamed with a
    # timeout and cap, never read unbounded into memory/disk, F7/H8).
    if field_type == "file_upload":
        import mimetypes
        file_path = value.strip()
        if not file_path:
            if _is_optional(field_cfg):
                if job_id:
                    log(job_id, "    → file_upload: empty value, "
                                "optional field skipped")
                return
            raise FieldError(
                "file_upload: no file path in CSV/literal for "
                "selector %r" % selector)
        max_bytes = _effective_max_bytes(field_cfg)
        file_source = field_cfg.get("file_source", "server_path")
        _temp_file_to_cleanup = None

        if file_source == "local_disk":
            import shutil
            src = Path(file_path)
            if not src.exists():
                raise FieldError(
                    f"file_upload (local_disk): file not found: {file_path}. "
                    f"The path must be readable on this machine.")
            if src.stat().st_size > max_bytes:
                raise FieldError(
                    "file_upload: file %r exceeds the %d-byte cap"
                    % (src.name, max_bytes))
            dest = _safe_temp_dest(job_id, src.name)
            shutil.copy2(str(src), str(dest))
            _temp_file_to_cleanup = dest
            p_file = dest
            if job_id:
                log(job_id, f"    → [file_upload] local_disk: copied '{src.name}' to temp_attachments for upload")
        elif file_source == "external_url":
            import re as _re
            url_str = file_path
            _gdrive_file = _re.search(r'drive\.google\.com/file/d/([^/?#]+)', url_str)
            _gdocs_file = _re.search(r'docs\.google\.com/\w+/d/([^/?#]+)', url_str)
            if _gdrive_file:
                url_str = f"https://drive.google.com/uc?export=download&id={_gdrive_file.group(1)}"
            elif _gdocs_file:
                url_str = f"https://drive.google.com/uc?export=download&id={_gdocs_file.group(1)}"
            if job_id:
                log(job_id, "    → [file_upload] external_url: downloading (bounded)...")
                ulog(job_id, "file_downloading")
            dest = _safe_temp_dest(job_id, "download")
            url_filename = _download_bounded(
                url_str, dest, max_bytes,
                allow_private=_as_bool(field_cfg.get("allow_private_url"), False, "allow_private_url"))
            # Rename to the suggested (sanitised, confined) name so the
            # MIME check and upload see the real extension.
            named = _safe_temp_dest(job_id, url_filename)
            dest.replace(named)
            dest = named
            _temp_file_to_cleanup = dest
            p_file = dest
            if job_id:
                log(job_id, f"    ✓ [file_upload] external_url: downloaded '{url_filename}'")
                ulog(job_id, "file_downloaded", filename=url_filename)
        elif file_source == "server_path":
            p_file = Path(file_path)
        else:
            raise FieldError("unknown file_source %r" % file_source)

        if not p_file.exists():
            raise FieldError(f"file_upload: file not found: {file_path}")
        if p_file.stat().st_size > max_bytes:
            raise FieldError(
                "file_upload: file '%s' is %.2f MB, exceeds limit of "
                "%.2f MB" % (p_file.name,
                             p_file.stat().st_size / (1024 * 1024),
                             max_bytes / (1024 * 1024)))

        file_accept = field_cfg.get("file_accept", "any")
        mime_type, _ = mimetypes.guess_type(str(p_file))
        mime_type = mime_type or "application/octet-stream"
        if file_accept == "image":
            if not mime_type.startswith("image/"):
                raise FieldError(
                    f"file_upload: file '{p_file.name}' (MIME: {mime_type}) is not an image — "
                    f"only image/* files are accepted for this field")
        elif file_accept == "pdf":
            _PDF_DOC_MIMES = {
                "application/pdf", "application/msword",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "application/vnd.ms-excel",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "application/vnd.ms-powerpoint",
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                "text/plain", "application/rtf",
            }
            if mime_type not in _PDF_DOC_MIMES:
                raise FieldError(
                    f"file_upload: file '{p_file.name}' (MIME: {mime_type}) is not an accepted "
                    f"PDF/document type for this field")
        elif file_accept != "any":
            raise FieldError("unknown file_accept %r" % file_accept)

        if job_id:
            log(job_id, f"    → [file_upload] Uploading '{p_file.name}' ({mime_type}) to '{selector}'...")
            ulog(job_id, "file_upload", selector=selector, filename=p_file.name, mime=mime_type)
        try:
            frame, el = resolve_frame(page, selector, action_to)
            el.wait_for(state="attached", timeout=action_to)
            el.set_input_files(str(p_file), timeout=action_to)
            if job_id:
                log(job_id, f"    ✓ [file_upload] '{p_file.name}' set successfully.")
                ulog(job_id, "file_attached", filename=p_file.name)
        except Exception as e:
            raise FieldError(f"file_upload: could not set file on '{selector}': {e}")
        finally:
            if _temp_file_to_cleanup:
                if temp_files is not None:
                    temp_files.append(_temp_file_to_cleanup)
                else:
                    _temp_file_to_cleanup.unlink(missing_ok=True)
        return

    if field_cfg.get("source") == "human_input" \
            and field_type not in ("human_input", "split_fill"):
        # Lane8 M8: source human_input + field_type text never asked
        # and empty-skipped to success. Ask, then fill the answer.
        question = field_cfg.get("human_input_question",
                                 "Please provide the required input:")
        log(job_id, f"    → [Human Input] Waiting for operator: {question}")
        ulog(job_id, "ask", question=question)
        value = _ask_operator(job_id, {
            "type": "human_input", "question": question,
            "input_type": "text", "options": []})
        ulog(job_id, "answer", question=question,
             answer_length=len(value))

    if not value and field_type not in ("checkbox", "click", "radio"):
        # Empty data value (lane8 H1): fail unless the field is
        # explicitly optional/allow_empty. Skipping + submitting a
        # blank form as row success was the fake-success class.
        if not _is_optional(field_cfg):
            raise FieldError(
                "%s field %r has an empty value (blank data cell or "
                "literal); set optional/allow_empty if blank is "
                "intended" % (field_type, selector))
        if job_id:
            log(job_id, "    → %s %r: empty value, optional field "
                        "skipped" % (field_type, selector))
            _record_output(job_id, {"step_id": step_id,
                                    "selector": selector},
                           "skipped_empty_field", field_type)
        return

    try:
        if field_type in ("text", "password", "email", "tel", "number", "textarea"):
            frame, el = resolve_frame(page, selector, action_to)
            el.wait_for(state="visible", timeout=action_to)
            el.click(timeout=action_to)
            el.fill("", timeout=action_to)
            if char_delay > 0:
                # Jittered per-char delay (was metronomic fixed delay).
                import math
                for ch in value:
                    factor = max(0.3, min(3.0, math.exp(
                        random.gauss(-0.06, 0.35))))
                    el.type(ch, delay=max(1, int(char_delay * factor)))
            else:
                el.fill(value, timeout=action_to)
            _verify_value(el, value, "%s %r" % (field_type, selector))

        elif field_type == "select":
            frame, el = resolve_frame(page, selector, action_to)
            el.wait_for(state="visible", timeout=action_to)
            try:
                _chosen = el.select_option(value=value,
                                           timeout=action_to)
            except Exception:
                _chosen = el.select_option(label=value,
                                           timeout=action_to)
            if _chosen is not None and len(_chosen) == 0:
                raise FieldError("select %r chose nothing" % selector)

        elif field_type == "radio":
            radio_sel = selector
            name_match = field_cfg.get("radio_name", "")
            if not value and name_match:
                if _is_optional(field_cfg):
                    return
                raise FieldError(
                    "radio field %r has an empty value" % selector)
            if value and name_match:
                # JSON-string escaping: a quote in name/value used to
                # break or inject into the selector (lane8 M8).
                radio_sel = ('input[type="radio"][name=%s][value=%s]'
                             % (json.dumps(str(name_match)),
                                json.dumps(str(value))))
            frame, el = resolve_frame(page, radio_sel, action_to)
            el.first.click(timeout=action_to)
            try:
                if el.first.is_checked() is False:
                    raise FieldError(
                        "radio %r did not become checked" % radio_sel)
            except FieldError:
                raise
            except Exception:
                pass

        elif field_type == "checkbox":
            if not value:
                # Blank cell: leave the box as-is (lane8 M8: it used
                # to uncheck a pre-checked box). Explicit no/false/0
                # still unchecks; value_map can map "" explicitly.
                if job_id:
                    log(job_id, "    → checkbox %r: blank value, "
                                "left unchanged" % selector)
                return
            _v = value.strip().lower()
            if _v in ("yes", "true", "1", "on", "checked"):
                should_check = True
            elif _v in ("no", "false", "0", "off", "unchecked"):
                should_check = False
            else:
                raise FieldError(
                    "checkbox %r value %r is not yes/no" % (selector,
                                                            value))
            frame, el = resolve_frame(page, selector, action_to)
            if should_check:
                if not el.is_checked():
                    el.check(timeout=action_to, force=True)
            else:
                if el.is_checked():
                    el.uncheck(timeout=action_to, force=True)
            try:
                if bool(el.is_checked()) is not should_check:
                    raise FieldError(
                        "checkbox %r did not reach checked=%s"
                        % (selector, should_check))
            except FieldError:
                raise
            except Exception:
                pass

        elif field_type == "click":
            frame, el = resolve_frame(page, selector, action_to)
            el.click(timeout=action_to)

        else:
            raise FieldError("unknown field_type %r" % field_type)

    except Exception as e:
        # Self-healing hook: one retry with a fallback/repaired selector
        # (field_mapping may carry its own fallbacks/heal_hints) before
        # the FieldError reaches the step's on_error policy.
        if selector and not field_cfg.get("_healed") and \
                _error_class(e) == "not_found" and (
                field_cfg.get("fallbacks") or field_cfg.get("heal_hints")):
            healed = _heal_selector(
                page, selector, field_cfg.get("fallbacks"),
                field_cfg.get("heal_hints"), job_id,
                promote_repairs=_as_bool(field_cfg.get(
                    "promote_repairs", promote_repairs), False,
                    "promote_repairs"),
                step_id=step_id, target="field")
            if healed:
                retry_cfg = dict(field_cfg, selector=healed, _healed=True)
                return fill_field(page, retry_cfg, row, delay, job_id,
                                  temp_files=temp_files, step_id=step_id,
                                  promote_repairs=promote_repairs)
        raise FieldError(f"Field '{selector}' ({field_type}): {e}")


class FieldError(Exception):
    pass


# ──────────────────────────────────────────────────────────────
#  Login steps (run once before the loop)
# ──────────────────────────────────────────────────────────────

def execute_login_steps(page, login_steps: List[Dict], delay: Dict, job_id: str):
    """Run login steps; any failure raises (F7/H1: field/submit/wait
    failures used to be logged and the flow continued logged-out)."""
    if not login_steps:
        return
    log(job_id, "  → Executing login steps...")
    page_to = delay.get("page_load_timeout_ms", 15000)
    action_to = delay.get("action_timeout_ms", 8000)

    for step in login_steps:
        if job_id and is_stop_requested(job_id):
            raise FieldError("stop requested during login")
        url = step.get("url", "")
        if url:
            _validate_goto_url(url, "login step")
            log(job_id, f"    → Navigating to {url}")
            resp = page.goto(url)
            status = getattr(resp, "status", None)
            if isinstance(status, int) and status >= 400:
                raise FieldError("login navigation to %s returned "
                                 "HTTP %s" % (url, status))
            page.wait_for_load_state("networkidle", timeout=page_to)

        for field_cfg in step.get("fields", []):
            fill_field(page, field_cfg, {}, delay, job_id)
            human_delay(delay.get("between_fields_ms", 100))

        submit_sel = step.get("submit_selector", "")
        if submit_sel:
            page.locator(submit_sel).first.click(timeout=action_to)
            page.wait_for_load_state("networkidle", timeout=page_to)

        wait_url = step.get("wait_for_url", "")
        if wait_url:
            try:
                page.wait_for_url(f"**{wait_url}**", timeout=page_to)
                log(job_id, f"    ✓ Reached {page.url}")
            except Exception:
                raise FieldError(
                    "login expected URL containing %r, got %s"
                    % (wait_url, page.url))


# ──────────────────────────────────────────────────────────────
#  Single flow step
# ──────────────────────────────────────────────────────────────

def execute_step(page, step: Dict, row: Dict[str, str], delay: Dict, job_id: str):
    """Execute one flow step for one CSV row. Returns (success, active_page).

    Honest failures (F7/H1/H2): unknown step type, unknown on_error,
    any field failure, captcha handoff failure, submit/wait failure
    all return False — a step that did nothing never counts as success.
    Temp upload files are cleaned on every exit path.
    """
    if step.get("type") is not None:
        if step.get("type") in ACTIVITY_TYPES:
            return _execute_activity_step(page, step, job_id)
        log(job_id, "    ✗ unknown step type %r" % step.get("type"))
        return False, page
    temp_files: list = []
    try:
        return _execute_legacy_step(page, step, row, delay, job_id,
                                    temp_files)
    finally:
        for tf in temp_files:
            try:
                Path(tf).unlink(missing_ok=True)
            except Exception:
                pass


def _target_fallbacks(step, target):
    """Target-specific fallbacks first, then legacy shared list (F7/M4)."""
    specific = step.get("%s_fallbacks" % target) or []
    shared = step.get("fallbacks") or []
    return list(specific) + [f for f in shared if f not in specific]


def _target_hints(step, target):
    hints = dict(step.get("heal_hints") or {})
    hints.update(step.get("%s_heal_hints" % target) or {})
    return hints


def _execute_legacy_step(page, step, row, delay, job_id, temp_files):
    label = step.get("label", step.get("step_id", "?"))
    url = step.get("url", "")
    page_to = delay.get("page_load_timeout_ms", 15000)
    action_to = delay.get("action_timeout_ms", 8000)
    on_error = step.get("on_error", "fail") or "fail"
    try:
        dismiss_dialogs = _as_bool(step.get("dismiss_dialogs"), False,
                                   "dismiss_dialogs")
    except ValueError as exc:
        log(job_id, "    ✗ [%s] %s" % (label, exc))
        return False, page
    dialog_action = step.get("dialog_action", "accept") or "accept"

    if on_error not in ("fail", "retry", "ask"):
        log(job_id, "    ✗ [%s] unknown on_error %r" % (label, on_error))
        return False, page
    try:
        max_retries = int(step.get("max_retries", 2))
    except (TypeError, ValueError):
        max_retries = -1
    if not (0 <= max_retries <= 5):
        log(job_id, "    ✗ [%s] max_retries must be 0..5, got %r"
            % (label, step.get("max_retries")))
        return False, page
    if dialog_action not in ("accept", "dismiss"):
        log(job_id, "    ✗ [%s] unknown dialog_action %r"
            % (label, dialog_action))
        return False, page
    if not (url or step.get("field_mappings")
            or step.get("submit_selector")
            or step.get("captcha_image_selector")
            or step.get("wait_for_url") or step.get("wait_for_selector")):
        log(job_id, "    ✗ [%s] step does nothing (no url/fields/"
                    "submit/captcha/wait)" % label)
        return False, page

    if _as_bool(step.get("skip_if_no_data"), False, "skip_if_no_data"):
        try:
            # Empty row (no-data run): nothing to fill -> skip is the
            # author's explicit intent. A present row missing the
            # column is a config error and still raises (H1).
            has_data = bool(row) and any(
                resolve_value(fm, row)
                for fm in step.get("field_mappings", [])
                if fm.get("source") == "csv_column")
        except FieldError as exc:
            log(job_id, "    ✗ [%s] %s" % (label, exc))
            return False, page
        if not has_data:
            log(job_id, f"    → Skipping step '{label}' (no data)")
            return True, page

    if url:
        try:
            _validate_goto_url(url, "step")
        except ValueError as exc:
            log(job_id, "    ✗ [%s] %s" % (label, exc))
            return False, page
        log(job_id, f"    → [{label}] Navigating to {url}")
        ulog(job_id, "navigate", label=label, url=url)
        try:
            resp = page.goto(url)
            status = getattr(resp, "status", None)
            if isinstance(status, int) and status >= 400:
                log(job_id, "    ✗ [%s] navigation returned HTTP %s"
                    % (label, status))
                return False, page
            page.wait_for_load_state("networkidle", timeout=page_to)
        except Exception as exc:
            log(job_id, "    ✗ [%s] navigation failed: %s" % (label, exc))
            return False, page

    human_input_mappings = [
        fm for fm in step.get("field_mappings", [])
        if fm.get("field_type") == "human_input"
        or (fm.get("field_type") == "split_fill"
            and fm.get("source") == "human_input")]
    has_captcha = bool(step.get("captcha_image_selector")
                       and step.get("captcha_input_selector"))

    def error_decision(attempt, error_text):
        """Apply on_error policy; True = retry the attempt."""
        if on_error == "fail" or attempt >= max_retries:
            if attempt >= max_retries and on_error != "fail":
                log(job_id, f"    ✗ [{label}] Max retries "
                            f"({max_retries}) reached — failing row.")
                ulog(job_id, "retry_exhausted", label=label,
                     max_retries=max_retries)
            return False
        if on_error == "retry":
            # Lane8 M10: retry was a dead policy for normal flows.
            # It now retries any step; the attempt loop re-navigates
            # to the step URL first so fields refill from a clean
            # page instead of a half-submitted one.
            return True
        # ask
        log(job_id, f"    → [{label}] Asking operator: retry or fail?")
        ulog(job_id, "step_error_ask", label=label,
             error_text=error_text, attempt=attempt,
             options=["retry", "fail"])
        try:
            resp = _ask_operator(job_id, {
                "type": "step_error", "label": label,
                "question": "Step %r failed: %s — retry or fail?"
                            % (label, error_text),
                "error_text": error_text, "input_type": "choice",
                "options": ["retry", "fail"]})
        except FieldError:
            return False
        if resp.strip().lower() != "retry":
            log(job_id, f"    ✗ [{label}] Operator chose to fail row.")
            return False
        return True

    for attempt in range(max_retries + 1):
        if is_stop_requested(job_id):
            log(job_id, f"    🛑 [{label}] stop requested")
            return False, page
        if attempt > 0:
            log(job_id, f"    ↩ [{label}] Retrying (attempt {attempt} "
                        f"of {max_retries})...")
            ulog(job_id, "retrying", label=label, attempt=attempt,
                 max_retries=max_retries)
            if url:
                try:
                    page.goto(url)
                    page.wait_for_load_state("networkidle",
                                             timeout=page_to)
                except Exception as exc:
                    log(job_id, "    ✗ [%s] retry re-navigation "
                                "failed: %s" % (label, exc))
                    return False, page

        field_errors = []
        for fm in step.get("field_mappings", []):
            try:
                fill_field(page, fm, row, delay, job_id,
                           temp_files=temp_files,
                           step_id=step.get("step_id", ""),
                           promote_repairs=_as_bool(
                               step.get("promote_repairs"), False,
                               "promote_repairs"))
                human_delay(delay.get("between_fields_ms", 100))
            except FieldError as exc:
                field_errors.append(str(exc))
                log(job_id, "    ✗ %s" % exc)
        if field_errors:
            if error_decision(attempt, "; ".join(field_errors)):
                continue
            return False, page

        if has_captcha:
            ok, page = _captcha_handoff(page, step, delay, job_id, label)
            if not ok:
                if error_decision(attempt, "captcha handoff failed"):
                    continue
                return False, page

        if is_stop_requested(job_id):
            return False, page

        ok, page, submit_error = _submit(page, step, delay, job_id,
                                         label, dismiss_dialogs,
                                         dialog_action)
        if not ok:
            log(job_id, "    ✗ Submit failed on step '%s': %s"
                % (label, submit_error))
            return False, page

        err_found, err_text = check_error(page, step, action_to)
        if err_found:
            log(job_id, f"    ✗ [{label}] Page error detected: "
                        f"{err_text!r}")
            ulog(job_id, "step_error", label=label,
                 error_text=err_text, attempt=attempt)
            if error_decision(attempt, err_text):
                continue
            return False, page

        wait_url = step.get("wait_for_url", "")
        if wait_url:
            try:
                page.wait_for_url(f"**{wait_url}**", timeout=page_to)
                log(job_id, f"    ✓ Step '{label}' — reached {page.url}")
                ulog(job_id, "reached", label=label, url=page.url)
            except Exception:
                errors = []
                try:
                    errors = page.locator(
                        ".error, .errorlist, [class*='error'], "
                        ".alert-danger, .alert").all_text_contents()
                except Exception:
                    pass
                log(job_id, f"    ✗ Step '{label}' — expected URL "
                            f"'{wait_url}', got {page.url}")
                clean = [e.strip() for e in errors if e.strip()]
                if clean:
                    log(job_id, f"    ✗ Page errors: {clean}")
                return False, page

        wait_sel = step.get("wait_for_selector", "")
        if wait_sel and not _wait_selector(page, step, wait_sel,
                                           page_to, job_id):
            log(job_id, f"    ✗ Step '{label}' — wait_for_selector "
                        f"'{wait_sel}' not found (step failed)")
            return False, page

        if attempt > 0:
            log(job_id, f"    ✓ [{label}] Retry succeeded on attempt "
                        f"{attempt}.")
            ulog(job_id, "retry_success", label=label, attempt=attempt)
        return True, page

    return False, page


def _captcha_handoff(page, step, delay, job_id, label):
    """Screenshot captcha, ask operator, fill answer. (ok, page).

    Any failure (screenshot, timeout, fill) is a step failure — the
    step must not proceed to submit with an unsolved captcha (F7/H1).
    The image travels in the in-memory pending action only; it is
    never persisted or logged (F7/H4/M6).
    """
    import base64
    cap_img_sel = step["captcha_image_selector"]
    cap_inp_sel = step["captcha_input_selector"]
    action_to = delay.get("action_timeout_ms", 8000)
    log(job_id, "    → [Human Handoff] Waiting for image/canvas "
                "'%s'..." % cap_img_sel)
    try:
        frame_obj, el = resolve_frame(page, cap_img_sel, action_to)
        el.wait_for(state="visible", timeout=action_to)
        img_bytes = el.screenshot(timeout=action_to)
        b64 = base64.b64encode(img_bytes).decode("utf-8")
        log(job_id, "    → [Human Handoff] Waiting for operator to "
                    "solve CAPTCHA...")
        ulog(job_id, "captcha")
        resp = _ask_operator(job_id, {
            "type": "captcha",
            "question": "Solve the captcha shown in the image",
            "input_type": "text", "options": [],
            "image_b64": b64, "image_mime": "image/png"})
        log(job_id, "    ✓ [Human Handoff] Received response "
                    "(%d chars). Filling field..." % len(resp))
        ulog(job_id, "captcha_answer", answer_length=len(resp))
        _frame, inp_el = resolve_frame(page, cap_inp_sel, action_to)
        inp_el.wait_for(state="visible", timeout=action_to)
        inp_el.fill(resp, timeout=action_to)
        human_delay(delay.get("between_fields_ms", 100))
        return True, page
    except Exception as exc:
        log(job_id, "    ✗ [Human Handoff] Failed: %s" % exc)
        ulog(job_id, "captcha_failed")
        clear_action(job_id)
        return False, page


def _submit(page, step, delay, job_id, label, dismiss_dialogs,
            dialog_action):
    """Click submit (with healing). Returns (ok, page, error).

    The dialog handler is removed on every exit (F7/M7).
    """
    submit_sel = step.get("submit_selector", "")
    if not submit_sel:
        return True, page, ""
    page_to = delay.get("page_load_timeout_ms", 15000)
    action_to = delay.get("action_timeout_ms", 8000)
    dialog_log = []

    def _handle_dialog(dialog):
        msg = dialog.message
        try:
            if dialog_action == "dismiss":
                dialog.dismiss()
                dialog_log.append(("dismiss", msg))
            else:
                dialog.accept()
                dialog_log.append(("accept", msg))
        except Exception:
            pass

    if dismiss_dialogs:
        page.on("dialog", _handle_dialog)
    try:
        if _as_bool(step.get("opens_new_tab"), False,
                    "opens_new_tab"):
            log(job_id, f"    → [{label}] Clicking (expects new tab)...")
            ulog(job_id, "click", label=label, selector=submit_sel,
                 context="new tab")
            with page.context.expect_page() as new_page_info:
                page.locator(submit_sel).first.click(timeout=action_to)
            new_page = new_page_info.value
            new_page.wait_for_load_state("networkidle", timeout=page_to)
            log(job_id, f"    ✓ New tab opened: {new_page.url}")
            ulog(job_id, "new_tab", url=new_page.url)
            return True, new_page, ""
        clicked = False
        try:
            page.locator(submit_sel).first.click(timeout=action_to)
            clicked = True
        except Exception as exc:
            if _error_class(exc) == "unknown_outcome":
                # Click may have dispatched and submitted; trying
                # iframes/healed selectors risks a double submit.
                return False, page, (
                    "submit click outcome unknown (action may have "
                    "dispatched): %s" % exc)
        if not clicked:
            for fr in _frames(page):
                try:
                    if fr.locator(submit_sel).count() == 0:
                        continue
                    fr.locator(submit_sel).first.click(timeout=2000)
                    clicked = True
                    log(job_id, f"    → [{label}] Clicked inside iframe")
                    break
                except Exception as exc:
                    if _error_class(exc) == "unknown_outcome":
                        return False, page, (
                            "iframe submit click outcome unknown: %s"
                            % exc)
                    continue
        if clicked:
            log(job_id, f"    → [{label}] Clicked '{submit_sel}'")
            ulog(job_id, "click", label=label, selector=submit_sel,
                 context="same tab")
            return True, page, ""
        healed = _heal_selector(
            page, submit_sel, _target_fallbacks(step, "submit"),
            _target_hints(step, "submit"), job_id,
            promote_repairs=_as_bool(step.get("promote_repairs"),
                                     False, "promote_repairs"),
            step_id=step.get("step_id", ""), target="submit")
        if healed:
            try:
                page.locator(healed).first.click(timeout=action_to)
                log(job_id, f"    ✓ [{label}] Clicked healed submit "
                            f"'{healed}'")
                ulog(job_id, "click", label=label, selector=healed,
                     context="healed submit")
                return True, page, ""
            except Exception as exc:
                return False, page, "healed submit click failed: %s" % exc
        return False, page, ("could not find submit selector %r on "
                             "page or any iframe" % submit_sel)
    except Exception as exc:
        return False, page, str(exc)
    finally:
        if dismiss_dialogs:
            for act, msg in dialog_log:
                log(job_id, f"    → [Dialog] {act}ed native dialog: "
                            f"{msg!r}")
                ulog(job_id, "dialog_handled", action=act, message=msg)
            try:
                page.remove_listener("dialog", _handle_dialog)
            except Exception:
                pass


def _wait_selector(page, step, wait_sel, page_to, job_id):
    try:
        page.wait_for_selector(wait_sel, timeout=page_to)
        return True
    except Exception:
        pass
    for fr in _frames(page):
        try:
            if fr.locator(wait_sel).count() == 0:
                continue
            fr.wait_for_selector(wait_sel, timeout=2000)
            return True
        except Exception:
            continue
    healed = _heal_selector(
        page, wait_sel, _target_fallbacks(step, "wait"),
        _target_hints(step, "wait"), job_id,
        promote_repairs=_as_bool(step.get("promote_repairs"), False,
                                 "promote_repairs"),
        step_id=step.get("step_id", ""), target="wait")
    if healed:
        try:
            page.wait_for_selector(healed, timeout=page_to)
            return True
        except Exception:
            return False
    return False

# ──────────────────────────────────────────────────────────────
#  Main entry point
# ──────────────────────────────────────────────────────────────

def run_job(job_id: str, recipe: Dict, data_path: Optional[str] = None,
            start_row: int = 1, end_row: Optional[int] = None,
            page=None, log_cb=None, job_store=None):
    """Run a recipe against data rows.

    :param job_id: unique id for this run (logs/status/summary keyed on it).
    :param recipe: recipe dict (see ``src/rpa/recipes.py`` Recipe schema).
    :param data_path: CSV/XLSX data file. DEVIATION from upstream (which
        required a file): may be None, in which case the flow runs once
        with an empty row — for recipes that only use literal selectors.
    :param start_row: 1-based first data row (default 1).
    :param end_row: 1-based last data row inclusive (default: all rows).
    :param page: an already-open Playwright ``Page`` — our Camoufox profile
        page. DEVIATION from upstream: when provided, the engine skips the
        browser launch and the teardown (no ``context.close()`` /
        ``browser.close()``) and does not record video. When None, falls
        back to upstream behavior: launches stock headless Chromium and
        records video into ``~/.antidetect-browser/rpa/recordings/``.
        (A Camoufox-provided page's context can carry its own video
        recording only if our launcher enabled ``record_video_dir``.)
    :param log_cb: optional ``callable(str)`` invoked with every log line
        (live log streaming for GUI/CLI).
    """
    from playwright.sync_api import sync_playwright

    # Lane8 M5: a stop requested during profile launch (before this
    # entry) must survive the reset.
    reset_job_state(job_id, preserve_stop=True)
    register_job_store(job_id, job_store)
    if log_cb is not None:
        with _lock:
            _log_callbacks[job_id] = log_cb

    RECORDINGS_DIR = _rpa_home() / "recordings"
    RECORDINGS_DIR.mkdir(parents=True, exist_ok=True)

    set_status(job_id, "running")
    delay = recipe.get("delay", {}) or {}
    # Validate shape BEFORE launching/login side effects (lane8 M9:
    # login-only recipes used to log in, then error "no flow steps").
    _flow = recipe.get("flow") or []
    if not _flow:
        set_summary(job_id, {"success": 0, "failed": 0,
                             "failed_ids": [],
                             "error": "recipe has no flow steps"})
        set_status(job_id, "error")
        with _lock:
            _stop_flags.discard(job_id)
            _log_callbacks.pop(job_id, None)
        return
    if recipe.get("base_url"):
        try:
            _validate_goto_url(recipe["base_url"], "base_url")
        except ValueError as exc:
            set_summary(job_id, {"success": 0, "failed": 0,
                                 "failed_ids": [], "error": str(exc)})
            set_status(job_id, "error")
            with _lock:
                _stop_flags.discard(job_id)
            return
    if is_stop_requested(job_id):
        # Stop landed before/during launch: honour it, run nothing.
        log(job_id, "  🛑 Stop requested before job start.")
        set_summary(job_id, {"success": 0, "failed": 0,
                             "failed_ids": [], "stopped": True})
        set_status(job_id, "stopped")
        with _lock:
            _stop_flags.discard(job_id)
            _log_callbacks.pop(job_id, None)
        return

    owns_browser = page is None
    _pw = _browser = _context = None
    recorded_pages = []
    # Lane8 H3: snapshot pre-existing tabs; cleanup closes only tabs
    # that appeared during the job, never the user's existing tabs.
    _preexisting_pages = []
    if page is not None:
        try:
            _preexisting_pages = list(page.context.pages)
        except Exception:
            _preexisting_pages = [page]
    _tabs_cleaned = [False]

    def _close_job_tabs(active=None):
        if owns_browser or _tabs_cleaned[0]:
            return
        _tabs_cleaned[0] = True
        try:
            ctx_pages = list((active or page).context.pages)
        except Exception:
            return
        for extra in ctx_pages:
            if extra is page or any(extra is p
                                    for p in _preexisting_pages):
                continue
            try:
                extra.close()
            except Exception:
                pass

    def _teardown_owned():
        # Only called on the fallback path (we launched it, we close it).
        # The injected-page path never touches the caller's browser.
        if _context is not None:
            try:
                _context.close()
            except Exception:
                pass
        if _browser is not None:
            try:
                _browser.close()
            except Exception:
                pass
        if _pw is not None:
            try:
                _pw.stop()
            except Exception:
                pass

    try:
        try:
            if data_path:
                log(job_id, "📂 Loading data file...")
                rows = load_data_file(data_path)
            else:
                log(job_id, "📂 No data file — running the flow once with an empty row.")
                rows = [{}]
            total = len(rows)
            log(job_id, f"   Found {total} rows.")

            start_idx = max(0, start_row - 1)
            end_idx = min(total, end_row) if end_row else total
            batch = rows[start_idx:end_idx]

            if not batch:
                # Empty batch is an error, not a clean done (F7/H7).
                log(job_id, "❌ No rows to process.")
                set_summary(job_id, {
                    "success": 0, "failed": 0, "failed_ids": [],
                    "empty": True,
                    "error": "no rows to process (empty data file or "
                             "start_row past the end)"})
                set_status(job_id, "error")
                return

            log(job_id, f"   Processing rows {start_idx + 1}–{end_idx} ({len(batch)} records).")
            _store_write(
                job_id,
                lambda st: st.set_progress(job_id, start_idx + 1,
                                           total_rows=end_idx,
                                           force=True),
                "set_progress")
            ulog(job_id, "start", total=len(batch), start=start_idx + 1, end=end_idx)

            # Resume merges the prior summary (F7/H7: counts from rows
            # before the interruption must not vanish).
            #
            # Lane D: resume reruns from the FIRST FAILED row, so
            # rows after it that already succeeded run again.
            # Carrying aggregate counts forward verbatim therefore
            # double-counted those rows, and a successful rerun
            # never left failed_ids — the job stayed "error"
            # forever. Per-row outcomes (row_results) are now the
            # source of truth: counts are derived, a rerun
            # overwrites its row's outcome. Legacy summaries (no
            # row_results) are reconstructed into a baseline that
            # excludes the rerun range's already-counted rows:
            # rows before start_row were all counted (resume point
            # is the first failed/uncompleted row), so prior
            # successes beyond those belong to the rerun range.
            stats = {"success": 0, "failed": 0, "failed_ids": [],
                     "row_results": {}}
            _baseline = {"success": 0, "failed_ids": []}

            def _recount_stats():
                results = stats["row_results"]
                stats["success"] = _baseline["success"] + sum(
                    1 for ok in results.values() if ok)
                failed_ids = list(_baseline["failed_ids"]) + [
                    int(r) for r, ok in results.items() if not ok]
                stats["failed_ids"] = sorted(set(failed_ids))
                stats["failed"] = len(stats["failed_ids"])

            if start_row > 1:
                _store = _store_for(job_id)
                prior = {}
                if _store is not None:
                    try:
                        prior = (_store.get(job_id) or {}).get(
                            "summary") or {}
                    except Exception:
                        prior = {}
                if prior:
                    prior_results = prior.get("row_results")
                    if isinstance(prior_results, dict) \
                            and prior_results:
                        for row_key, ok in prior_results.items():
                            try:
                                stats["row_results"][
                                    str(int(row_key))] = bool(ok)
                            except (TypeError, ValueError):
                                continue
                    else:
                        prior_ids = []
                        for row_id in prior.get("failed_ids") or []:
                            try:
                                row_id = int(row_id)
                            except (TypeError, ValueError):
                                continue
                            if row_id not in prior_ids:
                                prior_ids.append(row_id)
                        failed_before = [r for r in prior_ids
                                         if r < start_row]
                        failed_in_range = [
                            r for r in prior_ids
                            if start_row <= r <= end_idx]
                        _baseline["failed_ids"] = [
                            r for r in prior_ids
                            if r < start_row or r > end_idx]
                        success_before = max(
                            0, (start_row - 1) - len(failed_before))
                        range_len = max(0, end_idx - start_row + 1)
                        success_in_range = min(
                            max(0, int(prior.get("success") or 0)
                                - success_before),
                            max(0, range_len - len(failed_in_range)))
                        _baseline["success"] = max(
                            0, int(prior.get("success") or 0)
                            - success_in_range)
                    _recount_stats()
                    if prior.get("outputs"):
                        with _lock:
                            _outputs[job_id] = list(prior["outputs"])
                    log(job_id, "↩ Resuming from row %d; prior summary "
                                "%d success / %d failed carried over"
                        % (start_row, stats["success"], stats["failed"]))
            stopped = False
            first_failed_row = None
            rows_completed = 0
            # Lane D: first row not yet completed this run (a row
            # stopped mid-flight is NOT completed and must be the
            # resume point, not skipped).
            next_uncompleted = start_idx + 1
            original_page = page

            if owns_browser:
                # Fallback path (upstream behavior): stock headless Chromium.
                # Only used when no page was injected — e.g. offline runs
                # without a Camoufox profile.
                log(job_id, "🚀 Launching stock Chromium (fallback — no page injected)...")
                _pw = sync_playwright()
                _pw.start()
                _browser = _pw.chromium.launch(headless=True)
                _context = _browser.new_context(
                    viewport={"width": 1280, "height": 800},
                    record_video_dir=str(RECORDINGS_DIR)
                )

                def _track_page(new_p):
                    if new_p not in recorded_pages:
                        recorded_pages.append(new_p)
                _context.on("page", _track_page)
                page = _context.new_page()
                _track_page(page)
            else:
                log(job_id, "🚀 Using injected page (browser launch/teardown skipped).")

            login_steps = recipe.get("login_steps") or []
            if login_steps:
                try:
                    execute_login_steps(page, login_steps, delay, job_id)
                except Exception as e:
                    log(job_id, f"  💥 Login failed: {e}")
                    set_summary(job_id, {"error": "login failed: %s" % e,
                                         **stats})
                    set_status(job_id, "error")
                    return

            flow = _flow

            active_page = page
            for i, row in enumerate(batch, start=start_idx + 1):
                # Row identity is its number, never a data value
                # (first-column PII used to persist in failed_ids).
                row_id = i
                log(job_id, "")
                log(job_id, f"{'='*56}")
                log(job_id, f"[{i}/{end_idx}] Row: {row_id}")
                log(job_id, f"{'='*56}")
                ulog(job_id, "row_start", row_num=i, row_total=end_idx, row_id=row_id)

                if is_stop_requested(job_id):
                    log(job_id, "  🛑 Stop requested by user.")
                    ulog(job_id, "info", msg="Run stopped by user.")
                    stopped = True
                    next_uncompleted = i
                    break

                row_ok = True
                for step in flow:
                    if is_stop_requested(job_id):
                        stopped = True
                        row_ok = False
                        break
                    try:
                        ok, active_page = execute_step(active_page, step, row, delay, job_id)
                        if not ok:
                            row_ok = False
                            break
                        human_delay(delay.get("between_steps_ms", 300))
                    except Exception as e:
                        log(job_id, f"  💥 Unexpected error in step: {e}")
                        row_ok = False
                        break

                rows_completed += 1
                if stopped:
                    # Row cut short: outcome unknown, record
                    # nothing (any prior outcome for it stands as
                    # last-known) and resume must rerun it.
                    next_uncompleted = i
                else:
                    next_uncompleted = i + 1
                    # Lane D: overwrite this row's outcome and
                    # derive counts — a successful rerun leaves
                    # failed_ids, a re-failure never duplicates.
                    stats["row_results"][str(row_id)] = bool(row_ok)
                    _recount_stats()
                if row_ok:
                    log(job_id, f"  ✅ Row {row_id} — done")
                    ulog(job_id, "row_done", row_id=row_id, success=True)
                else:
                    if not stopped and first_failed_row is None:
                        first_failed_row = i
                    log(job_id, f"  ❌ Row {row_id} — failed")
                    ulog(job_id, "row_done", row_id=row_id, success=False)
                    try:
                        base_url = recipe.get("base_url", "")
                        if base_url:
                            # Reset the page execution is actually on
                            # (may be a tab opened by opens_new_tab).
                            active_page.goto(base_url)
                            active_page.wait_for_load_state(
                                "networkidle", timeout=10000)
                    except Exception:
                        pass

                # Resume point: first failed row if any (resume must
                # not skip failures, F7/H7; later rows re-run,
                # at-least-once), else first uncompleted row.
                # Lane D: failed_ids includes prior failures not yet
                # rerun, so resume never jumps past one.
                resume_at = min([*stats["failed_ids"],
                                 next_uncompleted])
                _store_write(
                    job_id,
                    lambda st, r=resume_at: st.set_progress(
                        job_id, r, total_rows=end_idx, force=True),
                    "set_progress")
                # Persist per-row outcomes as we go: a crash/
                # interrupt mid-run must resume with correct stats,
                # not the previous run's summary.
                set_summary(job_id, {
                    **stats,
                    "failed_ids": list(stats["failed_ids"]),
                    "row_results": dict(stats["row_results"]),
                    "outputs": get_outputs(job_id),
                    "rows_completed": rows_completed})
                if stopped:
                    break
                human_delay(delay.get("between_records_ms", 800))

            # Lane D: final resume point — earliest remaining
            # failure or (when stopped) first uncompleted row.
            # Covers stop-at-row-start and prior failures before
            # this run's start_row, which the per-row progress
            # write may not have seen.
            _resume_candidates = list(stats["failed_ids"])
            if stopped:
                _resume_candidates.append(next_uncompleted)
            if _resume_candidates:
                _store_write(
                    job_id,
                    lambda st, r=min(_resume_candidates):
                    st.set_progress(job_id, r, total_rows=end_idx,
                                    force=True),
                    "set_progress")

            if owns_browser:
                # Video saving is a new_context() option; only the browser we
                # launched has recording enabled.
                all_pages = recorded_pages
                for tab_idx, p in enumerate(all_pages):
                    try:
                        suffix = f"{job_id}.webm" if tab_idx == 0 else f"{job_id}_tab{tab_idx + 1}.webm"
                        if not p.is_closed():
                            p.close()
                        if p.video:
                            p.video.save_as(str(RECORDINGS_DIR / suffix))
                            p.video.delete()
                    except Exception as e:
                        log(job_id, f"  ⚠ Could not process video for tab {tab_idx + 1}: {e}")

            _close_job_tabs(active_page)

            stats["outputs"] = get_outputs(job_id)
            stats["rows_completed"] = rows_completed
            if stopped:
                stats["stopped"] = True
            log(job_id, "")
            log(job_id, "=" * 56)
            log(job_id, "📊 RUN SUMMARY")
            log(job_id, "=" * 56)
            log(job_id, f"  ✅ Success : {stats['success']}")
            log(job_id, f"  ❌ Failed  : {stats['failed']}")
            if stats["failed_ids"]:
                log(job_id, f"  Failed IDs: {', '.join(str(x) for x in stats['failed_ids'])}")
            log(job_id, "=" * 56)
            ulog(job_id, "summary", success=stats["success"], failed=stats["failed"],
                 failed_ids=stats.get("failed_ids", []))

            if stats["failed"] and not stopped:
                stats["completed_with_failures"] = True
                stats["error"] = ("%d of %d row(s) failed"
                                  % (stats["failed"],
                                     stats["success"]
                                     + stats["failed"]))
            set_summary(job_id, stats)
            # Lane8 H2: done only when nothing failed. All/any-failed
            # jobs are "error" (also making them resume-eligible);
            # stopped only when stop cut the run short.
            if stopped:
                set_status(job_id, "stopped")
            elif stats["failed"]:
                set_status(job_id, "error")
            else:
                set_status(job_id, "done")

        except Exception as e:
            log(job_id, f"\n💥 Fatal error: {e}")
            import traceback
            log(job_id, traceback.format_exc())
            set_status(job_id, "error")
            set_summary(job_id, {"error": str(e)})
    finally:
        _close_job_tabs()
        if owns_browser:
            _teardown_owned()
        with _lock:
            _stop_flags.discard(job_id)
            _log_callbacks.pop(job_id, None)
