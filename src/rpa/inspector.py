"""Live-page DOM inspector for RPA recipe building.

Adapted from python_rpa_ui (https://github.com/anandhu1228/python_rpa_ui,
Apache-2.0) ``backend/routers/inspect_router.py``'s ``inspect_page(page)``
function; see the reference copy at
``vendor/rpa-studio/inspect_router_reference.py``.

DEVIATION from upstream: the subprocess-templated ``INSPECTOR_SCRIPT``
(which launched its own stock Chromium via ``subprocess.run`` with
``repr()``-interpolated arguments) is dropped entirely. ``inspect_page``
runs directly against a live Playwright page — typically our Camoufox
profile page — so there is no extra browser launch and no string-templated
code execution.

F7/M8: extraction covers inputs (incl. submit), selects, textareas,
buttons, links and contenteditable elements across frames and shadow
DOM, each with a generated selector and visibility flag. Input *values*
are never returned (only ``value_present``) — prefilled credentials
must not leak to the dashboard caller. Login/inspection-step failures
raise instead of inspecting whatever page happened to load.
"""

_EXTRACT_JS = """
() => {
  const out = {inputs: [], selects: [], textareas: [], buttons: [],
               links: [], editables: []};
  function selectorFor(el) {
    if (el.id) return '#' + CSS.escape(el.id);
    const testid = el.getAttribute('data-testid');
    if (testid) return '[data-testid="' + testid + '"]';
    if (el.name) return el.tagName.toLowerCase() + '[name="' + el.name + '"]';
    const aria = el.getAttribute('aria-label');
    if (aria) return el.tagName.toLowerCase() + '[aria-label="' + aria + '"]';
    const parts = [];
    let node = el;
    while (node && node.nodeType === 1 && parts.length < 5) {
      let part = node.tagName.toLowerCase();
      const parent = node.parentElement;
      if (parent) {
        const sibs = Array.from(parent.children)
          .filter(c => c.tagName === node.tagName);
        if (sibs.length > 1) part += ':nth-of-type(' + (sibs.indexOf(node) + 1) + ')';
      }
      parts.unshift(part);
      node = parent;
    }
    return parts.join(' > ');
  }
  function visible(el) {
    const r = el.getClientRects();
    if (!r.length) return false;
    const style = getComputedStyle(el);
    return style.visibility !== 'hidden' && style.display !== 'none';
  }
  function base(el) {
    return {
      name: el.getAttribute('name'),
      id: el.getAttribute('id'),
      class: el.getAttribute('class'),
      selector: selectorFor(el),
      visible: visible(el),
    };
  }
  function walk(root) {
    root.querySelectorAll('input').forEach(el => {
      const item = Object.assign(base(el), {
        type: el.getAttribute('type') || 'text',
        placeholder: el.getAttribute('placeholder'),
        value_present: Boolean(el.value),
      });
      out.inputs.push(item);
      if ((el.getAttribute('type') || '').toLowerCase() === 'submit') {
        out.buttons.push(Object.assign(base(el), {
          text: (el.value || '').trim(), type: 'submit'}));
      }
    });
    root.querySelectorAll('select').forEach(el => {
      out.selects.push(Object.assign(base(el), {
        options: Array.from(el.options).map(o => ({
          value: o.value, text: o.textContent.trim()})),
      }));
    });
    root.querySelectorAll('textarea').forEach(el => {
      out.textareas.push(Object.assign(base(el), {
        placeholder: el.getAttribute('placeholder'),
        value_present: Boolean(el.value)}));
    });
    root.querySelectorAll('button').forEach(el => {
      out.buttons.push(Object.assign(base(el), {
        text: (el.textContent || '').trim(),
        type: el.getAttribute('type')}));
    });
    root.querySelectorAll('a[href]').forEach(el => {
      out.links.push(Object.assign(base(el), {
        text: (el.textContent || '').trim(),
        href: el.getAttribute('href')}));
    });
    root.querySelectorAll('[contenteditable="true"], [contenteditable=""]')
      .forEach(el => {
        out.editables.push(Object.assign(base(el), {
          text_present: Boolean((el.textContent || '').trim())}));
      });
    root.querySelectorAll('*').forEach(el => {
      if (el.shadowRoot) walk(el.shadowRoot);
    });
  }
  walk(document);
  return out;
}
"""

_KEYS = ("inputs", "selects", "textareas", "buttons", "links",
         "editables")


def _selector_from_attrs(tag, attrs):
    if attrs.get("id"):
        return "#%s" % attrs["id"]
    if attrs.get("name"):
        return '%s[name="%s"]' % (tag, attrs["name"])
    return tag


def _inspect_via_locators(page):
    """Fallback for page doubles without evaluate()."""
    result = {k: [] for k in _KEYS}

    def items(selector):
        try:
            return page.locator(selector).all()
        except Exception:
            return []

    for el in items("input"):
        try:
            attrs = {k: el.get_attribute(k)
                     for k in ("type", "name", "id", "placeholder",
                               "class")}
            value = el.get_attribute("value")
            item = {**attrs, "type": attrs.get("type") or "text",
                    "value_present": bool(value),
                    "selector": _selector_from_attrs("input", attrs),
                    "visible": _is_visible(el)}
            result["inputs"].append(item)
            if (attrs.get("type") or "").lower() == "submit":
                result["buttons"].append({
                    "text": (value or "").strip(), "type": "submit",
                    "name": attrs.get("name"), "id": attrs.get("id"),
                    "class": attrs.get("class"),
                    "selector": item["selector"],
                    "visible": item["visible"]})
        except Exception:
            pass
    for el in items("select"):
        try:
            opts = []
            for opt in el.locator("option").all():
                try:
                    opts.append({"value": opt.get_attribute("value"),
                                 "text": opt.inner_text().strip()})
                except Exception:
                    pass
            attrs = {"name": el.get_attribute("name"),
                     "id": el.get_attribute("id")}
            result["selects"].append({
                **attrs, "options": opts,
                "selector": _selector_from_attrs("select", attrs),
                "visible": _is_visible(el)})
        except Exception:
            pass
    for el in items("textarea"):
        try:
            attrs = {"name": el.get_attribute("name"),
                     "id": el.get_attribute("id"),
                     "placeholder": el.get_attribute("placeholder")}
            result["textareas"].append({
                **attrs,
                "selector": _selector_from_attrs("textarea", attrs),
                "visible": _is_visible(el)})
        except Exception:
            pass
    for el in items("button"):
        try:
            attrs = {"type": el.get_attribute("type"),
                     "id": el.get_attribute("id"),
                     "class": el.get_attribute("class"),
                     "name": el.get_attribute("name")}
            result["buttons"].append({
                "text": el.inner_text().strip(), **attrs,
                "selector": _selector_from_attrs("button", attrs),
                "visible": _is_visible(el)})
        except Exception:
            pass
    for el in items("a"):
        try:
            attrs = {"id": el.get_attribute("id"),
                     "name": el.get_attribute("name"),
                     "class": el.get_attribute("class")}
            result["links"].append({
                "text": el.inner_text().strip(),
                "href": el.get_attribute("href"), **attrs,
                "selector": _selector_from_attrs("a", attrs),
                "visible": _is_visible(el)})
        except Exception:
            pass
    for el in items("[contenteditable]"):
        try:
            attrs = {"id": el.get_attribute("id"),
                     "name": el.get_attribute("name"),
                     "class": el.get_attribute("class")}
            result["editables"].append({
                **attrs,
                "selector": _selector_from_attrs("[contenteditable]",
                                                 attrs),
                "visible": _is_visible(el)})
        except Exception:
            pass
    return result


def _is_visible(el):
    fn = getattr(el, "is_visible", None)
    if fn is None:
        return None
    try:
        return bool(fn())
    except Exception:
        return None


def inspect_page(page):
    """Scrape a live Playwright page for automatable elements.

    :param page: an open Playwright ``Page`` (already navigated).
    :return: ``{"inputs", "selects", "textareas", "buttons", "links",
        "editables", "final_url"}`` — each element carries a generated
        ``selector`` and ``visible`` flag; frames are merged with a
        ``frame_url`` tag. Input values are never included.
    """
    result = None
    try:
        extracted = page.evaluate(_EXTRACT_JS)
        if isinstance(extracted, dict) and "inputs" in extracted:
            result = {k: list(extracted.get(k) or []) for k in _KEYS}
            # Merge iframe contents (tagged), best-effort.
            try:
                frames = [fr for fr in page.frames
                          if fr != page.main_frame]
            except Exception:
                frames = []
            for frame in frames:
                try:
                    sub = frame.evaluate(_EXTRACT_JS)
                except Exception:
                    continue
                if not isinstance(sub, dict):
                    continue
                for key in _KEYS:
                    for item in sub.get(key) or []:
                        item = dict(item)
                        try:
                            item["frame_url"] = frame.url
                        except Exception:
                            item["frame_url"] = ""
                        result[key].append(item)
    except Exception:
        result = None
    if result is None:
        result = _inspect_via_locators(page)
    try:
        result["final_url"] = page.url
    except Exception:
        result["final_url"] = ""
    return result


def run_inspection_steps(page, steps):
    """Execute FlowStep.inspection_steps to reach the page to inspect.

    Each step is an activity step dict (``{"type": "click", ...}``) or
    a legacy login-style step. Failures raise (F7/L2: these steps were
    stored but never executed anywhere).
    """
    from src.rpa import engine
    for step in steps or []:
        if step.get("type"):
            ok, _page = engine.execute_step(page, step, {}, {}, "inspect")
            if not ok:
                raise RuntimeError(
                    "inspection step failed: %r" % (step,))
        else:
            engine.execute_login_steps(page, [step], {}, "inspect")


def inspect_url(profile_name, url, login_steps=None, headless=True,
                db_path=None, inspection_steps=None):
    """Launch a profile, navigate to ``url`` (optionally running login
    steps first), and return :func:`inspect_page` output. The browser
    is always closed afterwards and the profile lock is held for the
    whole inspection (F7/M5).

    Login/inspection failures raise RuntimeError instead of returning
    an inspection of the wrong page (F7/M8).
    """
    from src.profiles.manager import ProfileManager
    from src.browser.launcher import launch_profile

    try:
        persona = ProfileManager(db_path).get(profile_name)
    except KeyError:
        raise RuntimeError(f"profile not found: {profile_name!r}")

    from src.profiles.locks import acquire_profile_lock
    profile_lock = acquire_profile_lock(
        profile_name, owner="inspector",
        engine=persona.get("engine") or "camoufox")
    launched = None
    try:
        launched = launch_profile(persona, headless=headless)
        page = launched.page
        if login_steps:
            from src.rpa import engine
            try:
                engine.execute_login_steps(page, login_steps, {},
                                           "inspect")
            except Exception as exc:
                raise RuntimeError("login steps failed: %s" % exc)
        if inspection_steps:
            run_inspection_steps(page, inspection_steps)
        page.goto(url)
        try:
            page.wait_for_load_state("networkidle", timeout=15000)
        except Exception:
            pass
        return inspect_page(page)
    finally:
        if launched is not None:
            try:
                launched.close()
            except Exception:
                pass
        try:
            profile_lock.release()
        except Exception:
            pass
