"""Consolidated Patchright JS injection + readback probe.

History: plan #23 consolidated three uncoordinated JS layers into one
persona-driven script. Round 2 lane E then verified live (Chromium
153) that the vendored spoofer core inside that script was largely a
silent no-op — its ``hasOwnProperty`` guards never fire for WebIDL
attributes, so UA/language/screen spoofing never executed; its
``.bind(this)`` made ``Intl.DateTimeFormat().resolvedOptions()``
throw; canvas noise was per-call ``Math.random`` on the mutated page
canvas; and ``navigator.userAgentData`` / ``sec-ch-ua*`` leaked the
real binary's Chromium brand and host OS under every persona.

The script is now built by :mod:`src.fingerprint.spoofer` from the
adapted fingerprint-suite utils (prototype Proxy getters, descriptor
copy, native toString, stack sanitising) plus our identity layer
(navigator/screen completeness, Client Hints, battery, codecs, Intl,
seeded stable canvas, fonts check, WebGPU, worker prelude). Persona
values are the only values: there is no second override pass and no
instance-level ``defineProperty`` (which leaked descriptors and threw
on re-injection).

Phase 2 (A2/A7/A8/A11):
* Personas are FLAT. The legacy ``persona.get("fingerprint") or
  persona`` read is gone — a nested dict no longer silently wins
  over the flat persona.
* Injection is a barrier, not fire-and-forget: existing pages are
  injected synchronously, :meth:`InjectionHandle.ensure_page`
  synchronously injects + verifies a page before navigation, and
  failures are collected and raised/surfaced, never swallowed.
* CDP ``Emulation.setUserAgentOverride`` with full
  ``userAgentMetadata`` pins the native Client Hints machinery, so
  high-entropy wire headers after ``Accept-CH`` (full-version-list,
  platform-version, arch, form-factors) match the JS override
  exactly, and worker ``userAgentData`` inherits the same brands.
* Readback diffs the presented identity (incl. WebGL, fonts check,
  deviceMemory cap) against the persona and returns a health dict
  the dashboard surfaces — drift is no longer log-only.
"""

import json
import logging
import threading

log = logging.getLogger("src.fingerprint.injection")

#: Shared-worker targetId -> identity hash (F20): shared workers
#: are browser-level, so two contexts/personas on one browser can
#: cross-apply; a conflict is recorded, never silent first-wins.
_SHARED_WORKER_OWNERS = {}


def build_consolidated_script(persona: dict, worker_wrap=True) -> str:
    """The single injection script for a Patchright persona (flat)."""
    from src.fingerprint.spoofer import build_injection_script
    return build_injection_script(persona, worker_wrap=worker_wrap)


def _cdp_evaluate(page, expression):
    """Evaluate ``expression`` in the page MAIN world via CDP.

    Patchright's ``page.evaluate`` runs in an isolated world: JS
    overrides installed there never reach page scripts, and readbacks
    there report the persona while the real page sees the host
    (verified live: evaluate-world platform Win32, main-world
    Linux). CDP ``Runtime.evaluate`` executes in the main world.
    Raises on any failure; callers fall back to ``page.evaluate``.
    """
    session = page.context.new_cdp_session(page)
    try:
        result = session.send("Runtime.evaluate", {
            "expression": expression,
            "returnByValue": True,
            "awaitPromise": True,
        })
    finally:
        try:
            session.detach()
        except Exception:
            pass
    if result.get("exceptionDetails"):
        raise RuntimeError(str(result["exceptionDetails"])[:300])
    return result.get("result", {}).get("value")


def _ua_override_params(persona):
    """CDP Emulation.setUserAgentOverride params, or None.

    Pins native Client Hints (wire + JS + worker brands) to the
    persona derivation. ``acceptLanguage`` carries the expanded
    language list; the q-valued Accept-Language header still comes
    from extra_http_headers (verified live: header wins on the wire,
    navigator.languages matches the list).
    """
    from src.fingerprint.client_hints import (
        derive_languages, derive_user_agent_data)
    from src.fingerprint.spoofer import build_config
    config = build_config(persona)
    data = derive_user_agent_data(
        persona, presented_renderer=config["webglRenderer"])
    if data is None:
        return None
    return {
        "userAgent": persona.get("user_agent") or "",
        "acceptLanguage": ",".join(derive_languages(persona)),
        "platform": config["platform"],
        "userAgentMetadata": {
            "brands": data["brands"],
            "fullVersionList": data["fullVersionList"],
            "platform": data["platform"],
            "platformVersion": data["platformVersion"],
            "architecture": data["architecture"],
            "bitness": data["bitness"],
            "model": data["model"],
            "mobile": data["mobile"],
            "formFactors": data["formFactors"],
        },
    }


class InjectionHandle:
    """Live injection state for one context (Phase 2 / A7 barrier).

    ``ensure_page(page)`` synchronously installs the identity on a
    page EXACTLY ONCE (deep10 H1): one
    ``Page.addScriptToEvaluateOnNewDocument`` registration (its
    identifier is kept), one UA-metadata override, one immediate
    main-world evaluate for the already-loaded document, and one
    ``Target.setAutoAttach`` so dedicated-worker / service-worker /
    OOPIF child targets are paused before their scripts run and
    receive the persona prelude in their own realm (H2/H5 -- the
    blob constructor wrap is not used on this path, so worker
    semantics, SharedWorker sharing, importScripts, CSP and
    ``location.href`` are all native). Shared workers are not page
    children; a browser-level auto-attach filtered to
    ``shared_worker`` covers them. Repeat ``ensure_page`` calls for
    the same page are no-ops; there are no framenavigated/load
    reinjection handlers (the document_start registration covers
    navigations, and reinjection stacked canvas noise).
    ``errors`` collects per-page/per-target failures; the engine
    surfaces them in the launch identity health.
    """

    def __init__(self, context, persona, script, worker_prelude=None):
        self.context = context
        self.persona = persona
        self.script = script
        self.worker_prelude = worker_prelude
        self.errors = []
        self.injected_pages = 0
        self._sessions = []  # keep CDP sessions alive for context life
        self._ensured = {}   # id(page) -> {session, script_id}
        self._child_msg_id = 0
        self._shared_targets = set()
        self._pending_child = {}  # msg_id -> pending resume state
        self._browser_session = None
        self._ua_params = None
        try:
            self._ua_params = _ua_override_params(persona)
        except Exception as exc:
            self.errors.append("ua-metadata: %s" % exc)
        # context.add_init_script covers NEW pages at document_start
        # (verified live: per-page CDP registration alone loses the
        # navigation race for tab2/popup parse-time identity).
        # Double delivery is safe now: identity.js is idempotent
        # per document (H1 guard), so init-script + CDP registration
        # + evaluate apply exactly once.
        try:
            context.add_init_script(script)
        except Exception as exc:
            self.errors.append("init-script: %s" % exc)
        self._install_shared_worker_attach()

    # -- child-target (worker / SW / iframe) identity ----------------

    def _child_send(self, session, session_id, method, params):
        self._child_msg_id += 1
        msg_id = self._child_msg_id
        session.send("Target.sendMessageToTarget", {
            "sessionId": session_id,
            "message": json.dumps({
                "id": msg_id,
                "method": method,
                "params": params,
            }),
        })
        return msg_id

    def _resume_child(self, session, session_id):
        try:
            self._child_send(
                session, session_id,
                "Runtime.runIfWaitingForDebugger", {})
        except Exception:
            pass

    def _finish_child(self, pending):
        session, session_id = pending["session"], pending["session_id"]
        try:
            if self._ua_params is not None:
                self._child_send(
                    session, session_id,
                    "Emulation.setUserAgentOverride", self._ua_params)
        except Exception as exc:
            self.errors.append("child-ua-override: %s" % exc)
        finally:
            self._resume_child(session, session_id)

    def _on_child_message(self, session, params):
        """Record child evaluate errors; resume only after the
        identity evaluate RESPONSE (F20 race: fire-and-forget
        resume overtook evaluate, worker script read host identity
        before the prelude landed — verified live)."""
        try:
            message = json.loads((params or {}).get("message") or "{}")
        except Exception:
            return
        msg_id = message.get("id")
        result = message.get("result") or {}
        exception = result.get("exceptionDetails") \
            or message.get("error")
        if exception:
            self.errors.append(
                "child-evaluate: %s" % str(exception)[:300])
            log.error("[INJECT] child identity evaluate failed: %s",
                      str(exception)[:300])
        pending = self._pending_child.pop(msg_id, None)
        if pending is not None:
            timer = pending.get("timer")
            if timer is not None:
                timer.cancel()
            self._finish_child(pending)

    def _apply_child_identity(self, session, session_id, target_type):
        """Prelude + UA metadata into a paused child target, resume.

        Resume is gated on the evaluate response (see
        _on_child_message) with a 5s timer fallback so a lost
        response never hangs the site. Errors are recorded on the
        handle and surface in identity health (F20).
        """
        try:
            if target_type == "iframe":
                self._child_send(
                    session, session_id, "Page.enable", {})
                self._child_send(
                    session, session_id,
                    "Page.addScriptToEvaluateOnNewDocument",
                    {"source": self.script})
                msg_id = self._child_send(
                    session, session_id, "Runtime.evaluate",
                    {"expression": self.script, "returnByValue": True})
            elif self.worker_prelude:
                msg_id = self._child_send(
                    session, session_id, "Runtime.evaluate",
                    {"expression": self.worker_prelude,
                     "returnByValue": True})
            else:
                self.errors.append(
                    "child-identity %s: no worker prelude built"
                    % target_type)
                self._finish_child({"session": session,
                                    "session_id": session_id})
                return
            pending = {"session": session, "session_id": session_id,
                       "target_type": target_type}
            self._pending_child[msg_id] = pending

            def _timeout(mid=msg_id):
                stale = self._pending_child.pop(mid, None)
                if stale is not None:
                    self.errors.append(
                        "child-identity %s: evaluate response "
                        "timeout; resumed" % stale["target_type"])
                    self._finish_child(stale)

            timer = threading.Timer(5.0, _timeout)
            timer.daemon = True
            pending["timer"] = timer
            timer.start()
        except Exception as exc:
            self.errors.append(
                "child-identity %s: %s" % (target_type, exc))
            self._resume_child(session, session_id)

    def _on_child_attached(self, session, params):
        try:
            info = (params or {}).get("targetInfo") or {}
            target_type = info.get("type")
            if target_type not in ("worker", "service_worker",
                                   "iframe"):
                if params.get("waitingForDebugger"):
                    self._child_send(
                        session, params["sessionId"],
                        "Runtime.runIfWaitingForDebugger", {})
                return
            self._apply_child_identity(
                session, params["sessionId"], target_type)
        except Exception as exc:
            self.errors.append("child-attach: %s" % exc)

    def _install_shared_worker_attach(self):
        """Browser-level auto-attach filtered to shared workers.

        Shared workers are not children of any page target, so the
        per-page auto-attach never sees them (verified live). The
        browser session is flatten-only; on attach we re-attach
        non-flatten to get a sendMessageToTarget channel, apply the
        prelude while paused, and resume. Guarded by targetId:
        re-attaching itself emits attach events.
        """
        browser = getattr(self.context, "browser", None)
        if browser is None or not self.worker_prelude:
            return
        try:
            session = browser.new_browser_cdp_session()
        except Exception as exc:
            self.errors.append("shared-worker attach: %s" % exc)
            return
        self._browser_session = session
        self._sessions.append(session)

        def _on_attached(params):
            try:
                info = (params or {}).get("targetInfo") or {}
                if info.get("type") != "shared_worker":
                    return
                target_id = info.get("targetId")
                if target_id in self._shared_targets:
                    return
                self._shared_targets.add(target_id)
                import hashlib
                identity_hash = hashlib.sha256(
                    (self.script or "").encode()).hexdigest()[:16]
                owner = _SHARED_WORKER_OWNERS.get(target_id)
                if owner and owner != identity_hash:
                    self.errors.append(
                        "shared-worker %s already owned by another "
                        "persona identity; identity may be stale"
                        % target_id)
                _SHARED_WORKER_OWNERS[target_id] = identity_hash
                attached = session.send("Target.attachToTarget", {
                    "targetId": target_id, "flatten": False})
                self._apply_child_identity(
                    session, attached["sessionId"], "shared_worker")
            except Exception as exc:
                self.errors.append("shared-worker: %s" % exc)

        try:
            session.on("Target.attachedToTarget", _on_attached)
            try:
                session.on(
                    "Target.receivedMessageFromTarget",
                    lambda params, _s=session:
                        self._on_child_message(_s, params))
            except Exception:
                pass
            session.send("Target.setAutoAttach", {
                "autoAttach": True,
                "waitForDebuggerOnStart": True,
                "flatten": True,
                "filter": [{"type": "shared_worker"}],
            })
        except Exception as exc:
            self.errors.append("shared-worker attach: %s" % exc)

    # -- page injection ------------------------------------------------

    def ensure_page(self, page):
        """Synchronously inject ``page`` once; raise on failure.

        Repeat calls for an already-ensured page return False and
        register nothing (H1 single registration).
        """
        if id(page) in self._ensured:
            return False
        session = self.context.new_cdp_session(page)
        self._sessions.append(session)
        session.send("Page.enable")
        registration = session.send(
            "Page.addScriptToEvaluateOnNewDocument",
            {"source": self.script}) or {}
        if self._ua_params is not None:
            session.send("Emulation.setUserAgentOverride",
                         self._ua_params)
        # Child realms: pause workers/SW/OOPIF before their scripts
        # run. Failure here is recorded, not fatal to the page
        # identity, but surfaces in identity health.
        try:
            if hasattr(session, "on"):
                session.on(
                    "Target.attachedToTarget",
                    lambda params, _s=session:
                        self._on_child_attached(_s, params))
                session.on(
                    "Target.receivedMessageFromTarget",
                    lambda params, _s=session:
                        self._on_child_message(_s, params))
            session.send("Target.setAutoAttach", {
                "autoAttach": True,
                "waitForDebuggerOnStart": True,
                "flatten": False,
            })
        except Exception as exc:
            self.errors.append("auto-attach: %s" % exc)
        result = session.send("Runtime.evaluate", {
            "expression": self.script, "returnByValue": True})
        if result.get("exceptionDetails"):
            raise RuntimeError(
                "identity script threw: %s"
                % str(result["exceptionDetails"])[:300])
        self._ensured[id(page)] = {
            "session": session,
            "script_id": registration.get("identifier"),
            "page": page,
        }
        self.injected_pages += 1
        return True

    def reinject(self, page):
        """Re-evaluate identity in the current document only.

        No new document_start registration (H1); identity.js is
        idempotent, so this repairs a document that loaded before
        registration without stacking noise proxies.
        """
        entry = self._ensured.get(id(page))
        if entry is None:
            return self.ensure_page(page)
        result = entry["session"].send("Runtime.evaluate", {
            "expression": self.script, "returnByValue": True})
        if result.get("exceptionDetails"):
            raise RuntimeError(
                "identity script threw: %s"
                % str(result["exceptionDetails"])[:300])
        return True

    def _on_new_page(self, page):
        try:
            self.ensure_page(page)
        except Exception as exc:
            # Loud, recorded, surfaced via identity health — the old
            # code swallowed this and launched with host identity.
            log.error("[INJECT] profile=%r page injection failed: %s",
                      self.persona.get("name"), exc)
            self.errors.append("page: %s" % exc)


def install_consolidated_injection(context, persona: dict):
    """Install the consolidated script on a Patchright context.

    Delivery (verified live on Chromium 153): Patchright disables
    Playwright's init-script mechanism and ``page.evaluate`` runs in
    an isolated world, so neither reaches page scripts. What works
    is CDP directly: ``Page.enable`` +
    ``Page.addScriptToEvaluateOnNewDocument`` registers the script
    for document_start in the main world of every frame (without
    ``Page.enable`` the registration is silently inert), plus
    ``Emulation.setUserAgentOverride`` for native Client Hints,
    plus ``Target.setAutoAttach`` for worker/service-worker/OOPIF
    realms (H2/H5). The JS blob worker wrap is disabled on this
    path -- native worker semantics are preserved.

    Existing pages are injected SYNCHRONOUSLY before this returns
    (the barrier); future pages via the ``page`` event, with
    failures recorded on the handle. Raises when the persona cannot
    build an identity script or every existing page fails — launch
    must not proceed silently with host identity (A7).
    """
    from src.fingerprint.spoofer import build_worker_prelude
    script = build_consolidated_script(persona, worker_wrap=False)
    try:
        prelude = build_worker_prelude(persona)
    except Exception as exc:
        # Never silently launch with host worker identity (F20).
        raise RuntimeError(
            "worker identity prelude failed to build: %s" % exc)
    handle = InjectionHandle(context, persona, script,
                             worker_prelude=prelude)
    existing = []
    try:
        existing = list(context.pages)
    except Exception as exc:
        handle.errors.append("pages: %s" % exc)
    failures = 0
    for page in existing:
        try:
            handle.ensure_page(page)
        except Exception as exc:
            failures += 1
            log.error("[INJECT] profile=%r existing-page injection "
                      "failed: %s", persona.get("name"), exc)
            handle.errors.append("existing-page: %s" % exc)
    if existing and failures == len(existing):
        raise RuntimeError(
            "identity injection failed on every page: %s"
            % "; ".join(handle.errors))
    try:
        context.on("page", handle._on_new_page)
    except Exception as exc:
        handle.errors.append("page-event: %s" % exc)
        raise RuntimeError(
            "identity injection could not subscribe to new pages: %s"
            % exc)
    return handle


_READBACK_JS = """async () => {
  const uaData = navigator.userAgentData || null;
  let timezone = null, intlLocale = null, numberLocale = null;
  let intlExplicit = null;
  try {
    const o = Intl.DateTimeFormat().resolvedOptions();
    timezone = o.timeZone; intlLocale = o.locale;
    numberLocale = Intl.NumberFormat().resolvedOptions().locale;
    const ex = new Intl.DateTimeFormat('fr-FR', {timeZone: 'UTC'})
      .resolvedOptions();
    intlExplicit = ex.locale + '|' + ex.timeZone;
  } catch (e) { timezone = 'error:' + e.message; }
  const glInfo = (kind) => {
    try {
      const gl = document.createElement('canvas').getContext(kind);
      const ext = gl && gl.getExtension('WEBGL_debug_renderer_info');
      if (!ext) return [null, null];
      return [gl.getParameter(ext.UNMASKED_VENDOR_WEBGL),
              gl.getParameter(ext.UNMASKED_RENDERER_WEBGL)];
    } catch (e) { return [null, null]; }
  };
  const [webglVendor, webglRenderer] = glInfo('webgl');
  const [webgl2Vendor, webgl2Renderer] = glInfo('webgl2');
  let canvasHash = null, canvasHash2 = null;
  try {
    const c = document.createElement('canvas');
    c.width = 240; c.height = 60;
    const ctx = c.getContext('2d');
    ctx.font = '14px Arial';
    ctx.fillText('identity-readback', 4, 24);
    ctx.fillStyle = '#369'; ctx.fillRect(10, 32, 80, 18);
    const hash = () => {
      const data = ctx.getImageData(0, 0, 240, 60).data;
      let h = 2166136261;
      for (let i = 0; i < data.length; i += 7) {
        h ^= data[i]; h = Math.imul(h, 16777619);
      }
      return (h >>> 0).toString(16);
    };
    canvasHash = hash();
    const img = ctx.getImageData(0, 0, 240, 60);
    ctx.putImageData(img, 0, 0);
    canvasHash2 = hash();
  } catch (e) {}
  const fontCheck = (name) => {
    try { return document.fonts.check('12px "' + name + '"'); }
    catch (e) { return null; }
  };
  let uaHighEntropy = null;
  try {
    if (uaData && uaData.getHighEntropyValues) {
      const he = await uaData.getHighEntropyValues(
        ['platformVersion', 'architecture', 'uaFullVersion',
         'fullVersionList']);
      uaHighEntropy = {
        platformVersion: he.platformVersion,
        architecture: he.architecture,
        uaFullVersion: he.uaFullVersion,
        fullVersionList: (he.fullVersionList || []).map(
          (b) => b.brand + '/' + b.version),
      };
    }
  } catch (e) {}
  let iframeIdentity = null;
  try {
    const frame = document.createElement('iframe');
    frame.style.display = 'none';
    document.body.appendChild(frame);
    const w = frame.contentWindow;
    iframeIdentity = {
      userAgent: w.navigator.userAgent,
      platform: w.navigator.platform,
      language: w.navigator.language,
    };
    frame.remove();
  } catch (e) {}
  let workerIdentity = null;
  try {
    workerIdentity = await new Promise((resolve) => {
      const src = "const c=new OffscreenCanvas(32,32);"
        + "let v=null,r=null;try{const gl=c.getContext('webgl');"
        + "const ext=gl&&gl.getExtension("
        + "'WEBGL_debug_renderer_info');"
        + "if(ext){v=gl.getParameter(ext.UNMASKED_VENDOR_WEBGL);"
        + "r=gl.getParameter(ext.UNMASKED_RENDERER_WEBGL);}}"
        + "catch(e){}"
        + "postMessage({userAgent:navigator.userAgent,"
        + "platform:navigator.platform,"
        + "language:navigator.language,"
        + "webglVendor:v,webglRenderer:r});";
      const worker = new Worker(URL.createObjectURL(
        new Blob([src], {type: 'text/javascript'})));
      const timer = setTimeout(() => resolve({timeout: true}), 4000);
      worker.onmessage = (e) => {
        clearTimeout(timer); worker.terminate(); resolve(e.data);
      };
      worker.onerror = (e) => {
        clearTimeout(timer);
        resolve({error: String(e.message || e)});
      };
    });
  } catch (e) { workerIdentity = {error: String(e)}; }
  let battery = null;
  try {
    if (navigator.getBattery) {
      const b = await navigator.getBattery();
      battery = {charging: b.charging, level: b.level};
    }
  } catch (e) {}
  return {
    userAgent: navigator.userAgent,
    platform: navigator.platform,
    vendor: navigator.vendor,
    maxTouchPoints: navigator.maxTouchPoints,
    hardwareConcurrency: navigator.hardwareConcurrency,
    deviceMemory: (navigator.deviceMemory === undefined ? null
                   : navigator.deviceMemory),
    language: navigator.language,
    languages: Array.from(navigator.languages || []),
    timezone: timezone,
    intlLocale: intlLocale,
    numberLocale: numberLocale,
    intlExplicit: intlExplicit,
    screenWidth: screen.width,
    screenHeight: screen.height,
    screenAvailWidth: screen.availWidth,
    screenAvailHeight: screen.availHeight,
    colorDepth: screen.colorDepth,
    devicePixelRatio: window.devicePixelRatio,
    outerWidth: window.outerWidth,
    outerHeight: window.outerHeight,
    innerWidth: window.innerWidth,
    innerHeight: window.innerHeight,
    userAgentDataPlatform: uaData ? uaData.platform : null,
    userAgentDataBrands: uaData
      ? uaData.brands.map((b) => b.brand + '/' + b.version) : null,
    uaHighEntropy: uaHighEntropy,
    webglVendor: webglVendor,
    webglRenderer: webglRenderer,
    webgl2Vendor: webgl2Vendor,
    webgl2Renderer: webgl2Renderer,
    canvasHash: canvasHash,
    canvasHash2: canvasHash2,
    fontsCheckCalibri: fontCheck('Calibri'),
    fontsCheckHelvetica: fontCheck('Helvetica'),
    plugins: navigator.plugins
      ? Array.from(navigator.plugins).map((pl) => pl.name) : null,
    pluginsLength: navigator.plugins ? navigator.plugins.length : null,
    doNotTrack: navigator.doNotTrack,
    connectionEffectiveType: navigator.connection
      ? navigator.connection.effectiveType : null,
    connectionDownlink: navigator.connection
      ? navigator.connection.downlink : null,
    battery: battery,
    iframeIdentity: iframeIdentity,
    workerIdentity: workerIdentity,
    isSecureContext: window.isSecureContext,
    rtcPeerConnection: typeof RTCPeerConnection,
    webdriver: navigator.webdriver,
  };
}"""


def readback_probe(page, persona: dict) -> dict:
    """Read the identity ``page`` actually presents; diff vs persona.

    Returns ``{observed, drift, status, source}``. Expected values
    come from :func:`build_config` -- the presented derivation --
    not raw persona fields (M7: sparse personas false-drifted on
    hardwareConcurrency/timezone defaults). The probe covers the
    deterministic surface incl. Intl locale, colorDepth, outer
    dims and a canvas hash (observed; cross-tab stability is
    asserted by comparing probes). If CDP main-world evaluation
    fails, the isolated-world fallback is marked
    ``source="isolated-fallback"`` and can never report ``ok``
    (it reported host platform as drift / persona as ok depending
    on setup). Never raises.
    """
    source = "cdp-main-world"
    try:
        try:
            observed = _cdp_evaluate(page, "(" + _READBACK_JS + ")()")
        except Exception:
            observed = page.evaluate(_READBACK_JS)
            source = "isolated-fallback"
    except Exception as exc:
        log.error("[READBACK] profile=%r probe failed: %s",
                  persona.get("name"), exc)
        return {"observed": None, "drift": {}, "status": "failed",
                "source": source, "error": str(exc)}
    from src.fingerprint.client_hints import derive_user_agent_data
    from src.fingerprint.spoofer import build_config
    try:
        config = build_config(persona)
    except Exception as exc:
        # Never raises (F19): a persona that cannot build a config
        # is failed health, not an exception escaping the probe.
        return {"observed": observed, "drift": {
                    "config": {"expected": "buildable persona",
                               "observed": str(exc)}},
                "status": "failed", "source": source,
                "error": str(exc)}
    ua_data = derive_user_agent_data(
        persona, presented_renderer=config["webglRenderer"])
    expected = {
        "userAgent": config["userAgent"],
        "platform": config["platform"],
        "vendor": config["vendor"],
        "maxTouchPoints": 0,
        "hardwareConcurrency": config["hardwareConcurrency"],
        # Presented value is bucket-capped at 8 (A5); a stored 32
        # presenting 8 is correct, not drift.
        "deviceMemory": config["deviceMemory"],
        "language": config["language"],
        "languages": config["languages"],
        "timezone": None if persona.get("_timezone_real")
                    else config["timezone"],
        "intlLocale": config["displayLocale"],
        "numberLocale": config["displayLocale"],
        "screenWidth": config["screenWidth"],
        "screenHeight": config["screenHeight"],
        "screenAvailWidth": config["availWidth"],
        "screenAvailHeight": config["availHeight"],
        "colorDepth": config["colorDepth"],
        "devicePixelRatio": config["devicePixelRatio"],
        "outerWidth": config["outerWidth"],
        "outerHeight": config["outerHeight"],
        "userAgentDataPlatform": ua_data["platform"] if ua_data else None,
        "userAgentDataBrands": (
            ["%s/%s" % (b["brand"], b["version"]) for b in ua_data["brands"]]
            if ua_data else None),
        # webgl_mode=real presents host GPU by user choice: no drift.
        "webglVendor": config["webglVendor"]
                       if config["webglRenderer"] else None,
        "webglRenderer": config["webglRenderer"] or None,
        "doNotTrack": "1" if config["doNotTrack"] else None,
    }
    # Secure-context-only APIs (deviceMemory, userAgentData) are
    # absent on the about:blank probe page, and the injection only
    # defines them where they already exist — observed None there
    # proves nothing (false drift on Husnain's Chromium 150,
    # Dec 12 2026). Only a present-but-wrong value is drift. The
    # same applies to Intl locale on about:blank in some builds.
    _secure_context_fields = {"deviceMemory", "userAgentDataPlatform",
                              "userAgentDataBrands"}
    drift = {}
    for field, want in expected.items():
        if want is None:
            continue
        got = observed.get(field)
        if got is None and field in _secure_context_fields \
                and not observed.get("isSecureContext"):
            continue
        if got != want:
            drift[field] = {"expected": want, "observed": got}
    # Extended surface (F19): WebGL2, canvas round-trip stability,
    # explicit Intl, fonts vs persona OS, plugins brand, iframe +
    # worker identity, UAD high entropy, WebRTC disabled surface.
    if config["webglRenderer"]:
        for field in ("webgl2Vendor", "webgl2Renderer"):
            want = config["webglVendor"] if "Vendor" in field \
                else config["webglRenderer"]
            got = observed.get(field)
            if got is not None and got != want:
                drift[field] = {"expected": want, "observed": got}
    if observed.get("canvasHash") and observed.get("canvasHash2") \
            and observed["canvasHash"] != observed["canvasHash2"]:
        drift["canvasStability"] = {
            "expected": observed["canvasHash"],
            "observed": observed["canvasHash2"]}
    if observed.get("intlExplicit") not in (None, "fr-FR|UTC"):
        drift["intlExplicit"] = {"expected": "fr-FR|UTC",
                                 "observed": observed["intlExplicit"]}
    os_name = str(persona.get("os") or "").lower()
    if os_name == "windows" \
            and observed.get("fontsCheckHelvetica") is True \
            and "Helvetica" not in config["fonts"]:
        drift["fontsCheckHelvetica"] = {"expected": False,
                                        "observed": True}
    if os_name == "macos" \
            and observed.get("fontsCheckCalibri") is True \
            and "Calibri" not in config["fonts"]:
        drift["fontsCheckCalibri"] = {"expected": False,
                                      "observed": True}
    plugins = observed.get("plugins") or []
    if "Edg/" not in config["userAgent"] and any(
            "Microsoft Edge PDF" in name for name in plugins):
        drift["plugins"] = {"expected": "no Edge PDF plugin",
                            "observed": plugins}
    for realm in ("iframeIdentity", "workerIdentity"):
        sub = observed.get(realm)
        if not isinstance(sub, dict) or sub.get("timeout") \
                or sub.get("error"):
            if sub is not None:
                drift[realm] = {"expected": "identity probe",
                                "observed": sub}
            continue
        for field, want in (("userAgent", config["userAgent"]),
                            ("platform", config["platform"]),
                            ("language", config["language"])):
            if sub.get(field) != want:
                drift["%s.%s" % (realm, field)] = {
                    "expected": want, "observed": sub.get(field)}
        if realm == "workerIdentity" and config["webglRenderer"] \
                and sub.get("webglRenderer") != config["webglRenderer"]:
            drift["workerIdentity.webglRenderer"] = {
                "expected": config["webglRenderer"],
                "observed": sub.get("webglRenderer")}
    he = observed.get("uaHighEntropy")
    if ua_data and isinstance(he, dict):
        if he.get("uaFullVersion") not in (
                None, ua_data["uaFullVersion"]):
            drift["uaFullVersion"] = {
                "expected": ua_data["uaFullVersion"],
                "observed": he.get("uaFullVersion")}
        if he.get("architecture") not in (
                None, ua_data["architecture"]):
            drift["architecture"] = {
                "expected": ua_data["architecture"],
                "observed": he.get("architecture")}
    if config["webrtcDisabled"] \
            and observed.get("rtcPeerConnection") != "undefined":
        drift["rtcPeerConnection"] = {
            "expected": "undefined",
            "observed": observed.get("rtcPeerConnection")}
    if observed.get("webdriver"):
        drift["webdriver"] = {"expected": False,
                              "observed": observed.get("webdriver")}
    if source != "cdp-main-world":
        drift.setdefault("readbackSource", {
            "expected": "cdp-main-world", "observed": source})
    status = "drift" if drift else "ok"
    if drift:
        log.warning("[READBACK] profile=%r drift: %s",
                    persona.get("name"), drift)
    return {"observed": observed, "drift": drift, "status": status,
            "source": source}


def verify_identity(page, persona, handle=None) -> dict:
    """Barrier verification: ensure once, read back, repair once.

    Called by the engine BEFORE startup-tab navigation. Drift
    repair re-evaluates the identity in the current document only
    (``handle.reinject``) -- it never re-registers document_start
    (H1: verify used to ensure again and stack canvas noise).
    Persistent drift is returned as health ``status="drift"``.
    """
    errors = list(handle.errors) if handle is not None else []
    if handle is not None:
        try:
            handle.ensure_page(page)  # no-op when already ensured
        except Exception as exc:
            errors.append("ensure: %s" % exc)
    health = readback_probe(page, persona)
    if health["status"] == "drift" and handle is not None:
        try:
            handle.reinject(page)
            health = readback_probe(page, persona)
            if health["status"] != "ok":
                errors.append("drift persisted after re-injection")
        except Exception as exc:
            errors.append("re-inject: %s" % exc)
    # Child-target errors may have arrived during the probe.
    if handle is not None:
        for err in handle.errors:
            if err not in errors:
                errors.append(err)
    health["errors"] = errors
    if errors and health["status"] == "ok":
        health["status"] = "drift"
        health.setdefault("drift", {})["injection"] = {
            "expected": "no injection errors", "observed": errors}
    return health
