"""Profile health checker: consistency validation + best-effort network/detection probes."""

import src._vendor  # noqa: F401  (must stay first: keeps vendored deps importable)

import re
import threading

_IPv4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_NETWORK_BUDGET_S = 25
_GOTO_TIMEOUT_MS = 20000
_IP_CHECK_URL = "https://browserleaks.com/ip"

# Detection harness: third-party bot/fingerprint test sites. Each leg is
# best-effort inside its own thread budget; parsing is heuristic (see
# src/health/detectors.py) because these pages are JS-heavy and their
# markup changes often.
_DETECTION_BUDGET_S = 20
_DETECTION_GOTO_TIMEOUT_MS = 15000
_DETECTION_SITES = (
    ("creepjs", "https://abrahamjuliot.github.io/creepjs/", "parse_creepjs"),
    ("pixelscan", "https://pixelscan.net/", "parse_pixelscan"),
)

# verdict -> weight used in the detection part of the score.
_VERDICT_WEIGHTS = {
    "clean": 1.0,
    "unknown": 0.0,  # M6: unknown detection earns nothing
    "suspicious": 0.25,
    "bot": 0.0,
}
# Phase 3 / B13: no detection verdict = 0 detection points and an
# explicit "unknown" basis — the old neutral 15/30 let a fully
# failed health check score meaningfully.
_DETECTION_NEUTRAL = 0.0

def _engine_for(persona):
    """The persona's OWN engine (improvement #25).

    Health's live legs used to hard-wire the Camoufox launcher, so a
    Patchright profile was health-checked in Firefox. Dispatch on
    ``persona["engine"]`` like every other surface.
    """
    from src.engines import get_engine
    engine_name = "camoufox"
    if isinstance(persona, dict):
        engine_name = persona.get("engine") or "camoufox"
    return get_engine(engine_name)


def _acquire_health_lock(persona):
    """Per-profile lock for a health probe launch (Lane F).

    Returns the lock, or None when the persona has no name. Raises
    ProfileLockedError when another surface holds the profile — a
    health probe must never open a second browser on a live dir.
    Acquired inside the probe worker thread so a probe that outlives
    its join budget keeps holding the lock until it really closes.
    """
    name = persona.get("name") if isinstance(persona, dict) else None
    if not name:
        return None
    from src.profiles.locks import acquire_profile_lock
    return acquire_profile_lock(
        name, owner="health",
        engine=(persona.get("engine") or "camoufox"))


def _skip_reason(engine_name):
    return ("%s browser binary not installed; run setup_browser.py first"
            % engine_name)


def _extract_ipv4(text):
    """Return the first public IPv4 address in text, else None.

    Phase 3 / B13: private/loopback/reserved addresses are skipped
    (page chrome/examples), so the exit-IP claim is a public IP.
    """
    for match in _IPv4_RE.finditer(text or ""):
        octets = [int(o) for o in match.group(1).split(".")]
        if not all(0 <= o <= 255 for o in octets):
            continue
        a, b = octets[0], octets[1]
        if a in (0, 10, 127) or (a == 172 and 16 <= b <= 31) \
                or (a == 192 and b == 168) or (a == 169 and b == 254) \
                or (a == 100 and 64 <= b <= 127) or a >= 224:
            continue
        return match.group(1)
    return None


class HealthChecker:
    """Checks a profile persona for fingerprint consistency and network health.

    The consistency part always runs via the engine-aware
    :func:`src.fingerprints.validator.validate` (dispatches on the
    profile's ``engine`` field).
    The network part is best-effort: a headless launch + one page visit inside
    a hard overall timeout. Any failure there is recorded, never raised.
    The detection part visits third-party bot/fingerprint test sites
    (CreepJS, Pixelscan) in the same best-effort pattern and parses the
    rendered pages heuristically; failures are recorded, never raised.
    """

    network_budget_s = _NETWORK_BUDGET_S
    detection_budget_s = _DETECTION_BUDGET_S
    # M14: one live probe per profile at a time. A worker that
    # outlives its budget (launch hang) stays registered so repeat
    # checks report exit_unconfirmed instead of piling up browsers
    # on the same profile lock.
    _inflight = {}
    _inflight_lock = threading.Lock()

    def check(self, persona):
        """Run all health checks for a persona dict.

        Returns {'profile', 'consistency', 'network', 'detection', 'score'}.

        Score formula (0-100, 1 decimal):
            consistency_part = 60 * (passed / total consistency checks)
            detection_part   = 30 * (average over attempted detection
                               sites of: clean=1.0, suspicious=0.25,
                               bot=0.0, unknown=0.0; unknown earns NO
                               points and is not "measured"; if no site
                               produced a known verdict, detection_part
                               = 0 and score_basis says unknown)
            network_part     = 10 if network status == 'ok' else 0
            score = round(consistency_part + detection_part + network_part,
                          1), floored at 0.
        """
        results = self._run_consistency(persona)
        total = len(results)
        passed = sum(1 for r in results if isinstance(r, dict) and r.get("passed"))
        failed = total - passed
        consistency = {
            "total": total,
            "passed": passed,
            "failed": failed,
            "failures": [r for r in results
                         if not (isinstance(r, dict) and r.get("passed"))],
        }
        network, detection = self._run_live_checks(persona)
        wire = self._run_wire_checks_budgeted(persona)
        score = self._compute_score(consistency, network, detection)
        known_legs = sum(
            1 for k in ("creepjs", "pixelscan")
            if isinstance(detection.get(k), dict)
            and detection[k].get("status") == "ok"
            and detection[k].get("verdict") in
            ("clean", "suspicious", "bot"))
        detection_known = known_legs == 2
        name = persona.get("name") if isinstance(persona, dict) else None
        return {
            "profile": name,
            "consistency": consistency,
            "network": network,
            "detection": detection,
            "wire": wire,
            "score": score,
            # Honest basis (B13): unknown detection is labelled, and
            # contributes 0 — never a neutral gift.
            "score_basis": {
                "detection": ("measured" if detection_known else
                              "partially measured (unknown legs "
                              "score 0)" if known_legs else
                              "unknown (0 points)"),
                "network": network.get("status"),
            },
        }

    @staticmethod
    def _compute_score(consistency, network, detection):
        """Score 0-100 (1 decimal) per the formula in check()'s docstring."""
        total = consistency.get("total", 0) or 0
        passed = consistency.get("passed", 0) or 0
        consistency_part = 60.0 * passed / total if total else 0.0
        weights = []
        if isinstance(detection, dict):
            for key in ("creepjs", "pixelscan"):
                leg = detection.get(key)
                if isinstance(leg, dict) and leg.get("status") == "ok":
                    weight = _VERDICT_WEIGHTS.get(leg.get("verdict"))
                    if weight is not None:
                        weights.append(weight)
        detection_part = (30.0 * sum(weights) / len(weights)
                          if weights else _DETECTION_NEUTRAL)
        network_part = 10.0 if network.get("status") == "ok" else 0.0
        return round(max(0.0, consistency_part + detection_part
                         + network_part), 1)

    @classmethod
    def _run_wire_checks_budgeted(cls, persona, budget_s=12.0):
        """Wire checks under a hard budget (M14): they used to run
        sequentially after the live legs with no overall bound."""
        outcome = {}
        worker = threading.Thread(
            target=lambda: outcome.__setitem__(
                "wire", cls._run_wire_checks(persona)), daemon=True)
        worker.start()
        worker.join(timeout=budget_s)
        if worker.is_alive():
            return [{"check": "wire", "passed": False,
                     "detail": "wire checks timed out after %ss "
                               "(exit unconfirmed)" % budget_s}]
        return outcome.get("wire") or [
            {"check": "wire", "passed": False,
             "detail": "wire checks produced no result"}]

    @staticmethod
    def _run_wire_checks(persona):
        """DNS-leak + TLS-profile wire checks (Worker B integration).

        Grades the wire, not the config: confirms DNS exits via the proxy
        and our TLS handshake matches the engine's browser profile.
        Fail-closed and exception-safe: a wire problem never crashes the
        health check; results are informational (not in the score).
        """
        try:
            from src.fingerprint import wire_checks as wc
        except Exception as exc:
            return [{"check": "wire-available", "passed": False,
                     "detail": "wire_checks unavailable: %s" % exc}]
        proxy = persona.get("proxy") if isinstance(persona, dict) else None
        engine = persona.get("engine") if isinstance(persona, dict) else None
        out = []
        # Short timeouts: health checks must stay snappy in the dashboard.
        try:
            out.append(wc.dns_leak_check(proxy, timeout=8))
        except Exception as exc:
            out.append({"check": "dns-leak", "passed": False,
                        "detail": "error: %s" % exc})
        try:
            out.append(wc.tls_profile_check(
                proxy, profile=wc.profile_for_engine(engine), timeout=10))
        except Exception as exc:
            out.append({"check": "tls-profile", "passed": False,
                        "detail": "error: %s" % exc})
        return out

    def _run_consistency(self, persona):
        """Run the engine-aware validator; synthesize a failure if unavailable.

        :func:`src.fingerprints.validator.validate` dispatches on
        ``persona['engine']``: the Chromium check set for patchright
        profiles, the 27 Firefox checks otherwise.
        """
        try:
            from src.fingerprints.validator import validate
        except Exception as exc:
            return [{"check": "validator-available", "passed": False,
                     "detail": "validator module unavailable: %s" % exc}]
        try:
            results = validate(persona)
        except Exception as exc:
            return [{"check": "validator-run", "passed": False,
                     "detail": "validator raised: %s" % exc}]
        if not isinstance(results, list):
            return [{"check": "validator-result", "passed": False,
                     "detail": "validator returned a non-list result"}]
        return results

    def _run_live_checks(self, persona):
        """Network + detection legs in ONE headless launch (B13).

        Previously three sequential launches, each abandonable on
        budget timeout while still holding the profile lock/browser
        (the next leg then failed on the lock). Now: one worker, one
        lock, one browser; on budget timeout the owned process tree
        is graduated-terminated and the worker joined with grace —
        ``exit_unconfirmed`` is reported honestly if it survives.
        Returns ``(network, detection)``.
        """
        skipped_detection = {}
        try:
            engine = _engine_for(persona)
        except Exception as exc:
            reason = ("launcher unavailable: %s" % exc)[:200]
            for name, _url, _parser in _DETECTION_SITES:
                skipped_detection[name] = {"status": "skipped",
                                           "reason": reason}
            return ({"status": "skipped", "reason": reason},
                    skipped_detection)
        try:
            if not engine.binary_present():
                reason = _skip_reason(engine.name)
                for name, _url, _parser in _DETECTION_SITES:
                    skipped_detection[name] = {"status": "skipped",
                                               "reason": reason}
                return ({"status": "skipped", "reason": reason},
                        skipped_detection)
        except Exception as exc:
            reason = ("binary check failed: %s" % exc)[:200]
            for name, _url, _parser in _DETECTION_SITES:
                skipped_detection[name] = {"status": "skipped",
                                           "reason": reason}
            return ({"status": "skipped", "reason": reason},
                    skipped_detection)
        outcome = {}
        budget = self.network_budget_s + self.detection_budget_s
        profile_name = (persona.get("name")
                        if isinstance(persona, dict) else None)
        with HealthChecker._inflight_lock:
            previous = HealthChecker._inflight.get(profile_name)
            if profile_name and previous is not None \
                    and previous.is_alive():
                reason = ("previous live health check for this "
                          "profile is still running (exit "
                          "unconfirmed); not starting another")
                detection = {name: {"status": "error",
                                    "reason": reason}
                             for name, _u, _p in _DETECTION_SITES}
                return ({"status": "error", "reason": reason,
                         "exit_unconfirmed": True}, detection)
            worker = threading.Thread(
                target=self._probe_live,
                args=(engine.launch_profile, persona, outcome),
                daemon=True)
            if profile_name:
                HealthChecker._inflight[profile_name] = worker
        worker.start()
        worker.join(timeout=budget)
        if worker.is_alive():
            # Kill/await the worker's browser tree instead of
            # abandoning it holding the lock (B13).
            exit_unconfirmed = True
            tree = outcome.get("tree")
            if tree is None and outcome.get("browser") is not None:
                try:
                    from src.profiles.lifecycle import (
                        capture_process_tree)
                    tree = capture_process_tree(outcome["browser"])
                except Exception:
                    tree = None
            if tree is not None and not tree.uncertain:
                try:
                    tree.finish(grace_s=2.0)
                except Exception:
                    pass
            worker.join(timeout=5.0)
            exit_unconfirmed = worker.is_alive()
            reason = ("live check timed out after %ss%s"
                      % (budget,
                         "; browser exit unconfirmed"
                         if exit_unconfirmed else ""))
            detection = {name: {"status": "error", "reason": reason}
                         for name, _u, _p in _DETECTION_SITES}
            return ({"status": "error", "reason": reason,
                     "exit_unconfirmed": exit_unconfirmed},
                    detection)
        network = outcome.get("network") or {
            "status": "error", "reason": "live check produced no result"}
        detection = outcome.get("detection") or {
            name: {"status": "error",
                   "reason": "live check produced no result"}
            for name, _u, _p in _DETECTION_SITES}
        return network, detection

    # Back-compat wrappers (single-leg callers/tests).
    def _run_network_check(self, persona):
        return self._run_live_checks(persona)[0]

    def _run_detection_check(self, persona):
        return self._run_live_checks(persona)[1]

    @staticmethod
    def _probe_live(launch_profile, persona, outcome):
        """Worker: one launch, network leg then detection legs."""
        browser = None
        lock = None
        try:
            from src.health.detectors import parse_creepjs, parse_pixelscan
            parsers = {"parse_creepjs": parse_creepjs,
                       "parse_pixelscan": parse_pixelscan}
            lock = _acquire_health_lock(persona)
            browser = launch_profile(
                dict(persona, _profile_lock=lock)
                if lock is not None else persona, headless=True)
            outcome["browser"] = browser
            try:
                from src.profiles.lifecycle import capture_process_tree
                outcome["tree"] = capture_process_tree(browser)
            except Exception:
                outcome["tree"] = None
            page = browser.page
            # Network leg: ok REQUIRES a public exit IP (B13).
            try:
                page.goto(_IP_CHECK_URL, timeout=_GOTO_TIMEOUT_MS)
                ip = _extract_ipv4(page.content())
                if ip:
                    outcome["network"] = {"status": "ok", "ip": ip,
                                          "page_reached": True}
                else:
                    outcome["network"] = {
                        "status": "error", "ip": None,
                        "page_reached": True,
                        "reason": "IP page loaded but no public "
                                  "exit IP found"}
            except Exception as exc:
                outcome["network"] = {"status": "error",
                                      "reason": str(exc)[:200]}
            if getattr(browser, "relay_dead_reason", None):
                outcome["network"] = {
                    "status": "error",
                    "reason": browser.relay_dead_reason}
            outcome["network"]["proxy_status"] = getattr(
                browser, "proxy_status", None)
            # Detection legs on the same browser/page.
            detection = {}
            for name, url, parser_name in _DETECTION_SITES:
                try:
                    page.goto(url, timeout=_DETECTION_GOTO_TIMEOUT_MS)
                    # M6: detection pages are JS-heavy; reading
                    # immediately after goto parses to "unknown".
                    # Settle (bounded, best-effort) before reading.
                    try:
                        page.wait_for_load_state(
                            "networkidle", timeout=5000)
                    except Exception:
                        pass
                    try:
                        page.wait_for_timeout(2000)
                    except Exception:
                        pass
                    parsed = parsers[parser_name](page.content())
                    leg = {"status": "ok"}
                    if isinstance(parsed, dict):
                        leg["verdict"] = parsed.get("verdict", "unknown")
                        leg["signals"] = parsed.get("signals", [])
                    else:
                        leg["verdict"] = "unknown"
                        leg["signals"] = []
                    detection[name] = leg
                except Exception as exc:
                    detection[name] = {"status": "error",
                                       "reason": str(exc)[:200]}
            outcome["detection"] = detection
        except Exception as exc:
            outcome.setdefault("network", {
                "status": "error", "reason": str(exc)[:200]})
            outcome.setdefault("detection", {
                name: {"status": "error", "reason": str(exc)[:200]}
                for name, _u, _p in _DETECTION_SITES})
        finally:
            if browser is not None:
                from src.profiles.lifecycle import close_and_confirm
                close_and_confirm(browser, lock=lock,
                                  label="health probe")
            elif lock is not None:
                lock.release()

    @staticmethod
    def _probe_detection_site(launch_profile, persona, url, parser, outcome):
        """Worker body: launch headless, visit the site, parse content."""
        browser = None
        lock = None
        try:
            lock = _acquire_health_lock(persona)
            browser = launch_profile(
                dict(persona, _profile_lock=lock)
                if lock is not None else persona, headless=True)
            page = browser.page
            page.goto(url, timeout=_DETECTION_GOTO_TIMEOUT_MS)
            html = page.content()
            parsed = parser(html)
            outcome["result"] = {"status": "ok"}
            if isinstance(parsed, dict):
                outcome["result"]["verdict"] = parsed.get("verdict", "unknown")
                outcome["result"]["signals"] = parsed.get("signals", [])
            else:
                outcome["result"]["verdict"] = "unknown"
                outcome["result"]["signals"] = []
        except Exception as exc:
            outcome["result"] = {"status": "error",
                                 "reason": str(exc)[:200]}
        finally:
            if browser is not None:
                from src.profiles.lifecycle import close_and_confirm
                close_and_confirm(browser, lock=lock,
                                  label="health probe")
            elif lock is not None:
                lock.release()

    @staticmethod
    def _probe_browser(launch_profile, persona, outcome):
        """Worker body: launch headless, visit the IP page, record the result."""
        browser = None
        lock = None
        try:
            lock = _acquire_health_lock(persona)
            browser = launch_profile(
                dict(persona, _profile_lock=lock)
                if lock is not None else persona, headless=True)
            page = browser.page
            page.goto(_IP_CHECK_URL, timeout=_GOTO_TIMEOUT_MS)
            html = page.content()
            ip = _extract_ipv4(html)
            outcome["result"] = (
                {"status": "ok", "ip": ip, "page_reached": True}
                if ip else
                {"status": "error", "ip": None, "page_reached": True,
                 "reason": "IP page loaded but no public exit IP found"})
        except Exception as exc:
            outcome["result"] = {"status": "error",
                                 "reason": str(exc)[:200]}
        finally:
            if browser is not None:
                from src.profiles.lifecycle import close_and_confirm
                close_and_confirm(browser, lock=lock,
                                  label="health probe")
            elif lock is not None:
                lock.release()
