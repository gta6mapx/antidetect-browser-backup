"""Warm-up runner: profile -> seed history -> launch -> execute -> close.

Original code (not upstream-derived): wires our ``ProfileManager`` to the
adapted ``ScenarioExecutor``. Improvement #25: the launch dispatches on
the persona's own engine (``get_engine``) instead of hard-wiring Camoufox,
and the offline history seeder (previously exported, never called) runs
before launch for Firefox/Camoufox profiles — ``places.sqlite`` must be
written while the browser is closed. Chromium profiles skip seeding
(different History format) and say so in the result.
"""

import src._vendor  # noqa: F401  (must be first: enables vendored imports)

import logging
import time
from typing import Any

from src.warmup.engine import ScenarioExecutor
from src.warmup.scenarios import get_scenario

logger = logging.getLogger(__name__)

# Profiles with a warmup currently running in THIS process. Guards the
# caller-held-lock path below against a second concurrent runner.
_RUNNING_PROFILES: set = set()
_RUNNING_LOCK = __import__("threading").Lock()


class WarmupRunner:
    """Runs a warm-up scenario on a named profile. Never raises from ``run``.

    Managers/launchers are injectable so tests can substitute fakes; by
    default the real ``ProfileManager`` and ``launch_profile`` are used.
    """

    def __init__(self, profile_manager=None, launch_function=None,
                 executor=None, history_seeder=None):
        """Create a runner.

        Args:
            profile_manager: Object with ``get(name) -> persona dict``;
                defaults to :class:`src.profiles.manager.ProfileManager`.
            launch_function: Callable ``(persona, headless) -> LaunchedProfile``;
                default dispatches on ``persona["engine"]`` via
                :func:`src.engines.get_engine`.
            executor: :class:`ScenarioExecutor` to use; defaults to a fresh one.
            history_seeder: Callable ``(profile_name, seed=...) -> int``;
                defaults to ``seed_profile_history`` (Firefox places).
        """
        if profile_manager is None:
            from src.profiles.manager import ProfileManager

            profile_manager = ProfileManager()
        self._profile_manager = profile_manager
        self._launch = launch_function  # None = engine dispatch at run time
        self._executor = executor or ScenarioExecutor()
        self._history_seeder = history_seeder

    def _launch_persona(self, persona, headless):
        if self._launch is not None:
            return self._launch(persona, headless=headless)
        from src.engines import get_engine
        return get_engine(persona.get("engine") or "camoufox").launch_profile(
            persona, headless=headless)

    def _seed_history(self, profile_name, persona, seed):
        """Seed offline history before launch. Returns (count, warning).

        Once-only (E14): a marker in the profile dir prevents every
        warmup stacking another 30 backdated visits. The seeding is
        fabricated history and is disclosed in the result/UI.
        """
        import os
        from src import paths as _paths
        engine_name = (persona.get("engine") or "camoufox").lower()
        if engine_name not in ("camoufox", "firefox"):
            return 0, ("history seeding skipped: %s profiles do not use "
                       "Firefox places.sqlite" % engine_name)
        marker = os.path.join(
            _paths.profile_dir(profile_name),
            ".warmup-history-seeded")
        if os.path.exists(marker):
            return 0, ("backdated-history seeding skipped: already "
                       "seeded once for this profile")
        seeder = self._history_seeder
        if seeder is None:
            from src.warmup.history import seed_profile_history
            seeder = seed_profile_history
        try:
            count = int(seeder(profile_name, seed=seed) or 0)
        except Exception as exc:
            return 0, "ERROR: history seeding failed: %s" % exc
        if not count:
            return 0, "ERROR: history seeding wrote no entries"
        try:
            os.makedirs(os.path.dirname(marker), exist_ok=True)
            with open(marker, "w", encoding="utf-8") as fh:
                fh.write("seeded once; delete to re-seed\n")
        except OSError as exc:
            # Without the marker every run re-seeds and stacks visits;
            # that is a failure, not a silent pass (F7/M5).
            return count, ("ERROR: history seeded but once-only marker "
                           "could not be written: %s" % exc)
        return count, None

    @staticmethod
    def _varied_scenario(scenario, profile_name, seed):
        """Per-profile/per-run query+URL variation (E14).

        Deep-copies the scenario and swaps google_search queries /
        open_url targets from the variant pools. Deterministic when
        ``seed`` is given (tests), otherwise profile+run random.
        """
        import copy
        import hashlib
        import random
        from src.warmup.scenarios import VARIANT_POOLS
        pool = VARIANT_POOLS.get(scenario.id) or {}
        if not pool:
            return scenario
        if seed is not None:
            rng = random.Random(
                "%s:%s" % (profile_name, seed))
        else:
            rng = random.Random(
                hashlib.sha256(
                    ("%s:%s" % (profile_name, time.time()))
                    .encode()).hexdigest())
        varied = copy.deepcopy(scenario)
        # One variant index per run so query and URL stay coherent
        # (search "headphones" -> visit headphones, not earbuds).
        variant = rng.randrange(64)
        for step in varied.steps:
            params = getattr(step, "params", None) or {}
            if "query" in params and pool.get("queries"):
                params["query"] = pool["queries"][
                    variant % len(pool["queries"])]
            # Only open_url targets vary; a watch_youtube URL is the
            # video/results page the step must play, not a variant slot.
            if step.action == "open_url" and "url" in params \
                    and pool.get("urls"):
                params["url"] = pool["urls"][variant % len(pool["urls"])]
                # Lane B: the rest of the pool becomes fallback
                # sites (shuffled per run) so one blocked/down site
                # no longer fails the step and its dependent
                # scroll/dwell/cookie steps with it.
                fallbacks = [u for u in pool["urls"]
                             if u != params["url"]]
                rng.shuffle(fallbacks)
                params["fallback_urls"] = fallbacks
            # Per-run duration jitter so dwell/scroll/watch timings are
            # not byte-identical across profiles (F7/M1).
            for key in ("duration_sec", "watch_seconds"):
                if isinstance(params.get(key), (int, float)):
                    params[key] = round(
                        params[key] * rng.uniform(0.8, 1.3), 2)
            for key in ("min_sec", "max_sec"):
                if isinstance(params.get(key), (int, float)):
                    params[key] = round(
                        params[key] * rng.uniform(0.8, 1.3), 2)
        # Lane8 L4: step order/timing were identical across profiles.
        # Swap adjacent dwell/scroll pairs at random (both are passive
        # browsing; navigation/watch/cookie order is preserved).
        steps = varied.steps
        i = 0
        while i + 1 < len(steps):
            if {steps[i].action, steps[i + 1].action} == \
                    {"dwell", "human_scroll"} and rng.random() < 0.5:
                steps[i], steps[i + 1] = steps[i + 1], steps[i]
                i += 2
            else:
                i += 1
        return varied

    @staticmethod
    def _acquire_lock(profile_name, engine_name):
        """Acquire the per-profile lock; (lock, error) — one is None.

        A same-process lock with owner="warmup" is the dashboard route
        holding it on our behalf (it acquires before calling run());
        treat that as caller-held instead of refusing our own caller.
        Any other live owner refuses the run.
        """
        import os
        try:
            from src.profiles.locks import (
                ProfileLockedError, acquire_profile_lock, read_lock)
        except Exception as exc:
            return None, "profile lock unavailable: %s" % exc
        try:
            return acquire_profile_lock(
                profile_name, owner="warmup",
                engine=engine_name or "camoufox"), None
        except ProfileLockedError as exc:
            try:
                info = read_lock(profile_name) or {}
            except Exception:
                info = {}
            if info.get("owner") == "warmup" \
                    and info.get("pid") == os.getpid():
                return None, None  # caller-held; caller releases
            return None, str(exc)

    def run(
        self,
        profile_name: str,
        scenario: str = "youtube",
        headless: bool = True,
        seed: int | None = None,
        progress_callback=None,
        seed_history: bool = True,
        profile_lock=None,
    ) -> dict:
        """Run the warm-up scenario on ``profile_name``.

        Args:
            profile_name: Profile name as stored in ``ProfileManager``.
            scenario: Scenario alias (``youtube``/``ecommerce``/``crypto``/``finance``)
                or a scenario id.
            headless: Launch the browser headless.
            seed: Optional executor seed for reproducible step timing.
            progress_callback: Optional ``(idx, total, label)`` reporter.
            profile_lock: An already-held profile lock (dashboard route
                acquires owner="warmup" before calling). When omitted
                the runner acquires the lock itself — CLI/API callers
                must not seed history or launch a second browser on a
                profile that is already open (F7/M5). Contract for
                other lanes: pass the held lock here, or let the
                runner take it; a same-process owner="warmup" lock is
                also recognised as caller-held for compatibility.

        Returns:
            Dict with ``profile``, ``scenario``, ``scenario_name``,
            ``steps_executed``, ``steps_ok``, ``duration_sec``,
            ``success`` and ``errors`` (list of strings). **Never raises** —
            every failure is collected into ``errors``.
        """
        started = time.monotonic()
        errors: list[str] = []
        warnings: list[str] = []
        history_seeded = 0
        proxy_status = None
        engine_name = ""
        steps_executed = 0
        steps_ok = 0
        acquired_lock = None
        added_running = False  # only the run that added the marker
        # may remove it (lane8 M2: a refused second run used to delete
        # the first run's marker, admitting a concurrent third run)
        scenario_name = ""
        scenario_id = ""

        try:
            try:
                warmup_scenario = get_scenario(scenario)
            except KeyError as exc:
                errors.append(str(exc))
                warmup_scenario = None

            persona = None
            launched = None
            if warmup_scenario is not None:
                scenario_id = warmup_scenario.id
                scenario_name = warmup_scenario.name
                try:
                    persona = self._profile_manager.get(profile_name)
                except (KeyError, LookupError) as exc:
                    errors.append("profile '%s' not found" % profile_name)
                except Exception as exc:
                    errors.append("profile lookup failed: %s" % exc)

            if persona is not None:
                engine_name = (persona.get("engine") or "camoufox").lower()
                with _RUNNING_LOCK:
                    already = profile_name in _RUNNING_PROFILES
                    if not already:
                        _RUNNING_PROFILES.add(profile_name)
                        added_running = True
                if already:
                    errors.append(
                        "warmup already running for profile '%s'"
                        % profile_name)
                    persona = None
                elif profile_lock is None:
                    try:
                        acquired_lock, lock_error = self._acquire_lock(
                            profile_name, engine_name)
                    except Exception as exc:
                        # Non-ProfileLockedError must not leak the
                        # running marker (profile stuck "already
                        # running" for the process lifetime).
                        acquired_lock, lock_error = None, (
                            "profile lock failed: %s" % exc)
                    if lock_error:
                        errors.append(lock_error)
                        persona = None
            try:
                if persona is not None:
                    if seed_history:
                        history_seeded, warning = self._seed_history(
                            profile_name, persona, seed)
                        if warning:
                            # Lane B: seeding is auxiliary (disclosed
                            # fabricated history); its failure used
                            # to land in errors and the `if not
                            # errors` gate below then skipped the
                            # launch entirely — 0 steps for a locked
                            # places.sqlite. It is a disclosed
                            # warning now; browsing always runs.
                            warnings.append(
                                warning[len("ERROR: "):]
                                if warning.startswith("ERROR: ")
                                else warning)
                    if not errors:
                        try:
                            _lock = profile_lock or acquired_lock
                            if _lock is not None:
                                persona = dict(
                                    persona, _profile_lock=_lock)
                            launched = self._launch_persona(
                                persona, headless)
                        except Exception as exc:
                            errors.append("launch failed: %s" % exc)
                            launched = None

                progress_seen = [0]

                def _counting_progress(idx, total, label):
                    progress_seen[0] = max(progress_seen[0], idx)
                    if progress_callback is not None:
                        progress_callback(idx, total, label)

                if launched is not None:
                    try:
                        executor = self._executor if seed is None else ScenarioExecutor(seed=seed)
                        outcome = executor.execute(
                            launched.page,
                            self._varied_scenario(
                                warmup_scenario, profile_name, seed),
                            progress_callback=_counting_progress
                        )
                        steps_executed = outcome.get(
                            "executed_steps", len(outcome["results"]))
                        steps_ok = sum(1 for r in outcome["results"] if r["success"])
                        for r in outcome["results"]:
                            if not r["success"]:
                                errors.append("step %d (%s) failed" % (r["step"], r["action"]))
                    except Exception as exc:
                        # Steps that started before the crash still count.
                        steps_executed = max(steps_executed, progress_seen[0])
                        errors.append("scenario execution failed: %s" % exc)
                    finally:
                        proxy_status = getattr(launched,
                                               "proxy_status", None)
                        relay_dead = getattr(launched,
                                             "relay_dead_reason", None)
                        if relay_dead:
                            errors.append(relay_dead)
                        # F11: close-and-confirm; lock released
                        # only on proven exit.
                        try:
                            from src.profiles.lifecycle import (
                                close_and_confirm)
                            if not close_and_confirm(
                                    launched,
                                    lock=acquired_lock,
                                    label="warmup '%s'"
                                    % profile_name):
                                warnings.append(
                                    "browser exit unconfirmed; "
                                    "profile lock retained")
                                errors.append(
                                    "browser exit unconfirmed")
                                acquired_lock = None
                                # caller-held lock: signal via result
                                warnings.append(
                                    "exit_unconfirmed")
                            else:
                                acquired_lock = None
                        except Exception as exc:
                            warnings.append("close failed: %s" % exc)
            finally:
                if acquired_lock is not None:
                    try:
                        acquired_lock.release()
                    except Exception:
                        pass
                if added_running:
                    with _RUNNING_LOCK:
                        _RUNNING_PROFILES.discard(profile_name)
        except Exception as exc:  # belt-and-suspenders: run() never raises
            logger.exception("warmup run crashed for %s", profile_name)
            errors.append("internal error: %s" % exc)

        return {
            "profile": profile_name,
            "scenario": scenario_id or scenario,
            "scenario_name": scenario_name,
            "steps_executed": steps_executed,
            "steps_ok": steps_ok,
            "duration_sec": round(time.monotonic() - started, 2),
            "success": bool(steps_executed) and not errors,
            "errors": errors,
            "warnings": warnings,
            "history_seeded": history_seeded,
            "history_seeding_disclosed": (
                "backdated browsing history (1-14 days) is seeded "
                "once per Camoufox profile before launch; it is "
                "fabricated, not real past browsing"
                if seed_history else
                "backdated-history seeding was off for this run"),
            "headless": headless,
            "engine": engine_name,
            "proxy_status": proxy_status,
            "exit_unconfirmed": "exit_unconfirmed" in warnings,
        }
