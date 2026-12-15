"""RPA job orchestration.

``RPAManager`` ties the recipe store (``recipes.py``) to the run engine
(``engine.py``) and the profile's own engine launcher (improvement #25:
``get_engine(persona["engine"])`` — Patchright profiles no longer launch
through Camoufox). Job state is write-through persisted to SQLite
(``job_store.py``, improvement #12): on startup stale live jobs become
``interrupted`` and can resume from their first uncompleted row.

Job lifecycle: starting -> running -> done | error | stopped, plus
``interrupted`` after a restart. A job whose page comes from our profile
launch always closes the launched profile when the worker finishes.
"""

import threading
import uuid
from datetime import datetime
from typing import Dict, Optional

from src.rpa import engine, recipes
from src.rpa.job_store import JobStore


def _now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


class RPAManager:
    """Create / run / monitor RPA recipes on our Camoufox profiles."""

    # Process-wide: DBs already stale-recovered, and job ids with a
    # live worker in this process (F7/H7 — a second RPAManager() used
    # to mark live jobs interrupted).
    _recovered_dbs: set = set()
    _live_job_ids: set = set()
    _class_lock = threading.Lock()

    def __init__(self, db_path: Optional[str] = None, job_store=None,
                 launch_function=None):
        """
        :param db_path: SQLite file for the ``rpa_recipes`` table; defaults
            to the same DB ``ProfileManager`` uses
            (``~/.antidetect-browser/profiles.db``).
        :param job_store: JobStore for persisted job state (default: one
            on ``db_path``; stale live jobs are marked interrupted here).
        :param launch_function: ``fn(persona, headless) -> launched``
            override (tests); default dispatches on the persona's engine.
        """
        self.db_path = db_path or recipes._default_db_path()
        self.job_store = job_store or JobStore(self.db_path)
        self._launch_function = launch_function
        self._jobs: Dict[str, dict] = {}
        self._stop_requested: set = set()
        self._lock = threading.Lock()
        import os
        db_key = os.path.abspath(self.db_path)
        with RPAManager._class_lock:
            first = db_key not in RPAManager._recovered_dbs
            live = set(RPAManager._live_job_ids)
        if first:
            try:
                self.job_store.mark_stale_interrupted(exclude_ids=live)
            except Exception:
                # Lane8 L7: a failed recovery must be retried by the
                # next manager, not marked done forever.
                pass
            else:
                with RPAManager._class_lock:
                    RPAManager._recovered_dbs.add(db_key)

    # ── recipes ──────────────────────────────────────────────

    def create(self, name: str, recipe_dict: dict) -> str:
        """Validate and store a recipe; return its id."""
        data = dict(recipe_dict)
        data["name"] = name
        return recipes.create_recipe(data, self.db_path)

    def list(self):
        """Return recipe metadata list."""
        return recipes.list_recipes(self.db_path)

    def get(self, recipe_id: str) -> dict:
        """Return the full recipe dict. Raises KeyError if missing."""
        return recipes.get_recipe(recipe_id, self.db_path)

    def update(self, recipe_id: str, recipe_dict: dict) -> dict:
        return recipes.update_recipe(recipe_id, recipe_dict, self.db_path)

    def delete(self, recipe_id: str) -> bool:
        return recipes.delete_recipe(recipe_id, self.db_path)

    def resolve_id(self, recipe_id_or_name: str) -> str:
        """Accept an id or a recipe name; return the id.

        Exact id matches win over names (F7/L6: a recipe named like
        another's id used to shadow it); ambiguous names raise
        ValueError. Raises KeyError when nothing matches.
        """
        recipes = self.list()
        for r in recipes:
            if r["id"] == recipe_id_or_name:
                return r["id"]
        matches = [r["id"] for r in recipes
                   if r["name"] == recipe_id_or_name]
        if len(matches) > 1:
            raise ValueError(
                "recipe name %r is ambiguous (%d recipes); use an id"
                % (recipe_id_or_name, len(matches)))
        if matches:
            return matches[0]
        raise KeyError(recipe_id_or_name)

    # ── jobs ─────────────────────────────────────────────────

    def run(self, recipe_id: str, profile_name: str,
            data_path: Optional[str] = None, headless: bool = True,
            start_row: int = 1, job_id: Optional[str] = None) -> str:
        """Start a recipe run on a profile's browser. Returns the job id.

        The profile is launched via its own engine inside a daemon worker
        thread; the engine drives the injected page (no separate browser
        launch — the upstream stock-Chromium path is bypassed).
        ``start_row`` resumes mid-data-file; ``job_id`` reuses an existing
        (interrupted) job's id so its persisted record continues.
        """
        recipe = self.get(recipe_id)  # KeyError if missing — fail before launch
        # Validate the profile synchronously (F7/M10): a typo used to
        # become an async job error instead of a refusal.
        from src.profiles.manager import ProfileManager
        try:
            ProfileManager(self.db_path).get(profile_name)
        except KeyError:
            raise KeyError("profile not found: %r" % profile_name)
        job_id = job_id or uuid.uuid4().hex[:12]
        if any(c in str(job_id) for c in ("/", "\\", "\x00")):
            raise ValueError("job_id must not contain path separators")
        with self._lock:
            existing = self._jobs.get(job_id)
            if existing and existing.get("status") in (
                    "starting", "running", "stopping"):
                raise ValueError("job %s is already running" % job_id)
        with RPAManager._class_lock:
            if job_id in RPAManager._live_job_ids:
                raise ValueError("job %s is already running" % job_id)
            RPAManager._live_job_ids.add(job_id)
        try:
            self.job_store.create(
                job_id, recipe_id=recipe_id,
                recipe_name=recipe.get("name", ""),
                profile_name=profile_name,
                data_path=data_path, headless=headless,
                start_row=start_row)
            with self._lock:
                self._jobs[job_id] = {
                    "job_id": job_id,
                    "recipe_id": recipe_id,
                    "recipe_name": recipe.get("name", ""),
                    "profile_name": profile_name,
                    "status": "starting",
                    "started_at": _now_iso(),
                    "ended_at": None,
                }
                self._prune_jobs_locked()
            t = threading.Thread(
                target=self._run_worker,
                args=(job_id, recipe, profile_name, data_path,
                      headless, start_row),
                name=f"rpa-{job_id}",
                daemon=True,
            )
            t.start()
        except Exception:
            # Lane8 L7: never leak the live-id / job record when
            # store creation or thread start fails.
            with RPAManager._class_lock:
                RPAManager._live_job_ids.discard(job_id)
            with self._lock:
                self._jobs.pop(job_id, None)
            raise
        return job_id

    def _prune_jobs_locked(self):
        """Bound retained finished jobs (F7/M6). Caller holds _lock."""
        finished = [j for j, r in self._jobs.items()
                    if r.get("status") in ("done", "error", "stopped",
                                           "interrupted")]
        excess = len(self._jobs) - 100
        for job_id in finished[:max(0, excess)]:
            self._jobs.pop(job_id, None)
            self._stop_requested.discard(job_id)

    def _run_worker(self, job_id: str, recipe: dict, profile_name: str,
                    data_path: Optional[str], headless: bool,
                    start_row: int = 1):
        launched = None
        profile_lock = None
        try:
            # Lazy imports: launching needs the browser stack, which must
            # never load at module import time (matches src/cli.py style).
            from src.profiles.manager import ProfileManager

            with self._lock:
                rec = self._jobs.get(job_id)
                if rec is not None:
                    rec["status"] = "running"

            try:
                persona = ProfileManager(self.db_path).get(profile_name)
            except KeyError:
                raise RuntimeError(f"profile not found: {profile_name!r}")

            # Per-profile lock (Lane F): an RPA job launches its own
            # browser on the profile dir — refuse if another surface
            # (GUI/drive/sync/health) already holds it, and hold the
            # lock until the browser is closed below.
            from src.profiles.locks import (
                ProfileLockedError, acquire_profile_lock)
            try:
                profile_lock = acquire_profile_lock(
                    profile_name, owner="rpa",
                    engine=persona.get("engine") or "camoufox")
            except ProfileLockedError as exc:
                raise RuntimeError(str(exc))
            persona = dict(persona, _profile_lock=profile_lock)
            engine.register_job_store(job_id, self.job_store)
            engine.append_log(job_id, f"🚀 Launching profile '{profile_name}'...")
            if self._launch_function is not None:
                launched = self._launch_function(persona, headless=headless)
            else:
                # Improvement #25: the profile's OWN engine launches it.
                from src.engines import get_engine
                launched = get_engine(
                    persona.get("engine") or "camoufox").launch_profile(
                        persona, headless=headless)
            engine.append_log(job_id, "✓ Profile launched — handing page to the engine.")
            # Lane8 M5: re-apply a stop requested during launch.
            with self._lock:
                if job_id in self._stop_requested:
                    engine.request_stop(job_id)
            # Heartbeat so another process can tell this job is live
            # (lane8 L7 stale-recovery).
            _hb_stop = threading.Event()

            def _heartbeat():
                while not _hb_stop.wait(30):
                    try:
                        self.job_store.heartbeat(job_id)
                    except Exception:
                        pass
            _hb = threading.Thread(target=_heartbeat, daemon=True,
                                   name="rpa-hb-%s" % job_id)
            _hb.start()
            try:
                # The key integration: our profile page is injected,
                # so the engine skips its own browser launch/teardown.
                engine.run_job(job_id, recipe, data_path,
                               start_row=start_row,
                               page=launched.page,
                               job_store=self.job_store)
            finally:
                _hb_stop.set()
            # Lane8 M6: promotion is isolated — it can only log, never
            # overwrite a completed run's status/summary with error,
            # and never promotes from a stopped/failed run.
            try:
                final = engine.get_status(job_id)
                if final == "done":
                    self._promote_repairs(job_id, recipe)
                elif engine.get_repair_patches(job_id):
                    engine.append_log(
                        job_id,
                        "🩹 repair patches NOT promoted: job ended "
                        "%s (promotion only after a clean done)" % final)
            except Exception as exc:
                engine.append_log(
                    job_id,
                    "⚠ repair promotion failed (job result "
                    "unchanged): %s" % exc)

        except Exception as exc:
            engine.append_log(job_id, f"💥 RPA manager error: {exc}")
            engine.set_status(job_id, "error")
            engine.set_summary(job_id, {"error": str(exc)})
        finally:
            if launched is not None:
                # Phase 3 / B3: relay/upstream verdict on the job.
                with self._lock:
                    rec = self._jobs.get(job_id)
                    if rec is not None:
                        rec["proxy_status"] = getattr(
                            launched, "proxy_status", None)
                        rec["proxy_error"] = getattr(
                            launched, "proxy_error", None)
                        if getattr(launched,
                                   "relay_dead_reason", None):
                            rec["proxy_error"] = \
                                launched.relay_dead_reason
                # F11: lock released only on proven exit.
                try:
                    from src.profiles.lifecycle import (
                        close_and_confirm)
                    if not close_and_confirm(
                            launched, lock=profile_lock,
                            label="rpa profile '%s'" % profile_name):
                        engine.append_log(
                            job_id, "⚠ browser exit unconfirmed; "
                            "profile lock retained")
                    profile_lock = None
                except Exception:
                    pass
            if profile_lock is not None:
                try:
                    profile_lock.release()
                except Exception:
                    pass
            with self._lock:
                rec = self._jobs.get(job_id)
                if rec is not None:
                    rec["ended_at"] = _now_iso()
                    # Engine status is authoritative: a job that
                    # finished all rows stays done even if stop was
                    # requested at the end (F7/M3).
                    rec["status"] = engine.get_status(job_id)
                    final_status = rec["status"]
                else:
                    final_status = engine.get_status(job_id)
            try:
                self.job_store.set_status(job_id, final_status)
            except Exception:
                pass
            with RPAManager._class_lock:
                RPAManager._live_job_ids.discard(job_id)
            with self._lock:
                self._stop_requested.discard(job_id)
                self._prune_jobs_locked()

    def job_status(self, job_id: str) -> dict:
        """Return a status snapshot for a job. Raises KeyError if unknown.

        Falls back to the persisted record after a restart (logs are the
        only part that does not survive)."""
        with self._lock:
            rec = self._jobs.get(job_id)
            rec = dict(rec) if rec is not None else None
        stored = None
        try:
            stored = self.job_store.get(job_id)
        except Exception:
            pass
        if rec is None and stored is None:
            raise KeyError(job_id)
        logs = engine.get_logs(job_id)
        if rec is not None:
            eng_status = engine.get_status(job_id)
            if eng_status not in ("unknown",) and (
                    eng_status in ("done", "error", "stopped")
                    or rec.get("status") in ("starting", "running")):
                # Don't lag the engine (F7/M10); keep "stopping".
                if rec.get("status") != "stopping" or eng_status in (
                        "done", "error", "stopped"):
                    rec["status"] = eng_status
            return {
                **rec,
                # Lane8 L7: if the engine pruned its copy, the
                # persisted summary is still the truth.
                "summary": engine.get_summary(job_id)
                or (stored or {}).get("summary") or {},
                "pending_action": engine.get_pending_action(job_id),
                "resume_row": (stored or {}).get("resume_row"),
                "total_rows": (stored or {}).get("total_rows"),
                "log_tail": logs[-100:],
                "log_lines": max(len(logs), self._stored_log_total(
                    job_id)),
            }
        return {
            "job_id": stored["job_id"],
            "recipe_id": stored.get("recipe_id"),
            "recipe_name": stored.get("recipe_name", ""),
            "profile_name": stored.get("profile_name", ""),
            "status": stored.get("status", "unknown"),
            "started_at": stored.get("started_at"),
            "ended_at": stored.get("ended_at"),
            "summary": stored.get("summary") or {},
            "pending_action": stored.get("pending_action"),
            "resume_row": stored.get("resume_row"),
            "total_rows": stored.get("total_rows"),
            "log_tail": [],
            "log_lines": 0,
        }

    def _stored_log_total(self, job_id):
        try:
            return self.job_store.logs_since(job_id, 10 ** 9)[1]
        except Exception:
            return 0

    def jobs(self):
        """Return lightweight status dicts for all known jobs (newest first),
        merging live in-memory jobs with persisted ones."""
        with self._lock:
            live = {r["job_id"]: dict(r) for r in self._jobs.values()}
        try:
            stored = self.job_store.list()
        except Exception:
            stored = []
        out = []
        seen = set()
        for r in stored:
            jid = r["job_id"]
            seen.add(jid)
            rec = live.get(jid, r)
            out.append({
                "job_id": jid,
                "recipe_id": rec.get("recipe_id"),
                "recipe_name": rec.get("recipe_name", ""),
                "profile_name": rec.get("profile_name", ""),
                "status": rec.get("status", "unknown"),
                "started_at": rec.get("started_at"),
                "ended_at": rec.get("ended_at"),
                "resume_row": r.get("resume_row"),
                "pending_action": (engine.get_pending_action(jid)
                                   or r.get("pending_action")),
            })
        for jid, rec in live.items():
            if jid not in seen:
                out.append({
                    "job_id": jid,
                    "recipe_id": rec.get("recipe_id"),
                    "recipe_name": rec.get("recipe_name", ""),
                    "profile_name": rec.get("profile_name", ""),
                    "status": rec.get("status", "unknown"),
                    "started_at": rec.get("started_at"),
                    "ended_at": rec.get("ended_at"),
                    "resume_row": None,
                    "pending_action": engine.get_pending_action(jid),
                })
        out.sort(key=lambda r: r.get("started_at") or "", reverse=True)
        return out

    def _promote_repairs(self, job_id: str, recipe: dict):
        """Promote recorded repair patches into the DB recipe (#4).

        Only patches from steps with promote_repairs=True are recorded;
        each promotion snapshots the recipe first (rollback possible via
        DbRecipeVersionStore). Best-effort: a promotion failure is logged,
        never fails the job.
        """
        patches = engine.get_repair_patches(job_id)
        recipe_id = recipe.get("recipe_id")
        if not patches or not recipe_id:
            return
        from src.rpa.self_healing import DbRecipeVersionStore
        store = DbRecipeVersionStore(self.db_path)
        seen = set()
        for patch in patches:
            key = (patch.get("step_id"), patch.get("target"),
                   patch.get("old_selector"),
                   patch.get("new_selector"))
            if key in seen:
                continue
            seen.add(key)
            try:
                store.promote_patch(recipe_id, patch)
            except Exception as exc:
                # One bad patch must not drop the rest (F7/M10).
                engine.append_log(
                    job_id, "⚠ repair promotion failed for %s -> %s: %s"
                    % (patch.get("old_selector"),
                       patch.get("new_selector"), exc))
                with self._lock:
                    rec = self._jobs.get(job_id)
                    if rec is not None:
                        rec.setdefault("promotion_failures", []).append({
                            "old_selector": patch.get("old_selector"),
                            "new_selector": patch.get("new_selector"),
                            "step_id": patch.get("step_id"),
                            "error": str(exc),
                        })
                continue
            engine.append_log(
                job_id, "🩹 promoted repair into recipe: %s -> %s"
                % (patch.get("old_selector"),
                   patch.get("new_selector")))
            with self._lock:
                rec = self._jobs.get(job_id)
                if rec is not None:
                    rec.setdefault("promotions", []).append({
                        "old_selector": patch.get("old_selector"),
                        "new_selector": patch.get("new_selector"),
                        "step_id": patch.get("step_id"),
                    })

    def resume_job(self, job_id: str) -> str:
        """Resume an interrupted/error/stopped job from its resume row.

        Reuses the same job id (persisted record continues). Raises
        KeyError for an unknown job, ValueError when it is not resumable.
        """
        rec = self.job_store.get(job_id)
        if rec is None:
            raise KeyError(job_id)
        if rec["status"] not in ("interrupted", "error", "stopped"):
            raise ValueError(
                "job %s is %s; only interrupted/error/stopped jobs resume"
                % (job_id, rec["status"]))
        if not rec.get("recipe_id"):
            raise ValueError("job %s has no recipe to resume" % job_id)
        # Validate recipe + profile BEFORE clearing the preserved
        # handoff (F7/H7: a KeyError used to lose it).
        self.get(rec["recipe_id"])
        from src.profiles.manager import ProfileManager
        try:
            ProfileManager(self.db_path).get(rec["profile_name"])
        except KeyError:
            raise KeyError("profile not found: %r" % rec["profile_name"])
        self.job_store.set_pending_action(job_id, None)
        return self.run(
            rec["recipe_id"], rec["profile_name"],
            data_path=rec.get("data_path"),
            headless=bool(rec.get("headless", True)),
            start_row=int(rec.get("resume_row") or 1), job_id=job_id)

    def stop_job(self, job_id: str) -> dict:
        """Ask a running job to stop after the current row.

        Returns an honest verdict (E11): a persisted-only job has no
        live worker, so "stopped" would be a lie — it reports
        ``live: False`` with its stored status instead.
        """
        with self._lock:
            if job_id not in self._jobs:
                stored = self.job_store.get(job_id)
                if stored is None:
                    raise KeyError(job_id)
                return {"job_id": job_id, "live": False,
                        "status": stored.get("status"),
                        "note": "no live worker (persisted job); "
                                "nothing to stop — resume or ignore"}
            rec = self._jobs[job_id]
            eng_status = engine.get_status(job_id)
            if rec["status"] in ("done", "error", "stopped",
                                 "interrupted") or eng_status in (
                    "done", "error", "stopped"):
                return {"job_id": job_id, "live": False,
                        "status": eng_status if eng_status != "unknown"
                        else rec["status"],
                        "note": "job already finished; nothing to stop"}
            self._stop_requested.add(job_id)
            if rec["status"] in ("starting", "running"):
                rec["status"] = "stopping"
            status = rec["status"]
        engine.request_stop(job_id)
        return {"job_id": job_id, "live": True, "status": status}

    def answer_action(self, job_id: str, answer: str) -> bool:
        """Answer a pending human-handoff question (captcha/human_input/ask).

        Returns False when no action is pending for the job.
        """
        with self._lock:
            known = job_id in self._jobs
        if not known and self.job_store.get(job_id) is None:
            raise KeyError(job_id)
        if engine.answer_action(job_id, answer):
            return True
        # Lane8 L6: job running in ANOTHER process — persist the
        # answer; its worker polls pending_answer in the store.
        stored = self.job_store.get(job_id)
        if stored and stored.get("pending_action") and \
                stored.get("status") in ("starting", "running",
                                         "stopping"):
            self.job_store.set_pending_answer(job_id, answer)
            return True
        return False

    def job_logs(self, job_id: str, offset: int = 0):
        """(lines, total) from absolute offset — CLI streaming
        beyond the 100-line log_tail (lane8 L6)."""
        try:
            lines, total = self.job_store.logs_since(job_id, offset)
            if total:
                return lines, total
        except Exception:
            pass
        logs = engine.get_logs(job_id)
        return logs[max(0, offset):], len(logs)
