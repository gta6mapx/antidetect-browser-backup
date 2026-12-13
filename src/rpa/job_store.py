"""Persisted RPA job state (improvement #12).

Job state used to live only in the engine's in-process registry and the
manager's memory dict: a dashboard restart lost every job, including a
pending operator handoff. ``JobStore`` write-through persists the job
record (status, progress/resume row, summary, pending action) to SQLite
in the same DB file as the recipes, so:

- ``job_status``/``jobs`` still answer after a restart,
- stale ``running``/``starting``/``stopping`` jobs are marked
  ``interrupted`` on startup (their worker thread died with the process),
- an interrupted job can resume from the first uncompleted row
  (``resume_row``; the engine's ``run_job`` already accepts ``start_row``).

Log lines are deliberately NOT persisted (high-volume, low value after a
restart); status/summary/pending-action are.
"""

import json
import os
import sqlite3
import threading
from datetime import datetime
from typing import Any, Dict, List, Optional

#: Statuses that mean a worker thread should be alive. After a restart
#: none is, so these become "interrupted" on startup.
LIVE_STATUSES = ("starting", "running", "stopping")


def _now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


class JobStore:
    """SQLite-backed RPA job records (table ``rpa_jobs``)."""

    def __init__(self, db_path: Optional[str] = None):
        if db_path is None:
            from src.rpa import recipes as _recipes
            db_path = _recipes._default_db_path()
        self.db_path = db_path
        self._lock = threading.Lock()
        self._ensure_table()

    def _connect(self):
        directory = os.path.dirname(self.db_path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        # WAL + busy timeout: multiple managers/processes share this DB
        # (F7/M11); the per-instance lock alone did not serialize them.
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA busy_timeout = 10000")
        except Exception:
            pass
        return conn

    def _ensure_table(self):
        with self._lock, self._connect() as conn:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS rpa_jobs (
                       job_id TEXT PRIMARY KEY,
                       recipe_id TEXT,
                       recipe_name TEXT DEFAULT '',
                       profile_name TEXT DEFAULT '',
                       status TEXT DEFAULT 'starting',
                       data_path TEXT,
                       headless INTEGER DEFAULT 1,
                       start_row INTEGER DEFAULT 1,
                       resume_row INTEGER DEFAULT 1,
                       total_rows INTEGER,
                       summary_json TEXT,
                       pending_action_json TEXT,
                       error TEXT,
                       started_at TEXT,
                       updated_at TEXT,
                       ended_at TEXT
                   )""")
            conn.commit()

    # -- writes ----------------------------------------------------------
    def create(self, job_id: str, recipe_id=None, recipe_name="",
               profile_name="", data_path=None, headless=True,
               start_row=1) -> Dict[str, Any]:
        """Create a job record, or re-arm an existing one for resume.

        F7/H7: this was INSERT OR REPLACE, so resuming wiped summary /
        total_rows / error / ended_at — prior successes vanished from
        the record. The upsert preserves summary and total_rows.
        """
        now = _now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO rpa_jobs (job_id, recipe_id, recipe_name,"
                " profile_name, status, data_path, headless, start_row,"
                " resume_row, started_at, updated_at)"
                " VALUES (?, ?, ?, ?, 'starting', ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(job_id) DO UPDATE SET"
                "  recipe_id = excluded.recipe_id,"
                "  recipe_name = excluded.recipe_name,"
                "  profile_name = excluded.profile_name,"
                "  status = 'starting',"
                "  data_path = excluded.data_path,"
                "  headless = excluded.headless,"
                "  start_row = excluded.start_row,"
                "  resume_row = excluded.resume_row,"
                "  error = NULL, ended_at = NULL,"
                "  updated_at = excluded.updated_at",
                (job_id, recipe_id, recipe_name, profile_name, data_path,
                 1 if headless else 0, int(start_row), int(start_row),
                 now, now))
            conn.commit()
        return self.get(job_id)

    def _update(self, job_id: str, **fields):
        if not fields:
            return
        fields["updated_at"] = _now_iso()
        cols = ", ".join("%s = ?" % k for k in fields)
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE rpa_jobs SET %s WHERE job_id = ?" % cols,
                (*fields.values(), job_id))
            conn.commit()

    def set_status(self, job_id: str, status: str):
        fields = {"status": status}
        # Live again (resume) clears ended_at; terminal stamps it.
        fields["ended_at"] = None if status in LIVE_STATUSES else _now_iso()
        self._update(job_id, **fields)

    def set_progress(self, job_id: str, resume_row: int,
                     total_rows: Optional[int] = None, force: bool = False):
        """Record the first uncompleted/failed row (resume point).

        Monotonic unless ``force``: a stale writer must not move the
        resume point backwards (F7/M11).
        """
        with self._lock, self._connect() as conn:
            if force:
                conn.execute(
                    "UPDATE rpa_jobs SET resume_row = ?, updated_at = ?"
                    " WHERE job_id = ?",
                    (int(resume_row), _now_iso(), job_id))
            else:
                conn.execute(
                    "UPDATE rpa_jobs SET resume_row = MAX(resume_row, ?),"
                    " updated_at = ? WHERE job_id = ?",
                    (int(resume_row), _now_iso(), job_id))
            if total_rows is not None:
                conn.execute(
                    "UPDATE rpa_jobs SET total_rows = ? WHERE job_id = ?",
                    (int(total_rows), job_id))
            conn.commit()

    def set_summary(self, job_id: str, summary: Dict[str, Any]):
        self._update(job_id, summary_json=json.dumps(summary or {}))

    def set_pending_action(self, job_id: str, action: Optional[Dict]):
        # F7/H4: captcha image_b64 is large and sensitive; it lives only
        # in the engine's in-memory pending action for the live UI poll,
        # never persisted. On resume the captcha is re-screenshotted.
        if action:
            action = {k: v for k, v in action.items()
                      if k != "image_b64"}
        self._update(
            job_id,
            pending_action_json=json.dumps(action) if action else None)

    def set_error(self, job_id: str, error: str):
        self._update(job_id, error=str(error)[:500])

    # -- reads -----------------------------------------------------------
    @staticmethod
    def _row_to_dict(row) -> Dict[str, Any]:
        rec = dict(row)
        rec["headless"] = bool(rec.get("headless"))
        for src, dst in (("summary_json", "summary"),
                         ("pending_action_json", "pending_action")):
            raw = rec.pop(src, None)
            try:
                rec[dst] = json.loads(raw) if raw else (
                    {} if dst == "summary" else None)
            except ValueError:
                rec[dst] = {} if dst == "summary" else None
        return rec

    def get(self, job_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM rpa_jobs WHERE job_id = ?",
                (job_id,)).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def list(self, limit: int = 100) -> List[Dict[str, Any]]:
        limit = max(1, min(1000, int(limit)))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM rpa_jobs ORDER BY started_at DESC LIMIT ?",
                (limit,)).fetchall()
        return [self._row_to_dict(r) for r in rows]

    # -- startup recovery --------------------------------------------------
    def mark_stale_interrupted(self, exclude_ids=()) -> int:
        """Mark jobs left in a live status by a dead process interrupted.

        Called once when the manager starts. ``exclude_ids`` are jobs
        with a live worker in THIS process — they must never be marked
        interrupted by a second manager construction (F7/H7). Returns
        how many were marked. ``resume_row``/``pending_action`` survive.
        """
        placeholders = ",".join("?" for _ in LIVE_STATUSES)
        exclude = [str(x) for x in (exclude_ids or ())]
        sql = ("UPDATE rpa_jobs SET status = 'interrupted',"
               " ended_at = ?, updated_at = ?"
               " WHERE status IN (%s)" % placeholders)
        params = [_now_iso(), _now_iso(), *LIVE_STATUSES]
        if exclude:
            sql += " AND job_id NOT IN (%s)" % ",".join(
                "?" for _ in exclude)
            params.extend(exclude)
        with self._lock, self._connect() as conn:
            cur = conn.execute(sql, params)
            conn.commit()
            return cur.rowcount
