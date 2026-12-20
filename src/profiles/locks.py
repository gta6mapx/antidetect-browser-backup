"""Per-profile on-disk launch lock (improvement #10).

Defence-in-depth against two browsers on one profile directory: the
in-memory ``_running`` registry only knows about THIS dashboard
process, so a second dashboard instance, a drive session, cookie I/O
or any other launch surface could start a second browser on a live
profile dir and corrupt it. One ``O_EXCL`` lock file per profile —
recording PID, owner surface, engine and acquisition time — is the
shared truth every surface can check.

Lock files live in ``<profiles_dir>/.locks/<slug>-<hash>.lock`` (not
inside the profile dir, so acquiring a lock never creates a profile
dir and flips session-status from "never" to "empty").

Staleness: a lock is stale only when its recorded owner PID is dead
AND every recorded browser process is dead (round 2, Lane F). The
owner PID alone is the dashboard: if the dashboard crashes while its
browser survives as an orphan still holding the profile dir, the
lock must NOT be swept/taken over. Launch surfaces therefore record
the browser tree's (pid, create_time) identities into the lock via
:meth:`ProfileLock.record_browser_processes` once captured.
``psutil`` (when installed) also compares recorded create-times, so
a recycled PID belonging to an unrelated process does not keep a
dead owner's lock alive; without psutil we fall back to
``os.kill(pid, 0)`` / the Win32 ``OpenProcess`` probe. A lock held
by the CURRENT process is never stale (the startup sweep must not
reap locks this same process holds when ``create_app`` runs twice,
e.g. in tests).

Wired surfaces: GUI launch/stop/close, drive open, sync start,
warm-up, RPA jobs and health probes (acquire before launch, release
only after browser exit is confirmed — see
``src/profiles/lifecycle.py``), plus the startup orphan sweep in
``create_app``.
"""

import contextlib
import hashlib
import json
import os
import re
import secrets
import time

from src import paths as _paths


class ProfileLockedError(RuntimeError):
    """The profile is already locked by a live owner."""

    def __init__(self, profile_name, info):
        self.profile_name = profile_name
        self.info = info or {}
        owner = self.info.get("owner") or "another process"
        pid = self.info.get("pid")
        browser = self.info.get("browser_processes") or []
        browser_pid = browser[0].get("pid") if browser else None
        super().__init__(
            "profile '%s' is already in use by %s%s%s; stop it there "
            "first" % (profile_name, owner,
                       " (pid %s)" % pid if pid else "",
                       " (browser pid %s)" % browser_pid
                       if browser_pid else ""))


def _locks_dir(base_dir=None):
    root = base_dir or _paths.profiles_dir()
    path = os.path.join(root, ".locks")
    os.makedirs(path, exist_ok=True)
    try:
        os.chmod(path, 0o700)  # lock files carry release tokens (L5)
    except OSError:
        pass
    return path


#: A lock file younger than this that cannot be parsed is a competitor
#: mid-acquisition (O_EXCL create done, JSON write not yet flushed —
#: on Windows AV scanning + fsync widen the window), never stale.
#: Phase 3 / B4: the old code unlinked it and stole the lock.
ACQUIRING_GRACE_S = 10.0

#: How long mutation-guard waiters spin before giving up.
_GUARD_WAIT_S = 5.0


def lock_path(profile_name, base_dir=None):
    """Lock file path for ``profile_name`` (stable, collision-free).

    Phase 3 / B4: identity is casefolded — ``Foo`` and ``foo`` share
    one session dir on NTFS, so they must share one lock file too
    (previously distinct hashes let both launch on Windows).
    """
    folded = str(profile_name).casefold()
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", folded).strip("-._")
    digest = hashlib.sha256(folded.encode("utf-8")).hexdigest()[:12]
    return os.path.join(_locks_dir(base_dir),
                        "%s-%s.lock" % (slug or "profile", digest))


def _file_age_s(path):
    try:
        return max(0.0, time.time() - os.stat(path).st_mtime)
    except OSError:
        return None


@contextlib.contextmanager
def _mutation_guard(path):
    """Serialize lock-file mutations across processes (Phase 3 / B4).

    An O_EXCL guard file beside the lock: acquire-takeover, release,
    record-browser-processes and sweep all run under it, so the
    read-token-then-unlink / check-then-replace races cannot delete
    or overwrite a successor's lock. A guard older than
    ACQUIRING_GRACE_S is treated as abandoned (holder crashed
    mid-mutation; mutations are milliseconds long) and broken via
    rename so only one breaker wins. Raises ProfileLockedError-ish
    TimeoutError when a live mutation holds it past the wait budget.
    """
    guard = path + ".guard"
    token = secrets.token_hex(8)
    deadline = time.monotonic() + _GUARD_WAIT_S
    fd = None
    while True:
        try:
            fd = os.open(guard, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            break
        except FileExistsError:
            age = _file_age_s(guard)
            if age is not None and age > ACQUIRING_GRACE_S:
                # Abandoned guard: rename-break; only one renamer wins,
                # losers loop and see the winner's fresh guard.
                try:
                    os.rename(guard, guard + ".dead-" + token)
                except OSError:
                    pass
                else:
                    try:
                        os.unlink(guard + ".dead-" + token)
                    except OSError:
                        pass
                    continue
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    "profile lock is being updated by another process; "
                    "retry in a moment")
            time.sleep(0.02)
    try:
        os.write(fd, token.encode("ascii"))
    except OSError:
        pass
    finally:
        os.close(fd)
    # F21: heartbeat the guard mtime while held — a mutation slower
    # than ACQUIRING_GRACE_S (Windows AV/fsync) must not look
    # abandoned and get broken by a competitor mid-mutation.
    import threading as _threading
    _hb_stop = _threading.Event()
    def _heartbeat():
        while not _hb_stop.wait(2.0):
            try:
                with open(guard, "r", encoding="ascii") as fh:
                    if fh.read().strip() != token:
                        return
                os.utime(guard, None)
            except OSError:
                return
    _hb = _threading.Thread(target=_heartbeat, daemon=True,
                             name="lock-guard-heartbeat")
    _hb.start()
    try:
        yield
    finally:
        _hb_stop.set()
        # Remove only our own guard (token-checked under no lock —
        # a breaker only removes guards older than the grace, and
        # mutations finish far inside it).
        try:
            with open(guard, "r", encoding="ascii") as fh:
                if fh.read().strip() == token:
                    os.unlink(guard)
        except OSError:
            pass


def _process_create_time(pid):
    try:
        import psutil
        return psutil.Process(pid).create_time()
    except Exception:
        return None


def pid_alive(pid, create_time=None) -> bool:
    """True when ``pid`` is a live process (psutil when available).

    When ``create_time`` is given and psutil can read the process's
    actual create time, a mismatch means the PID was recycled and the
    original owner is dead.
    """
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    if pid == os.getpid():
        return True
    try:
        import psutil
        proc = psutil.Process(pid)
        try:
            if not proc.is_running() \
                    or proc.status() == psutil.STATUS_ZOMBIE:
                return False
        except psutil.AccessDenied:
            # Phase 3 / B4: a live process we may not inspect (other
            # user / elevated) is ALIVE — judging it dead made its
            # lock stealable.
            return True
        except psutil.NoSuchProcess:
            return False
        if create_time is not None:
            try:
                if abs(proc.create_time() - float(create_time)) > 1.0:
                    return False
            except psutil.AccessDenied:
                return True
            except Exception:
                pass
        return True
    except ImportError:
        pass
    except Exception:
        # Unknown psutil failure: fall through to the OS probe rather
        # than declaring a possibly-live owner dead.
        pass
    if os.name == "nt":
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x1000, False, pid)
            if not handle:
                # ERROR_ACCESS_DENIED (5) = process exists, we may not
                # open it -> alive. ERROR_INVALID_PARAMETER (87) =
                # no such pid -> dead.
                return kernel32.GetLastError() == 5
            kernel32.CloseHandle(handle)
            return True
        except Exception:
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


#: Cmdline flags that pin a browser process to a profile dir:
#: Firefox/Camoufox ``-profile <dir>``, Chromium
#: ``--user-data-dir=<dir>``.
_PROFILE_DIR_FLAGS = ("-profile", "--profile", "--user-data-dir",
                      "-user-data-dir")

#: One process-table scan serves every staleness check for this
#: long (dashboard list polls call _is_stale per profile).
_LIVE_SCAN_TTL_S = 2.0
_live_scan_cache = {"at": 0.0, "by_dir": {}}


def _live_scan_cache_clear():
    _live_scan_cache.update({"at": 0.0, "by_dir": {}})


def _norm_dir(path):
    return os.path.normcase(os.path.normpath(str(path)))


def _scan_live_browser_dirs():
    """{norm profile dir: [{pid, create_time}]} from the process table.

    Dec 21 orphan hole: recorded browser identities can be dead or
    empty while the actual Camoufox window process survives a
    dashboard exit (detached; driver root died, window child lived).
    The lock then looked stale, startup swept it, and the next launch
    on the same user_data_dir remoted into the orphan Firefox,
    opening new + session-restore windows — "ak profile open karta
    hon, baqi khud open ho jate hain" with only ONE launch request in
    the log. Exact-dir cmdline evidence is the ground truth recorded
    identities missed. AccessDenied cmdlines are skipped (unknown,
    never guessed live here); nothing is ever signalled.
    """
    now = time.monotonic()
    if now - _live_scan_cache["at"] < _LIVE_SCAN_TTL_S:
        return _live_scan_cache["by_dir"]
    by_dir = {}
    try:
        import psutil
        for proc in psutil.process_iter(
                ["pid", "cmdline", "create_time"]):
            pid = proc.info.get("pid")
            if not pid or pid == os.getpid():
                continue
            cmdline = proc.info.get("cmdline")
            if not cmdline:
                continue
            parts = [str(p).strip('"') for p in cmdline]
            dirs = []
            for i, part in enumerate(parts):
                flag, sep, value = part.partition("=")
                if flag in _PROFILE_DIR_FLAGS:
                    if sep and value:
                        dirs.append(value)
                    elif i + 1 < len(parts):
                        dirs.append(parts[i + 1])
            for raw in dirs:
                if not os.path.isabs(raw):
                    try:
                        raw = os.path.join(proc.cwd(), raw)
                    except Exception:
                        continue
                by_dir.setdefault(_norm_dir(raw), []).append(
                    {"pid": int(pid),
                     "create_time": proc.info.get("create_time")})
    except Exception:
        # No psutil / scan failure: recorded-identity checks remain;
        # never fabricate a live owner.
        by_dir = {}
    _live_scan_cache.update({"at": now, "by_dir": by_dir})
    return by_dir


def live_browser_processes(user_data_dir):
    """Live processes pinning exactly ``user_data_dir`` (may be [])."""
    if not user_data_dir:
        return []
    return list(_scan_live_browser_dirs().get(
        _norm_dir(user_data_dir), []))


def read_lock(profile_name, base_dir=None):
    """Parsed lock info for a profile, or None when unlocked/unreadable."""
    try:
        with open(lock_path(profile_name, base_dir), "r",
                  encoding="utf-8") as fh:
            info = json.load(fh)
        return info if isinstance(info, dict) else None
    except (OSError, ValueError):
        return None


def _is_stale(info, base_dir=None):
    """Stale only when owner AND browser processes are dead.

    Dashboard-crash orphan flaw (Lane F): the owner PID is the
    dashboard; a crashed dashboard with a surviving browser must keep
    the lock until that browser is proven dead (create-time checked,
    so a recycled browser PID does not block takeover forever).

    Dec 21: recorded identities alone are not proof — they can be
    dead/empty while the window process survives. A live process
    pinning the exact profile dir also keeps the lock (see
    :func:`_scan_live_browser_dirs`).
    """
    if not info:
        return True
    pid = info.get("pid")
    if pid == os.getpid():
        return False
    if pid_alive(pid, info.get("process_create_time")):
        return False
    for browser in info.get("browser_processes") or []:
        if not isinstance(browser, dict):
            continue
        browser_pid = browser.get("pid")
        if browser_pid and browser_pid != os.getpid() and pid_alive(
                browser_pid, browser.get("create_time")):
            return False
    profile = info.get("profile")
    if profile:
        root = base_dir or _paths.profiles_dir()
        if live_browser_processes(os.path.join(root, str(profile))):
            return False
    return True


class ProfileLock:
    """Handle for an acquired profile lock; release() is idempotent
    and only removes the file when the token still matches (never
    deletes a successor's lock)."""

    def __init__(self, profile_name, path, token, info):
        self.profile_name = profile_name
        self.path = path
        self._token = token
        self.info = info
        self._released = False

    def record_browser_processes(self, identities):
        """Record browser (pid, create_time) identities into the lock.

        Called once the owned process tree is captured, so lock
        staleness also requires the browser to be dead (dashboard
        crash + orphan browser keeps the lock). Token-checked: never
        rewrites a successor's lock. Best-effort; returns success.
        """
        cleaned = []
        for item in identities or []:
            try:
                pid = int(item["pid"])
                create_time = float(item["create_time"])
            except (TypeError, ValueError, KeyError):
                continue
            if pid > 0 and pid != os.getpid():
                cleaned.append({"pid": pid, "create_time": create_time})
        if not cleaned or self._released:
            return False
        try:
            with _mutation_guard(self.path):
                try:
                    with open(self.path, "r", encoding="utf-8") as fh:
                        current = json.load(fh)
                except (OSError, ValueError):
                    return False
                if not isinstance(current, dict) \
                        or current.get("token") != self._token:
                    return False
                # F21: UNION with previously recorded identities —
                # replacing dropped still-live earlier browsers
                # from staleness checks.
                merged = {}
                for item in (current.get("browser_processes") or []):
                    if isinstance(item, dict) and item.get("pid"):
                        merged[(item["pid"],
                                item.get("create_time"))] = item
                for item in cleaned:
                    merged[(item["pid"], item["create_time"])] = item
                current["browser_processes"] = list(
                    merged.values())[:64]
                tmp = "%s.tmp-%s" % (self.path, self._token[:8])
                try:
                    _fd = os.open(tmp, os.O_WRONLY | os.O_CREAT
                                  | os.O_TRUNC, 0o600)
                    with os.fdopen(_fd, "w", encoding="utf-8") as fh:
                        json.dump(current, fh)
                        fh.flush()
                        os.fsync(fh.fileno())
                    os.replace(tmp, self.path)
                except OSError:
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
                    return False
        except TimeoutError:
            return False
        self.info = current
        return True

    def release(self, _retry=True):
        if self._released and _retry:
            return
        self._released = True
        try:
            with _mutation_guard(self.path):
                try:
                    with open(self.path, "r", encoding="utf-8") as fh:
                        current = json.load(fh)
                except (OSError, ValueError):
                    return
                if isinstance(current, dict) \
                        and current.get("token") == self._token:
                    try:
                        os.unlink(self.path)
                    except OSError as exc:
                        print("[LOCK] profile '%s': lock unlink "
                              "failed: %s" % (self.profile_name, exc),
                              flush=True)
        except TimeoutError:
            # Another mutation is in flight; never unlink unguarded
            # (successor-deletion race). But silently keeping the
            # lock stranded Husnain's profile (delete refused
            # forever, Dec 12): log loudly and retry once after the
            # guard grace, when an abandoned guard is breakable.
            print("[LOCK] profile '%s': lock release deferred "
                  "(mutation guard busy); retrying"
                  % self.profile_name, flush=True)
            if _retry:
                import threading

                def _again():
                    time.sleep(ACQUIRING_GRACE_S + 1.0)
                    self.release(_retry=False)

                threading.Thread(target=_again, daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.release()
        return False


def acquire_profile_lock(profile_name, owner="gui", engine=None,
                         pid=None, base_dir=None):
    """Acquire the on-disk lock for ``profile_name``.

    Raises :class:`ProfileLockedError` when a live owner holds it —
    including a competitor still mid-acquisition (young unparseable
    lock file, Phase 3 / B4). A stale lock (dead owner PID and dead
    recorded browsers) is taken over transparently; takeover runs
    under the mutation guard so two takers-over cannot delete each
    other's fresh lock.
    """
    path = lock_path(profile_name, base_dir)
    # Dec 21: an orphan browser can own the profile dir with NO lock
    # file at all (swept by an older build / release raced exit).
    # Acquiring then launching remotes into that orphan window.
    # Refuse with the recovery action; never signal the orphan.
    _root = base_dir or _paths.profiles_dir()
    _live = live_browser_processes(
        os.path.join(_root, str(profile_name)))
    if _live:
        raise ProfileLockedError(profile_name, {
            "profile": str(profile_name),
            "owner": "a browser window from a previous session "
                     "(close that window first, then open again)",
            "browser_processes": _live})
    token = secrets.token_hex(16)
    holder_pid = int(pid) if pid is not None else os.getpid()
    info = {
        "profile": str(profile_name),
        "pid": holder_pid,
        "owner": owner,
        "engine": engine,
        "acquired_at": time.time(),
        "process_create_time": _process_create_time(holder_pid),
        "browser_processes": [],
        "token": token,
    }
    for _attempt in range(5):
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            # Inspect + maybe take over, serialized against other
            # mutations. The O_EXCL create above is the fast path;
            # only contention pays for the guard.
            try:
                with _mutation_guard(path):
                    existing = read_lock(profile_name, base_dir)
                    if existing is not None and not _is_stale(existing, base_dir):
                        raise ProfileLockedError(profile_name, existing)
                    if existing is None:
                        age = _file_age_s(path)
                        if age is not None and age < ACQUIRING_GRACE_S:
                            # Competitor between O_EXCL create and
                            # JSON write: held, not stale.
                            raise ProfileLockedError(
                                profile_name,
                                {"owner": "another process (acquiring)"})
                    # Stale or old-corrupt: remove under the guard,
                    # then loop to O_EXCL-create our own. A racer
                    # doing the same is serialized by the guard and
                    # will see our live lock on its turn.
                    try:
                        os.unlink(path)
                    except FileNotFoundError:
                        pass
            except TimeoutError:
                raise ProfileLockedError(
                    profile_name,
                    read_lock(profile_name, base_dir)
                    or {"owner": "another process (updating lock)"})
            continue
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(info, fh)
                fh.flush()
                os.fsync(fh.fileno())
        except BaseException:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise
        return ProfileLock(profile_name, path, token, info)
    raise ProfileLockedError(profile_name,
                             read_lock(profile_name, base_dir))


def lock_is_stale(info, base_dir=None):
    """Public staleness check (owner AND browsers dead, incl. the
    exact-profile-dir live-process evidence)."""
    return _is_stale(info, base_dir)


def browser_processes_alive(info):
    """True when any recorded browser process is still alive."""
    for browser in (info or {}).get("browser_processes") or []:
        if not isinstance(browser, dict):
            continue
        pid = browser.get("pid")
        if pid and pid != os.getpid() and pid_alive(
                pid, browser.get("create_time")):
            return True
    return False


def clear_lock_if(profile_name, predicate, base_dir=None):
    """Atomically remove the lock when ``predicate(info)`` holds.

    Re-reads under the mutation guard so a successor's fresh lock is
    never deleted: the predicate sees the CURRENT file contents.
    Returns the cleared info dict, or None when nothing was cleared
    (no lock, predicate false, or a mutation was in flight).
    """
    path = lock_path(profile_name, base_dir)
    try:
        with _mutation_guard(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    info = json.load(fh)
            except (OSError, ValueError):
                return None
            if not isinstance(info, dict) or not predicate(info):
                return None
            try:
                os.unlink(path)
            except OSError:
                return None
            return info
    except TimeoutError:
        return None


def lock_file_state(profile_name, base_dir=None):
    """(exists, info_or_None, age_s, young_unparseable) for a lock.

    F3: busy checks must treat a young unparseable lock file (a
    competitor between O_EXCL create and JSON flush) as HELD,
    exactly like acquire does — read_lock alone returns None.
    """
    path = lock_path(profile_name, base_dir)
    if not os.path.exists(path):
        return (False, None, None, False)
    info = read_lock(profile_name, base_dir)
    age = _file_age_s(path)
    young = info is None and age is not None and age < ACQUIRING_GRACE_S
    return (True, info, age, young)


def sweep_orphan_locks(base_dir=None):
    """Remove stale lock files; return the profile names swept.

    Run at dashboard startup: locks left by a crashed/killed previous
    dashboard (dead PID) are orphans. Locks held by live processes —
    including this one — are never touched. A young unparseable lock
    is a competitor mid-acquisition and is kept (Phase 3 / B4);
    only old corrupt locks are swept. Each removal runs under the
    mutation guard with a re-check inside it.
    """
    swept = []
    directory = _locks_dir(base_dir)
    try:
        names = os.listdir(directory)
    except OSError:
        return swept
    for filename in names:
        if not filename.endswith(".lock"):
            continue
        path = os.path.join(directory, filename)
        try:
            with _mutation_guard(path):
                try:
                    with open(path, "r", encoding="utf-8") as fh:
                        info = json.load(fh)
                    if not isinstance(info, dict):
                        info = None
                except (OSError, ValueError):
                    info = None
                if info is not None and not _is_stale(info, base_dir):
                    continue
                if info is None:
                    age = _file_age_s(path)
                    if age is None or age < ACQUIRING_GRACE_S:
                        continue  # mid-acquisition or already gone
                try:
                    os.unlink(path)
                except OSError:
                    continue
        except TimeoutError:
            continue
        swept.append((info or {}).get("profile") or filename[:-5])
    return swept


@contextlib.contextmanager
def cross_process_lock(name, present=None, wait_s=1800.0):
    """Serialize a shared install/download across processes (F15).

    O_EXCL lock file in the locks dir recording pid; waiters poll
    ``present()`` (early exit when the other installer finished the
    job) and break the lock only when its owner is provably dead
    or it is older than ``wait_s``. Never raises on contention —
    after the wait budget it proceeds (the installer's own checks
    decide) rather than wedging a launch forever.
    """
    path = os.path.join(_locks_dir(), "install-%s.lock" % re.sub(
        r"[^A-Za-z0-9._-]+", "-", str(name)))
    deadline = time.monotonic() + wait_s
    fd = None
    while True:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o600)
            break
        except FileExistsError:
            if present is not None:
                try:
                    if present():
                        yield
                        return
                except Exception:
                    pass
            owner_dead = False
            try:
                with open(path, encoding="ascii") as fh:
                    owner_pid = int(fh.read().strip() or 0)
                owner_dead = owner_pid > 0 and not pid_alive(owner_pid)
            except (OSError, ValueError):
                age = _file_age_s(path)
                owner_dead = age is not None and age > 60.0
            if owner_dead:
                try:
                    os.unlink(path)
                    continue
                except OSError:
                    pass
            if time.monotonic() >= deadline:
                print("[LOCK] install lock %s wait budget spent; "
                      "proceeding" % name, flush=True)
                yield
                return
            time.sleep(0.5)
    try:
        os.write(fd, str(os.getpid()).encode("ascii"))
    except OSError:
        pass
    finally:
        os.close(fd)
    try:
        yield
    finally:
        try:
            with open(path, encoding="ascii") as fh:
                if fh.read().strip() == str(os.getpid()):
                    os.unlink(path)
        except OSError:
            pass
