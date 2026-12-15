"""Browser process-tree ownership + exit confirmation (round 2, Lane F).

Replaces the old name-diff PID capture (diff of every firefox/chrome
PID before/after launch), which could attribute an unrelated browser
process to a profile and later signal that raw PID with no recycle
check. The design here is adapted from Camoufox Profile Manager
(polyackiy/camoufox-profile-manager, MIT License, Copyright (c) 2026
Camoufox Profile Manager Contributors) — specifically its
``_OwnedProcessTree`` / ``_resolve_process_id`` patterns in
``core/browser_session.py``: private-attribute PID resolution only
(never scan/kill by name, never fabricate a placeholder PID), a root
accepted only when this process is in its ancestry, psutil
``Process`` objects pinning PID + birth identity (create_time), and
graduated terminate -> kill with exit confirmation, adopting
descendants born during the grace period.

Rules enforced here:

* A raw PID is NEVER signalled. Only processes whose (pid,
  create_time) identity was pinned at capture/adoption time, and
  re-verified immediately before signalling, may be terminated.
  A recycled PID (create_time mismatch) is treated as already dead.
* If the root cannot be resolved or ancestry cannot be verified,
  the tree is ``uncertain``: nothing is signalled and exit cannot be
  proven from the tree alone (callers must retain the session/lock
  and surface an exit-unconfirmed state instead of claiming stopped).
* Without psutil there is no birth identity, so nothing is ever
  signalled; the tree reports uncertain. (psutil is a declared
  dependency; this is only a degraded-install fallback.)
"""

import os
import time

EXIT_UNCONFIRMED_MESSAGE = (
    "browser exit could not be confirmed; the profile stays locked "
    "until the browser is proven dead — retry Stop, or close the "
    "browser window manually and retry Stop")


class BrowserTerminationError(RuntimeError):
    """Exit could not be confirmed; retain the session and the lock."""


def _load_psutil():
    try:
        import psutil
        return psutil
    except ImportError:
        return None


# Private-attribute paths that may hold the driver/browser PID on the
# objects our engines return (LaunchedProfile / LaunchedPatchrightProfile
# wrappers, Camoufox instance, Playwright BrowserContext/Browser).
# Adapted from CPM's candidate list, extended for our wrappers.
_PID_PATHS = (
    ("_browser_process", "pid"),
    ("process", "pid"),
    ("_impl_obj", "_connection", "_transport", "_proc", "pid"),
    ("_impl", "_connection", "_transport", "_proc", "pid"),
    ("_connection", "_transport", "_proc", "pid"),
    ("browser", "_impl_obj", "_connection", "_transport", "_proc", "pid"),
    ("browser", "_impl", "_connection", "_transport", "_proc", "pid"),
)


def _candidate_objects(launched):
    seen = set()
    queue = [launched]
    while queue:
        obj = queue.pop(0)
        if obj is None or id(obj) in seen:
            continue
        seen.add(id(obj))
        yield obj
        for attr in ("browser", "_browser", "_context", "_camoufox",
                     "_playwright"):
            try:
                child = getattr(obj, attr, None)
            except Exception:
                child = None
            if child is not None and not callable(child):
                queue.append(child)


def resolve_browser_pid(launched):
    """Best-effort driver/browser PID from private attributes, or None.

    Playwright does not expose this publicly, so known internal
    attributes are walked. Returns None when none are available —
    never a placeholder, never a name scan. For a persistent context
    this is the Playwright driver process; the browser itself is its
    descendant and is adopted into the owned tree.
    """
    for obj in _candidate_objects(launched):
        for path in _PID_PATHS:
            try:
                value = obj
                for attr in path:
                    value = getattr(value, attr)
                pid = int(value)
            except Exception:
                continue
            if pid > 0 and pid != os.getpid():
                return pid
    return None


class OwnedProcessTree:
    """Ancestry-verified, birth-identity-pinned browser process tree.

    ``pid`` is the resolved driver/browser root (see
    :func:`resolve_browser_pid`). The root is accepted only when this
    process appears in its ancestry; otherwise the tree is uncertain
    and will never signal anything.
    """

    def __init__(self, pid=None, psutil_module=None,
                 user_data_dir=None):
        self.user_data_dir = user_data_dir
        self._psutil = psutil_module if psutil_module is not None \
            else _load_psutil()
        self.root = None            # psutil.Process | None
        self._pinned = {}           # pid -> (create_time, psutil.Process)
        self.uncertain = False
        self.uncertain_reason = None
        if pid is None:
            self.uncertain = True
            self.uncertain_reason = "browser pid could not be resolved"
            return
        if self._psutil is None:
            self.uncertain = True
            self.uncertain_reason = "psutil unavailable; no birth identity"
            return
        try:
            candidate = self._psutil.Process(int(pid))
            if candidate.pid == os.getpid() or not any(
                    parent.pid == os.getpid()
                    for parent in candidate.parents()):
                self.uncertain = True
                self.uncertain_reason = (
                    "resolved pid %s is not a descendant of this process"
                    % pid)
                return
            self.root = candidate
            self._pin(candidate)
        except Exception:
            # NoSuchProcess (already gone) or unreadable: ownership
            # cannot be proven either way from the tree.
            self.uncertain = True
            self.uncertain_reason = "resolved pid %s unreadable" % pid
            return
        self.refresh()

    # -- identity bookkeeping -------------------------------------------
    def _pin(self, proc):
        try:
            create_time = proc.create_time()
        except Exception:
            self.uncertain = True
            self.uncertain_reason = "create_time unreadable for pid %s" \
                % proc.pid
            return
        self._pinned[proc.pid] = (create_time, proc)

    def identities(self):
        """Pinned (pid, create_time) pairs — for lock-file recording."""
        return [{"pid": pid, "create_time": create_time}
                for pid, (create_time, _proc)
                in sorted(self._pinned.items())]

    @property
    def root_pid(self):
        return self.root.pid if self.root is not None else None

    def refresh(self):
        """Adopt current descendants of every pinned process.

        The driver may exit before a pinned browser child; that child
        may spawn more descendants during shutdown, and its pinned
        birth identity still proves ownership after reparenting.
        """
        if self._psutil is None or not self._pinned:
            return
        for _create_time, parent in list(self._pinned.values()):
            try:
                if not self._identity_alive(parent):
                    continue
                for child in parent.children(recursive=True):
                    if child.pid not in self._pinned \
                            and child.pid != os.getpid():
                        self._pin(child)
            except Exception:
                # A parent vanishing mid-walk is normal during exit;
                # identity checks below decide what is still alive.
                continue
        self._adopt_profile_dir_processes()

    def _adopt_profile_dir_processes(self):
        """Adopt live processes referencing this exact profile dir.

        F13: a descendant born after capture whose parent died
        before the next refresh was never pinned, so is_dead()
        proved death while it still held the profile dir. An exact
        user-data-dir argument (born no earlier than the root) is
        ownership proof enough to pin; AccessDenied cmdlines are
        skipped here but _identity_alive never calls them dead.
        """
        if self._psutil is None or not self.user_data_dir \
                or self.root is None:
            return
        needle = os.path.normcase(os.path.normpath(self.user_data_dir))
        try:
            root_ct = self._pinned[self.root.pid][0]
        except Exception:
            root_ct = 0
        try:
            procs = self._psutil.process_iter(["pid", "cmdline"])
        except Exception:
            return
        for proc in procs:
            try:
                pid = proc.info["pid"]
                if pid in self._pinned or pid == os.getpid():
                    continue
                hit = False
                for part in proc.info.get("cmdline") or []:
                    cand = os.path.normcase(os.path.normpath(
                        str(part).strip('"').split("=", 1)[-1]
                        if "=" in str(part) else str(part).strip('"')))
                    if cand == needle or cand.startswith(
                            needle + os.sep):
                        hit = True
                        break
                if not hit:
                    continue
                if proc.create_time() < root_ct - 5.0:
                    continue  # predates this launch: not ours
                self._pin(proc)
            except Exception:
                continue

    def _identity_alive(self, proc):
        """True only when the pinned identity is still the live process.

        A create_time mismatch means the PID was recycled: the pinned
        process is dead and the new owner must never be signalled.
        Zombies count as dead.
        """
        pinned = self._pinned.get(proc.pid)
        if pinned is None:
            return False
        create_time = pinned[0]
        try:
            if not proc.is_running():
                return False
            if proc.status() == self._psutil.STATUS_ZOMBIE:
                return False
            return abs(proc.create_time() - create_time) <= 1.0
        except Exception as exc:
            # F13: AccessDenied (elevated/other-user child) is
            # ALIVE/uncertain, never dead — calling it dead released
            # the lock under a live browser. NoSuchProcess is dead.
            if self._psutil is not None and isinstance(
                    exc, getattr(self._psutil, "AccessDenied", ())):
                return True
            if type(exc).__name__ == "AccessDenied":
                return True
            return False

    def alive_processes(self):
        """Pinned processes still alive under their pinned identity."""
        self.refresh()
        return [proc for _ct, proc in list(self._pinned.values())
                if self._identity_alive(proc)]

    def is_dead(self):
        """True when exit is proven: a verified tree with nobody alive.

        An uncertain tree never proves death on its own.
        """
        if self.uncertain or self.root is None:
            return False
        return not self.alive_processes()

    # -- graduated termination ------------------------------------------
    def _wait_dead(self, procs, timeout_s):
        """Wait up to ``timeout_s``; return identity-verified survivors."""
        deadline = time.time() + max(0.0, timeout_s)
        survivors = [p for p in procs if self._identity_alive(p)]
        while survivors and time.time() < deadline:
            time.sleep(min(0.1, max(0.0, deadline - time.time())))
            survivors = [p for p in survivors if self._identity_alive(p)]
        return survivors

    def _signal(self, procs, method):
        """Signal only identity-reverified processes; return signalled."""
        signalled = []
        for proc in procs:
            if proc.pid == os.getpid():
                continue
            if not self._identity_alive(proc):
                continue  # dead or recycled — never signal
            try:
                getattr(proc, method)()
                signalled.append(proc.pid)
            except Exception:
                # NoSuchProcess races are fine; anything else means we
                # could not signal an owned process -> uncertain.
                if self._identity_alive(proc):
                    self.uncertain = True
                    self.uncertain_reason = (
                        "could not %s owned pid %s" % (method, proc.pid))
        return signalled

    def finish_descendants(self, grace_s=2.0):
        """Terminate browser descendants, leave the driver root alive.

        Phase 3 experiment finding: killing the Playwright driver
        root wedges the owner's ``close()`` (Camoufox ``__exit__``
        hangs on a dead driver), so the relay monitor kills only
        the browser processes; the driver then observes the context
        close and the owner's teardown returns normally. Identity
        rules identical to finish(). Returns signalled PIDs; raises
        BrowserTerminationError when descendants survive.
        """
        if self.uncertain or self.root is None:
            raise BrowserTerminationError(
                "%s (%s)" % (EXIT_UNCONFIRMED_MESSAGE,
                              self.uncertain_reason or "no owned root"))
        signalled = []
        for method in ("terminate", "kill"):
            self.refresh()
            descendants = [p for p in self.alive_processes()
                           if p.pid != self.root_pid]
            if not descendants:
                return signalled
            signalled += self._signal(descendants, method)
            self._wait_dead(descendants, grace_s)
        self.refresh()
        survivors = [p for p in self.alive_processes()
                     if p.pid != self.root_pid]
        if survivors:
            raise BrowserTerminationError(EXIT_UNCONFIRMED_MESSAGE)
        return signalled

    def finish(self, grace_s=5.0):
        """Graduated terminate -> kill with exit confirmation.

        Adopts descendants (including any born during the grace
        period) before signalling. Returns the PIDs signalled.
        Raises :class:`BrowserTerminationError` when exit cannot be
        confirmed — callers must retain session + lock and offer a
        retry Stop. Never scans or kills by name.
        """
        if self.uncertain or self.root is None:
            raise BrowserTerminationError(
                "%s (%s)" % (EXIT_UNCONFIRMED_MESSAGE,
                              self.uncertain_reason or "no owned root"))
        signalled = []
        # Grace first: a browser already closing gets time to exit on
        # its own before any signal (children included).
        alive = self._wait_dead(self.alive_processes(), grace_s)
        # Adopt anything born during the grace period, then terminate
        # descendants BEFORE the root: while the root lives, refresh()
        # can still adopt children born during descendant teardown.
        self.refresh()
        alive = self.alive_processes()
        descendants = [p for p in alive if p.pid != self.root_pid]
        if descendants:
            signalled += self._signal(descendants, "terminate")
            self._wait_dead(descendants, grace_s)
            self.refresh()
            newborns = [p for p in self.alive_processes()
                        if p.pid != self.root_pid and p not in descendants]
            if newborns:
                signalled += self._signal(newborns, "terminate")
                self._wait_dead(newborns, grace_s)
        alive = self.alive_processes()
        if alive:
            signalled += self._signal(alive, "terminate")
            alive = self._wait_dead(alive, grace_s)
        if alive:
            signalled += self._signal(alive, "kill")
            alive = self._wait_dead(alive, grace_s)
        # Final adoption sweep: a survivor's last child must not leak.
        self.refresh()
        survivors = self.alive_processes()
        if survivors:
            signalled += self._signal(survivors, "kill")
            survivors = self._wait_dead(survivors, grace_s)
        if survivors or self.uncertain:
            raise BrowserTerminationError(EXIT_UNCONFIRMED_MESSAGE)
        return signalled


def capture_process_tree(launched, user_data_dir=None):
    """Resolve + pin the owned tree for a launched browser handle."""
    if user_data_dir is None:
        user_data_dir = getattr(launched, "_user_data_dir", None)
    tree = OwnedProcessTree(resolve_browser_pid(launched),
                            user_data_dir=user_data_dir)
    try:
        launched._process_tree = tree
    except Exception:
        pass
    return tree


def attach_tree_and_record(launched, lock=None):
    """Capture the tree NOW and record identities in the lock (F10).

    Every launch surface calls this immediately after the browser
    exists (engines call it inside launch when the persona carries
    ``_profile_lock``), so a dashboard crash at any later point —
    including mid-launch tab restore — leaves a lock whose
    staleness requires the browser to be dead too.
    """
    tree = capture_process_tree(launched)
    if lock is not None and tree is not None:
        try:
            lock.record_browser_processes(tree.identities())
        except Exception:
            pass
    return tree


def tree_proven_dead(tree):
    return bool(tree is not None and not tree.uncertain
                and tree.is_dead())


def close_and_confirm(launched, lock=None, tree=None,
                      grace_s=5.0, label="browser"):
    """Close a launched browser; release ``lock`` only on proof.

    F11/F19 shared helper for every surface (warmup/RPA/health/
    cookies/sync/drive/cli/migrate/inspector):
    - tree already proven dead (driver SIGKILLed): NEVER call the
      driver teardown (it wedges forever, real-browser proven);
      mark skip-driver and let the wrapper stop its relay only.
    - close() returns/raises unconfirmed: graduated tree finish,
      then skip-driver close; survivors keep the lock held and
      this returns False (exit unconfirmed, logged loudly).
    - uncertain tree + close() success is the available proof
      (labelled unverified in the log), matching the GUI confirmer.
    A watchdog finishes browser descendants if close() wedges
    while the tree is still alive.
    """
    import threading
    if launched is None:
        if lock is not None:
            lock.release()
        return True
    if tree is None:
        tree = getattr(launched, "_process_tree", None)
    if tree is None:
        try:
            tree = capture_process_tree(launched)
        except Exception:
            tree = None
    def _skip_driver_close():
        try:
            launched._skip_driver_teardown = True
        except Exception:
            pass
        try:
            launched.close()
        except Exception:
            pass
    if tree_proven_dead(tree):
        print("[CLOSE] %s: browser tree proven dead; skipping "
              "driver teardown (would wedge), stopping relay only"
              % label, flush=True)
        _skip_driver_close()
        if lock is not None:
            lock.release()
        return True
    done = threading.Event()
    def _watchdog():
        if done.wait(max(15.0, grace_s * 3)):
            return
        if tree is not None and not tree.uncertain \
                and not tree.is_dead():
            print("[CLOSE] %s: close() wedged; finishing browser "
                  "descendants to unblock owner teardown" % label,
                  flush=True)
            try:
                tree.finish_descendants(grace_s=2.0)
            except Exception:
                pass
    threading.Thread(target=_watchdog, daemon=True,
                     name="close-watchdog").start()
    close_ok = True
    try:
        if launched.close() is False:
            close_ok = False
    except Exception as exc:
        close_ok = False
        print("[CLOSE] %s: close() raised %s: %s"
              % (label, type(exc).__name__, exc), flush=True)
    finally:
        done.set()
    if tree_proven_dead(tree):
        if lock is not None:
            lock.release()
        return True
    if close_ok and (tree is None or tree.uncertain):
        print("[CLOSE] %s: closed (exit unverified: tree not "
              "pinnable)" % label, flush=True)
        if lock is not None:
            lock.release()
        return True
    if tree is not None and not tree.uncertain:
        try:
            tree.finish(grace_s=grace_s)
        except BrowserTerminationError:
            print("[CLOSE] %s: EXIT UNCONFIRMED — lock retained "
                  "until browser proven dead" % label, flush=True)
            return False
        _skip_driver_close()
        if lock is not None:
            lock.release()
        return True
    print("[CLOSE] %s: EXIT UNCONFIRMED — lock retained" % label,
          flush=True)
    return False
