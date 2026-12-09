"""Local relay for authenticated SOCKS proxies (via pproxy, MIT).

Why this exists: Playwright refuses to launch ANY browser with a SOCKS4
or SOCKS5 proxy that carries a username/password — its
``normalizeProxySettings`` throws "Browser does not support socks5 proxy
authentication" for Chromium and Firefox alike. Real antidetect
browsers solve this with a local relay, and so do we:

* the browser gets a plain ``socks5://127.0.0.1:<port>`` proxy with no
  credentials (which Playwright accepts), while
* a `pproxy <https://github.com/qwj/python-proxy>`_ server running in a
  thread inside this process forwards every connection to the real
  upstream proxy, performing the username/password handshake itself.

The relay binds loopback only, lives exactly as long as the launched
browser (callers attach it to the launched-profile object and stop it
from ``close()``), and never logs credentials.

Only SOCKS proxies WITH a username need the relay: HTTP(S) proxy auth
is supported by Playwright directly, and credential-free SOCKS proxies
work as-is.
"""

import asyncio
import threading

#: Proxy types Playwright cannot authenticate at launch time.
_AUTH_BLOCKED_TYPES = ("socks5", "socks4")


def needs_relay(proxy) -> bool:
    """True when ``proxy`` is a SOCKS proxy carrying credentials.

    ``proxy`` is a ProxyManager-style dict (``type``/``host``/``port``/
    ``username``/``password``) or None.
    """
    if not proxy:
        return False
    ptype = str(proxy.get("type") or "").strip().lower()
    return ptype in _AUTH_BLOCKED_TYPES and bool(proxy.get("username"))


def _upstream_uri(proxy) -> str:
    """pproxy URI for the real proxy, credentials in the ``#user:pass``
    fragment (pproxy's documented auth slot)."""
    ptype = str(proxy.get("type") or "socks5").strip().lower()
    user = proxy.get("username") or ""
    password = proxy.get("password") or ""
    return "%s://%s:%s#%s:%s" % (
        ptype, proxy["host"], int(proxy["port"]), user, password)


class LocalProxyRelay:
    """One loopback relay listener forwarding to one upstream proxy.

    Start it BEFORE building the browser launch (the returned
    :meth:`local_proxy` dict is what the browser must use), and stop it
    when the browser closes. Thread-safe: the pproxy server runs on its
    own event loop in a daemon thread.
    """

    def __init__(self, proxy):
        if not needs_relay(proxy):
            raise ValueError(
                "proxy does not need a relay (only authenticated "
                "SOCKS4/SOCKS5 proxies do)")
        self._proxy = dict(proxy)
        self._loop = None
        self._server = None
        self._handler = None
        self._thread = None
        self.port = None
        self._started = threading.Event()
        self._start_error = None

    # -- lifecycle ------------------------------------------------------
    def start(self, timeout=15.0):
        """Start the relay thread; returns the local proxy dict.

        Raises RuntimeError when pproxy is missing or the listener
        cannot be created — launching without the proxy instead would
        silently leak the real IP, so failure must stay loud.
        """
        try:
            import pproxy  # noqa: F401  (lazy: clear error when missing)
        except ImportError as exc:
            raise RuntimeError(
                "pproxy is not installed; run pc\\setup.bat (or pip "
                "install pproxy) so authenticated SOCKS proxies can be "
                "relayed locally") from exc
        self._thread = threading.Thread(
            target=self._run, name="proxy-relay", daemon=True)
        self._thread.start()
        if not self._started.wait(timeout):
            raise RuntimeError("local proxy relay did not start in time")
        if self._start_error is not None:
            raise RuntimeError(
                "local proxy relay failed to start: %s" % self._start_error)
        return self.local_proxy()

    def _run(self):
        import pproxy

        loop = asyncio.new_event_loop()
        self._loop = loop
        asyncio.set_event_loop(loop)
        try:
            server = pproxy.Server("socks5://127.0.0.1:0")
            remote = pproxy.Connection(_upstream_uri(self._proxy))
            args = dict(rserver=[remote], ruport=False,
                        salgorithm="fa", debug=0)
            self._handler = loop.run_until_complete(
                server.start_server(args))
            self.port = self._handler.sockets[0].getsockname()[1]
        except Exception as exc:  # surfaced by start()
            self._start_error = exc
            self._started.set()
            return
        self._started.set()
        try:
            loop.run_forever()
        finally:
            try:
                loop.close()
            except Exception:
                pass

    def local_proxy(self):
        """ProxyManager-style dict for the loopback relay (no auth)."""
        if self.port is None:
            raise RuntimeError("relay is not started")
        return {"type": "socks5", "host": "127.0.0.1", "port": self.port,
                "username": None, "password": None}

    def stop(self):
        """Stop the listener and the relay thread. Idempotent."""
        loop, handler = self._loop, self._handler
        if loop is not None and handler is not None:
            def _close():
                try:
                    handler.close()
                except Exception:
                    pass
                for task in asyncio.all_tasks(loop):
                    task.cancel()
                loop.stop()
            try:
                loop.call_soon_threadsafe(_close)
            except RuntimeError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        self._handler = None
        self.port = None

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *args):
        self.stop()
        return False


def relay_for(proxy):
    """Start a relay for ``proxy`` when one is needed.

    Returns ``(effective_proxy, relay)``: the proxy dict the browser
    should use (the loopback relay when relaying, else the original
    dict) and the :class:`LocalProxyRelay` to stop at browser close
    (None when no relay was needed).
    """
    if not needs_relay(proxy):
        return proxy, None
    relay = LocalProxyRelay(proxy)
    local = relay.start()
    return local, relay
