"""ScopedClient: the only code path that sends a request to a target.

Enforces, in this order: stop switch, scope, request budget, rate limit.
Never follows redirects, never uses a proxy, caps response size, and stops
the run if the target starts failing repeatedly.
"""
from __future__ import annotations

import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from .scope import Scope, normalize_origin

MAX_BODY = 400_000
UNSTABLE_AFTER = 8          # consecutive 5xx / connection failures
USER_AGENT = "ai-web-security-agent/0.1 (authorized assessment)"


class StopRun(Exception):
    """The run must stop now (stop button, budget, expiry, unstable target)."""


class OutOfScope(Exception):
    """A request was refused by the scope. Nothing was sent."""


class Response:
    def __init__(self, url, status, headers, body, elapsed, truncated=False, error=""):
        self.url = url
        self.status = status
        self.header_list = headers                      # [(name, value)]
        self.headers = {}
        for k, v in headers:
            self.headers.setdefault(k.lower(), v)
        self.body = body
        self.elapsed = elapsed
        self.truncated = truncated
        self.error = error

    @property
    def content_type(self):
        return self.headers.get("content-type", "").split(";")[0].strip().lower()

    @property
    def is_html(self):
        return "html" in self.content_type


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def urllib_transport(method, url, headers, body, timeout):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        resp = opener.open(req, timeout=timeout)
        status = resp.status
    except urllib.error.HTTPError as e:
        resp, status = e, e.code
    with resp:
        raw = resp.read(MAX_BODY + 1)
        return status, list(resp.headers.items()), raw


class ScopedClient:
    def __init__(self, scope: Scope, audit=None, stop_event=None, transport=None,
                 sleep=time.sleep, clock=time.monotonic):
        self.scope = scope
        self.audit = audit or (lambda event, **detail: None)
        self.stop_event = stop_event or threading.Event()
        self.stop_reason = ""
        self.transport = transport or urllib_transport
        self._sleep, self._clock = sleep, clock
        self._lock = threading.Lock()
        self._next_slot = 0.0
        self.sent = 0
        self.blocked = 0
        self._failures = 0
        self._jar = {}            # (role, origin) -> {name: value}
        self.cookie_log = []      # (role, cookie name, lowercased attribute names)

    # -- control -----------------------------------------------------------
    def stop(self, reason: str):
        if not self.stop_event.is_set():
            self.stop_reason = reason
            self.stop_event.set()
            self.audit("stop", reason=reason)

    def _wait_for_slot(self):
        with self._lock:
            now = self._clock()
            wait = max(0.0, self._next_slot - now)
            self._next_slot = max(now, self._next_slot) + 1.0 / self.scope.rate_per_sec
        while wait > 0:
            if self.stop_event.is_set():
                raise StopRun(self.stop_reason or "stopped")
            step = min(wait, 0.2)
            self._sleep(step)
            wait -= step

    def admit(self, method, url, *, role=None, check="browser"):
        """The same gates as request(), for a request the built-in browser is about to send itself:
        stop switch, scope, budget, rate limit, audit. Raises OutOfScope / StopRun; returns nothing."""
        method = method.upper()
        if self.stop_event.is_set():
            raise StopRun(self.stop_reason or "stopped")
        decision = self.scope.check(method, url)
        if not decision:
            self.blocked += 1
            self.audit("blocked", method=method, url=_loggable(url), reason=decision.reason, check=check)
            raise OutOfScope(decision.reason)
        if self.sent >= self.scope.max_requests:
            self.stop("request budget used up")
            raise StopRun(self.stop_reason)
        self._wait_for_slot()
        self.sent += 1
        self.audit("request", method=method, url=_loggable(url), status=-1, role=role or "", check=check)

    def cookies_for(self, role, origin) -> dict:
        return dict(self._jar.get((role, normalize_origin(origin)), {}))

    # -- the request -------------------------------------------------------
    def request(self, method, url, *, headers=None, body=None, role=None,
                check="", timeout=10) -> Response:
        method = method.upper()
        if self.stop_event.is_set():
            raise StopRun(self.stop_reason or "stopped")
        decision = self.scope.check(method, url)
        if not decision:
            self.blocked += 1
            self.audit("blocked", method=method, url=_loggable(url), reason=decision.reason, check=check)
            if "expired" in decision.reason:
                self.stop(decision.reason)
                raise StopRun(decision.reason)
            raise OutOfScope(decision.reason)
        if self.sent >= self.scope.max_requests:
            self.stop("request budget used up")
            raise StopRun(self.stop_reason)
        self._wait_for_slot()

        origin = normalize_origin(url)
        send = {"User-Agent": USER_AGENT, "Accept": "*/*"}
        send.update(headers or {})
        jar = self._jar.get((role, origin)) if role else None
        if jar and "Cookie" not in send:
            send["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
        if isinstance(body, str):
            body = body.encode()

        self.sent += 1
        started = self._clock()
        try:
            status, hdrs, raw = self.transport(method, url, send, body, timeout)
            error = ""
        except Exception as e:  # connection refused, timeout, TLS failure
            status, hdrs, raw, error = 0, [], b"", f"{type(e).__name__}: {e}"
        elapsed = self._clock() - started
        truncated = len(raw) > MAX_BODY
        resp = Response(url, status, hdrs, raw[:MAX_BODY].decode("utf-8", "replace"),
                        elapsed, truncated, error)
        if role:
            self._store_cookies(role, origin, hdrs)
        self.audit("request", method=method, url=_loggable(url), status=status, role=role or "", check=check)

        if status == 0 or status >= 500:
            self._failures += 1
            if self._failures >= UNSTABLE_AFTER:
                self.stop("target looks unstable (repeated errors); stopped to be safe")
                raise StopRun(self.stop_reason)
        else:
            self._failures = 0
        return resp

    def _store_cookies(self, role, origin, hdrs):
        for k, v in hdrs:
            if k.lower() != "set-cookie":
                continue
            first, *attrs = [p.strip() for p in v.split(";")]
            if "=" not in first:
                continue
            name, value = first.split("=", 1)
            self._jar.setdefault((role, origin), {})[name] = value
            self.cookie_log.append((role, name, {a.split("=")[0].lower() for a in attrs}))

    def set_cookie(self, role, origin, name, value):
        """Use a session that already exists (for sites whose sign-in the agent must not drive, e.g. Google)."""
        self._jar.setdefault((role, normalize_origin(origin)), {})[name] = value

    def has_session(self, role) -> bool:
        return any(r == role and jar for (r, _), jar in self._jar.items())


def _loggable(url: str) -> str:
    """Path only, plus parameter names: query values never go into the audit log."""
    p = urlsplit(url)
    names = ",".join(sorted({kv.split("=")[0] for kv in p.query.split("&") if kv}))
    return f"{p.scheme}://{p.netloc}{p.path}" + (f"?[{names}]" if names else "")
