"""Scope: the one place that decides whether a request may be sent.

Pure and deterministic: no network, no model. Everything that talks to a
target goes through client.ScopedClient, which asks Scope.check() first.
"""
from __future__ import annotations

import posixpath
import time
from dataclasses import dataclass, field, asdict
from urllib.parse import urlsplit, unquote

# v1 never sends methods that replace or remove data.
ALLOWED_METHODS = ("GET", "HEAD", "OPTIONS", "POST")
DEFAULT_PORTS = {"http": 80, "https": 443}
LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str

    def __bool__(self):
        return self.allowed


def normalize_origin(url: str) -> str:
    """'HTTP://LocalHost:80/x' -> 'http://localhost:80'. Raises ValueError if unusable."""
    if any(c.isspace() or ord(c) < 32 for c in url) or "\\" in url:
        raise ValueError("URL contains whitespace, control characters or a backslash")
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise ValueError("only http and https are allowed")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError("URLs with a user name or password are not allowed")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("URL has no host")
    try:
        port = parts.port or DEFAULT_PORTS[scheme]
    except ValueError:
        raise ValueError("URL has an invalid port")
    if ":" in host:
        host = f"[{host}]"
    return f"{scheme}://{host}:{port}"


def normalize_path(path: str) -> str:
    """Decode and collapse a path the way a lenient server might, so that
    '/public/..%2fadmin' is judged as '/admin'."""
    p = path or "/"
    for _ in range(3):  # catches double encoding
        decoded = unquote(p)
        if decoded == p:
            break
        p = decoded
    p = p.replace("\\", "/")
    if not p.startswith("/"):
        p = "/" + p
    p = posixpath.normpath(p)
    while p.startswith("//"):
        p = p[1:]
    return p


def _under(path: str, prefix: str) -> bool:
    prefix = normalize_path(prefix)
    if prefix == "/":
        return True
    prefix = prefix.rstrip("/")
    return path == prefix or path.startswith(prefix + "/")


def is_loopback(origin: str) -> bool:
    host = urlsplit(origin).hostname or ""
    return host in LOOPBACK_HOSTS


@dataclass
class Scope:
    origins: list = field(default_factory=list)          # exact scheme://host:port
    allowed_paths: list = field(default_factory=lambda: ["/"])
    excluded_paths: list = field(default_factory=list)
    not_before: float = 0.0                              # epoch seconds, 0 = no start limit
    expires_at: float = 0.0                              # epoch seconds, required
    rate_per_sec: float = 5.0
    max_requests: int = 1500

    def __post_init__(self):
        self.origins = [normalize_origin(o) for o in self.origins]
        self.allowed_paths = [p for p in (self.allowed_paths or ["/"]) if p.strip()] or ["/"]
        self.excluded_paths = [p for p in (self.excluded_paths or []) if p.strip()]
        self.rate_per_sec = max(0.2, min(float(self.rate_per_sec), 20.0))
        self.max_requests = max(1, min(int(self.max_requests), 20000))

    def check(self, method: str, url: str, now: float | None = None) -> Decision:
        now = time.time() if now is None else now
        if not self.expires_at:
            return Decision(False, "scope has no expiry")
        if now >= self.expires_at:
            return Decision(False, "scope has expired")
        if now < self.not_before:
            return Decision(False, "test window has not started")
        if method.upper() not in ALLOWED_METHODS:
            return Decision(False, f"method {method.upper()} is never sent")
        try:
            origin = normalize_origin(url)
        except ValueError as e:
            return Decision(False, str(e))
        if origin not in self.origins:
            return Decision(False, f"host {origin} is outside the approved scope")
        path = normalize_path(urlsplit(url).path)
        for ex in self.excluded_paths:
            if _under(path, ex) or _under(path.lower(), ex.lower()):
                return Decision(False, f"path is excluded ({ex})")
        if not any(_under(path, a) for a in self.allowed_paths):
            return Decision(False, "path is outside the allowed paths")
        return Decision(True, "in scope")

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Scope":
        keys = cls.__dataclass_fields__.keys()
        return cls(**{k: v for k, v in d.items() if k in keys})
