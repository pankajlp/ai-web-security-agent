"""Scope, client, redaction. No network: the client is given a fake transport."""
import os
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from secagent.client import OutOfScope, ScopedClient, StopRun
from secagent.redact import excerpt, redact, secret_names
from secagent.scope import Scope, normalize_path


def scope(**kw):
    base = dict(origins=["http://localhost:8781"], expires_at=time.time() + 600, rate_per_sec=20)
    base.update(kw)
    return Scope(**base)


class ScopeTests(unittest.TestCase):
    def test_allows_in_scope(self):
        self.assertTrue(scope().check("GET", "http://localhost:8781/notes/1?x=1"))
        self.assertTrue(scope().check("post", "http://LOCALHOST:8781/login"))

    def test_other_hosts_and_ports(self):
        s = scope()
        for url in ["http://localhost:8782/", "http://127.0.0.1:8781/", "https://localhost:8781/",
                    "http://localhost.evil.example:8781/", "http://evil.example/?u=http://localhost:8781/",
                    "http://localhost:8781@evil.example/", "http://user:pw@localhost:8781/",
                    "ftp://localhost:8781/", "file:///etc/passwd", "//localhost:8781/", "http://localhost:8781\\@evil.example/",
                    "http://localhost:8781 .evil.example/"]:
            self.assertFalse(s.check("GET", url), url)

    def test_methods(self):
        for m in ("DELETE", "PUT", "PATCH", "TRACE", "CONNECT"):
            self.assertFalse(scope().check(m, "http://localhost:8781/"), m)

    def test_expiry_and_window(self):
        self.assertFalse(scope(expires_at=time.time() - 1).check("GET", "http://localhost:8781/"))
        self.assertFalse(scope(expires_at=0).check("GET", "http://localhost:8781/"))
        self.assertFalse(scope(not_before=time.time() + 60).check("GET", "http://localhost:8781/"))

    def test_excluded_paths_cannot_be_dodged(self):
        s = scope(excluded_paths=["/admin"])
        for path in ["/admin", "/admin/", "/admin/export", "/public/../admin/export", "/public/..%2fadmin",
                     "/%61dmin", "/%2561dmin", "//admin", "/./admin", "/ADMIN/export", "/public\\..\\admin",
                     "/public/%2e%2e/admin"]:
            self.assertFalse(s.check("GET", "http://localhost:8781" + path), path)
        self.assertTrue(s.check("GET", "http://localhost:8781/administrator"))
        self.assertTrue(s.check("GET", "http://localhost:8781/notes?next=/admin"))

    def test_allowed_paths(self):
        s = scope(allowed_paths=["/app"])
        self.assertTrue(s.check("GET", "http://localhost:8781/app/x"))
        self.assertFalse(s.check("GET", "http://localhost:8781/apple"))
        self.assertFalse(s.check("GET", "http://localhost:8781/app/../etc/hosts"))
        self.assertFalse(s.check("GET", "http://localhost:8781/"))

    def test_normalize_path(self):
        self.assertEqual(normalize_path("/a/b/../c"), "/a/c")
        self.assertEqual(normalize_path("/a/%252e%252e/c"), "/c")

    def test_round_trip(self):
        s = scope(excluded_paths=["/x"])
        self.assertEqual(Scope.from_dict(s.to_dict()).to_dict(), s.to_dict())


class FakeTransport:
    def __init__(self, status=200, headers=(), body=b"ok"):
        self.calls, self.status, self.headers, self.body = [], status, list(headers), body

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append((method, url, dict(headers), body))
        return self.status, self.headers, self.body


class ClientTests(unittest.TestCase):
    def client(self, transport, **kw):
        self.events = []
        return ScopedClient(scope(**kw), audit=lambda e, **d: self.events.append((e, d)), transport=transport,
                            sleep=lambda s: None)

    def test_out_of_scope_is_never_sent(self):
        t = FakeTransport()
        c = self.client(t)
        with self.assertRaises(OutOfScope):
            c.request("GET", "http://evil.example/")
        with self.assertRaises(OutOfScope):
            c.request("DELETE", "http://localhost:8781/notes/1")
        self.assertEqual(t.calls, [])
        self.assertEqual(c.blocked, 2)
        self.assertEqual([e for e, _ in self.events], ["blocked", "blocked"])

    def test_redirects_are_reported_not_followed(self):
        t = FakeTransport(302, [("Location", "http://evil.example/")])
        r = self.client(t).request("GET", "http://localhost:8781/")
        self.assertEqual((r.status, r.headers["location"], len(t.calls)), (302, "http://evil.example/", 1))

    def test_budget(self):
        c = self.client(FakeTransport(), max_requests=2)
        c.request("GET", "http://localhost:8781/")
        c.request("GET", "http://localhost:8781/")
        with self.assertRaises(StopRun):
            c.request("GET", "http://localhost:8781/")
        self.assertTrue(c.stop_event.is_set())

    def test_stop_switch(self):
        t = FakeTransport()
        c = self.client(t)
        c.stop("emergency stop")
        with self.assertRaises(StopRun):
            c.request("GET", "http://localhost:8781/")
        self.assertEqual(t.calls, [])

    def test_unstable_target_stops_the_run(self):
        c = self.client(FakeTransport(500))
        with self.assertRaises(StopRun):
            for _ in range(20):
                c.request("GET", "http://localhost:8781/")
        self.assertEqual(c.sent, 8)
        self.assertIn("unstable", c.stop_reason)

    def test_expiry_mid_run_stops(self):
        c = self.client(FakeTransport())
        c.scope.expires_at = time.time() - 1
        with self.assertRaises(StopRun):
            c.request("GET", "http://localhost:8781/")

    def test_cookies_stay_with_their_role_and_origin(self):
        t = FakeTransport(200, [("Set-Cookie", "sid=abc123; Path=/; HttpOnly")])
        c = self.client(t, origins=["http://localhost:8781", "http://localhost:8782"])
        c.request("POST", "http://localhost:8781/login", role="alice")
        t.headers = []
        c.request("GET", "http://localhost:8781/notes", role="alice")
        c.request("GET", "http://localhost:8781/notes", role="bob")
        c.request("GET", "http://localhost:8781/notes")
        c.request("GET", "http://localhost:8782/notes", role="alice")
        cookies = [h.get("Cookie") for _, _, h, _ in t.calls]
        self.assertEqual(cookies, [None, "sid=abc123", None, None, None])
        self.assertEqual(c.cookie_log, [("alice", "sid", {"path", "httponly"})])

    def test_audit_log_has_no_query_values(self):
        c = self.client(FakeTransport())
        c.request("GET", "http://localhost:8781/search?q=hunter2&page=3")
        self.assertEqual(self.events[0][1]["url"], "http://localhost:8781/search?[page,q]")

    def test_rate_limit_spaces_requests(self):
        slept = []
        now = [0.0]
        c = ScopedClient(scope(rate_per_sec=2), transport=FakeTransport(),
                         sleep=lambda s: (slept.append(s), now.__setitem__(0, now[0] + s)), clock=lambda: now[0])
        for _ in range(3):
            c.request("GET", "http://localhost:8781/")
        self.assertAlmostEqual(sum(slept), 1.0, places=5)


class RedactTests(unittest.TestCase):
    def test_secrets_are_removed(self):
        text = ('Authorization: Bearer abc.def.ghi-123456\nSet-Cookie: sid=Zx81kd92; Path=/\n'
                'X-Code-Token: 3Fj2kd9A8sj2kD0sl2\n<meta name="code-token" content="Q9d8sk3Jd82jsk29dk3Ls0pw" />\n'
                'password=hunter22&user=bob {"api_key": "sk-live-9f8e7d6c5b4a3f2e1d0c"} mail me at a.b@example.com')
        out = redact(text, secrets=["hunter22"])
        for leaked in ("abc.def", "Zx81kd92", "3Fj2kd9A8sj2kD0sl2", "Q9d8sk3Jd82jsk29dk3Ls0pw", "hunter22",
                       "9f8e7d6c5b4a3f2e1d0c", "a.b@example.com"):
            self.assertNotIn(leaked, out, leaked)

    def test_canaries_survive(self):
        self.assertIn("CANARY-ALICE-9f3a2b1c", redact("Ref CANARY-ALICE-9f3a2b1c."))

    def test_plain_words_survive(self):
        self.assertEqual(redact("author: Alice wrote the sidebar notes"), "author: Alice wrote the sidebar notes")

    def test_excerpt_centres_on_needle(self):
        text = "a" * 1000 + "NEEDLE" + "b" * 1000
        out = excerpt(text, "NEEDLE", 100)
        self.assertIn("NEEDLE", out)
        self.assertLess(len(out), 140)

    def test_secret_names_reports_names_only(self):
        html = '<meta name="code-token" content="Q9d8sk3Jd82jsk29dk3Ls0pw"><script>const apiKey = "abcdefghijklmnop1234";</script>'
        self.assertEqual(secret_names(html), ["code-token", "apiKey"])
        self.assertEqual(secret_names("<p>token of appreciation</p>"), [])


if __name__ == "__main__":
    unittest.main()
