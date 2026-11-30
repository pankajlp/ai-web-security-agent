"""Browser discovery must not let the browser reach anything the scope refuses."""
import os
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from secagent import browser
from secagent.client import ScopedClient
from secagent.scope import Scope


def server(routes, hits):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _do(self):
            hits.append((self.command, self.path))
            status, headers, body = routes(self)
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        do_GET = do_POST = _do
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


@unittest.skipUnless(browser.AVAILABLE, "Playwright is not installed")
class BrowserScopeTests(unittest.TestCase):
    def test_browser_stays_inside_scope(self):
        outside_hits, inside_hits = [], []
        outside = server(lambda h: (200, {"Content-Type": "text/plain", "Access-Control-Allow-Origin": "*"}, b"outside"), outside_hits)
        out = f"http://127.0.0.1:{outside.server_address[1]}"

        def routes(h):
            html = {"Content-Type": "text/html"}
            if h.path == "/":
                return 200, html, (f'<a href="/static-link">a</a><a href="/logout">out</a><a href="{out}/elsewhere">x</a>'
                                   f'<img src="{out}/pixel.png"><script src="{out}/lib.js"></script><div id="d"></div><script>'
                                   'document.getElementById("d").innerHTML=\'<a href="/made-by-js?id=7">j</a>\';'
                                   f'fetch("/api/list");fetch("{out}/beacon");fetch("/api/save",{{method:"POST",body:"x"}});'
                                   f'new WebSocket("ws://127.0.0.1:{outside.server_address[1]}/ws");</script>').encode()
            if h.path == "/static-link":
                return 302, {"Location": f"{out}/redirected"}, b""
            if h.path == "/api/list":
                return 200, {"Content-Type": "application/json"}, b"[]"
            return 200, html, b"<p>ok</p>"
        inside = server(routes, inside_hits)
        base = f"http://127.0.0.1:{inside.server_address[1]}"
        events = []
        client = ScopedClient(Scope(origins=[base], expires_at=time.time() + 300, rate_per_sec=20, max_requests=200),
                              audit=lambda e, **d: events.append((e, d)))
        try:
            found = browser.discover(client, [base + "/"], max_pages=10, settle_ms=2500)
        finally:
            inside.shutdown(); outside.shutdown()
        self.assertEqual(outside_hits, [], "the browser reached a host outside the scope")
        self.assertIn(base + "/made-by-js?id=7", found["urls"])
        self.assertIn(base + "/api/list", found["urls"])
        self.assertIn(("POST", base + "/api/save"), found["calls"])
        self.assertNotIn(("POST", "/api/save"), inside_hits, "a page's POST was sent")
        self.assertNotIn(("GET", "/logout"), inside_hits, "a sign-out link was followed")
        self.assertGreaterEqual(found["refused"], 3)
        # every request the target received was first admitted (and so logged)
        logged = sum(1 for e, _ in events if e == "request")
        self.assertEqual(logged, len(inside_hits))
        self.assertEqual(client.sent, len(inside_hits))


if __name__ == "__main__":
    unittest.main()
