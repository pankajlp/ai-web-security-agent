"""Browser discovery (optional, needs Playwright): loads pages in headless Chromium so that links and
API calls created by JavaScript are found.

Safety: the browser never talks to the network on its own. Every request it wants to make is
intercepted and must pass ScopedClient.admit() (stop switch, scope, budget, rate limit, audit log).
- Only GET and HEAD are let through; anything a page tries to send with another method is recorded, not sent.
- Redirects are followed by us one hop at a time, each hop admitted separately.
- Web sockets and service workers are blocked; requests to other sites (analytics, fonts, CDNs) are refused.
- Nothing is clicked and no form is filled in.
"""
from __future__ import annotations

from urllib.parse import urldefrag, urljoin, urlsplit

from .client import OutOfScope, StopRun
from .crawl import ASSET_EXT, RISKY_LINK, STATIC_EXT

try:
    from playwright.sync_api import sync_playwright
    AVAILABLE = True
except Exception:          # not installed: the rest of the tool works without it
    sync_playwright = None
    AVAILABLE = False

REDIRECTS = (301, 302, 303, 307, 308)
COLLECT = """() => ({
  links: [...document.querySelectorAll('a[href]')].map(a => a.href),
  forms: [...document.querySelectorAll('form')].map(f => ({action: f.action || location.href, method: (f.getAttribute('method') || 'get').toLowerCase(),
          fields: [...f.querySelectorAll('input[name],textarea[name],select[name]')].map(i => i.name)})),
})"""


def discover(client, seeds, role=None, max_pages=25, settle_ms=6000):
    """Visit pages in a real browser as `role`. Returns
    {"urls": set of in-scope URLs seen (links and GET calls made by scripts),
     "calls": [(method, url)] the pages tried to send with a method we do not send,
     "forms": [...], "visited": n, "refused": n, "error": ""}"""
    out = {"urls": set(), "calls": [], "forms": [], "visited": 0, "refused": 0, "error": ""}
    if not AVAILABLE:
        out["error"] = "Playwright is not installed"
        return out
    stop = []

    def handle(route):
        req = route.request
        try:
            if req.method not in ("GET", "HEAD"):
                if client.scope.check("POST", req.url) and (req.method, req.url) not in out["calls"]:
                    out["calls"].append((req.method, req.url))
                return route.abort()
            url = req.url
            for _ in range(6):
                client.admit(req.method, url, role=role)
                resp = route.fetch(url=url, max_redirects=0, timeout=15000)
                if resp.status in REDIRECTS and resp.headers.get("location"):
                    url = urljoin(url, resp.headers["location"])
                    continue
                if req.resource_type in ("xhr", "fetch", "document") and not ASSET_EXT.search(urlsplit(url).path):
                    out["urls"].add(urldefrag(url)[0])
                return route.fulfill(response=resp)
            route.abort()
        except OutOfScope:
            out["refused"] += 1
            route.abort()
        except StopRun as e:
            stop.append(e)
            route.abort()
        except Exception:
            try:
                route.abort()
            except Exception:
                pass

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            ctx = browser.new_context(service_workers="block", accept_downloads=False,
                                      user_agent="ai-web-security-agent/0.1 (authorized assessment; headless browser)")
            ctx.route("**/*", handle)
            ctx.route_web_socket("**/*", lambda ws: ws.close())
            if role:
                for origin in client.scope.origins:
                    cookies = [{"name": k, "value": v, "url": origin} for k, v in client.cookies_for(role, origin).items()]
                    if cookies:
                        ctx.add_cookies(cookies)
            page = ctx.new_page()
            page.on("dialog", lambda d: d.dismiss())
            queue, seen = list(seeds), set()
            while queue and out["visited"] < max_pages and not stop:
                url = urldefrag(queue.pop(0))[0]
                path = urlsplit(url).path
                if url in seen or ASSET_EXT.search(path) or STATIC_EXT.search(path) or RISKY_LINK.search(path) \
                        or not client.scope.check("GET", url):
                    continue
                seen.add(url)
                try:
                    page.goto(url, wait_until="domcontentloaded", timeout=15000)
                    try:
                        page.wait_for_load_state("networkidle", timeout=settle_ms)
                    except Exception:
                        pass
                    found = page.evaluate(COLLECT)
                except Exception:
                    continue
                out["visited"] += 1
                for link in found["links"]:
                    link = urldefrag(link)[0]
                    if link.startswith("http") and client.scope.check("GET", link) and not RISKY_LINK.search(urlsplit(link).path):
                        out["urls"].add(link)
                        queue.append(link)
                for f in found["forms"]:
                    if f["fields"] and f not in out["forms"]:
                        out["forms"].append(f)
        finally:
            browser.close()
    if stop:
        raise stop[0]
    return out
