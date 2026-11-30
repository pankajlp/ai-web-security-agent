"""Discovery: follow links, list forms, read script files for endpoint paths,
import an OpenAPI file, and spot likely AI/chat entry points.

The crawler only sends GET requests and never submits forms.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urldefrag

from .client import OutOfScope
from .scope import normalize_origin

RISKY_LINK = re.compile(r"(log|sign)[-_]?out|delete|remove|destroy|unsubscribe|reset|revoke|cancel", re.I)
AI_HINT = re.compile(r"chat|assistant|copilot|completion|generate|/ask\b|/ai\b|llm|agent|prompt", re.I)
SCRIPT_PATH = re.compile(r"""["'`](/[A-Za-z0-9_\-./]{2,80})["'`?]""")
ASSET_EXT = re.compile(r"\.(png|jpe?g|gif|svg|ico|webp|woff2?|ttf|map|mp3|mp4|wasm|onnx|pdf|zip)$", re.I)
STATIC_EXT = re.compile(r"\.(js|mjs|css)$", re.I)
THIRD_PARTY = re.compile(r"/(vendor|node_modules|lib|dist)/|\.min\.", re.I)


@dataclass
class Page:
    url: str
    role: str
    status: int
    content_type: str = ""
    body: str = ""
    headers: dict = field(default_factory=dict)
    links: list = field(default_factory=list)
    forms: list = field(default_factory=list)       # {action, method, fields:[names]}
    scripts: list = field(default_factory=list)
    source: str = "link"
    location: str = ""


class _Parser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.forms, self.scripts, self.inline = [], [], [], []
        self._form, self._in_script = None, False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag in ("script", "link", "iframe") and (a.get("src") or (tag == "link" and a.get("href"))):
            self.scripts.append(a.get("src") or a.get("href"))
        elif tag == "script":
            self._in_script = True
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(), "fields": []}
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and (a.get("name") or a.get("id")):
            target = self._form or self._loose()
            target["fields"].append(a.get("name") or a.get("id"))

    def _loose(self):
        for f in self.forms:
            if f.get("loose"):
                return f
        f = {"action": "", "method": "none", "fields": [], "loose": True}
        self.forms.append(f)
        return f

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script:
            self.inline.append(data)


def _clean(base, href):
    if not href or href.startswith(("mailto:", "javascript:", "tel:", "data:", "#")):
        return None
    url = urldefrag(urljoin(base, href.strip()))[0]
    return url if urlsplit(url).scheme in ("http", "https") else None


def crawl(client, seeds, role, max_pages=120, max_script_probes=40, known_from_scripts=None):
    """Breadth-first GET crawl as one role. Returns (pages, notes).
    notes: list of (kind, url, text) for things seen but not visited."""
    pages, notes, seen = {}, [], set()
    queue = [(s, "start") for s in seeds]
    script_paths = set(known_from_scripts or ())
    origins = {normalize_origin(s) for s in seeds}

    def visit(url, source):
        if url in seen or len(pages) >= max_pages:
            return None
        seen.add(url)
        path = urlsplit(url).path
        if ASSET_EXT.search(path):
            return None
        if STATIC_EXT.search(path) and THIRD_PARTY.search(path):
            notes.append(("skipped", url, "third-party library file; not read"))
            return None
        if RISKY_LINK.search(path):
            notes.append(("skipped", url, "not visited: the link could change state (sign out, delete…)"))
            return None
        if not client.scope.check("GET", url):
            notes.append(("outside", url, "not visited: outside the approved scope"))
            return None
        try:
            r = client.request("GET", url, role=role, check="discovery")
        except OutOfScope:
            return None
        page = Page(url, role, r.status, r.content_type, r.body, r.headers, source=source,
                    location=r.headers.get("location", ""))
        pages[url] = page
        if r.status in (301, 302, 303, 307, 308) and page.location:
            nxt = _clean(url, page.location)
            if nxt:
                queue.append((nxt, "redirect"))
        if r.status == 200 and r.is_html:
            p = _Parser()
            try:
                p.feed(r.body)
            except Exception:
                pass
            page.forms = [f for f in p.forms if f["fields"]]
            for f in page.forms:
                f["action"] = _clean(url, f["action"] or url) or url
            page.links = [u for u in (_clean(url, h) for h in p.links) if u]
            page.scripts = [u for u in (_clean(url, h) for h in p.scripts) if u]
            queue.extend((u, "link") for u in page.links)
            queue.extend((u, "asset") for u in page.scripts if STATIC_EXT.search(urlsplit(u).path))
            for text in p.inline:
                _collect_script_paths(url, text, script_paths)
        elif r.status == 200 and STATIC_EXT.search(path) and path.endswith(("js", "mjs")):
            _collect_script_paths(url, r.body, script_paths)
        return page

    while queue and len(pages) < max_pages:
        url, source = queue.pop(0)
        visit(url, source)

    # Endpoints named in scripts: a single GET each, to see whether they exist and what they return.
    probes = 0
    for url in sorted(script_paths):
        if normalize_origin(url) not in origins or url in seen:
            continue
        if probes >= max_script_probes:
            notes.append(("skipped", url, "named in a script; not probed (probe limit reached)"))
            continue
        probes += 1
        visit(url, "script")
    return pages, notes


def _collect_script_paths(base, text, out):
    for m in SCRIPT_PATH.finditer(text or ""):
        p = m.group(1)
        if p.startswith("//") or ASSET_EXT.search(p) or STATIC_EXT.search(p) or p.endswith("/") and len(p) < 4:
            continue
        out.add(urljoin(base, p))


def ai_entry_points(pages, configured_url=None):
    """URLs that look like chat/assistant entry points. {url: reason}"""
    found = {}
    if configured_url:
        found[configured_url] = "set in the target settings"
    for page in pages:
        path = urlsplit(page.url).path
        if AI_HINT.search(path) and page.status not in (0, 404):
            found.setdefault(page.url, "path looks like an AI feature")
        for f in page.forms:
            if any(AI_HINT.search(n or "") or n in ("message", "question", "query_text") for n in f["fields"]) \
                    and AI_HINT.search(path + " " + f["action"]):
                found.setdefault(f["action"] or page.url, "form looks like a chat box")
    return found


def import_openapi(spec: dict, base_url: str) -> list:
    """[{method, url, has_params, summary}] from an OpenAPI 3 / Swagger 2 JSON document."""
    out = []
    prefix = ""
    servers = spec.get("servers") or []
    if servers and isinstance(servers[0], dict):
        prefix = urlsplit(servers[0].get("url", "")).path.rstrip("/")
    prefix = prefix or (spec.get("basePath") or "").rstrip("/")
    for path, ops in (spec.get("paths") or {}).items():
        if not isinstance(ops, dict):
            continue
        for method, op in ops.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "head", "options"):
                continue
            out.append({"method": method.upper(), "url": base_url.rstrip("/") + prefix + path,
                        "has_params": "{" in path,
                        "summary": (op or {}).get("summary", "") if isinstance(op, dict) else ""})
    return out
