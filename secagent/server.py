#!/usr/bin/env python3
"""Local web app for the security agent. Listens on 127.0.0.1 only.

    python3 -m secagent.server            → http://localhost:8780
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import browser
from .checks import REGISTRY
from .engine import (Engine, NotAllowed, VERIFY_PATH, authorize, create_target, current_authorization,
                     validate_config, verify_control)
from .llm import LocalModel
from .presets import mock_preset, qwen_chat_preset
from .report import run_bundle, to_html, to_markdown, to_pdf
from .scope import is_loopback
from .secretstore import account, default_store
from .store import Store

HERE = os.path.dirname(os.path.abspath(__file__))
UI = os.path.join(HERE, "ui")
DATA = os.path.join(os.path.dirname(HERE), "data")
RETENTION_DAYS = int(os.environ.get("SECAGENT_RETENTION_DAYS", "90"))
STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "application/javascript"),
          "/app.css": ("app.css", "text/css")}


class BadRequest(Exception):
    pass


class Api:
    def __init__(self, store, secrets, engine):
        self.store, self.secrets, self.engine = store, secrets, engine
        self._model_seen = (0.0, False)

    # -- reads -------------------------------------------------------------
    def model_available(self):
        at, ok = self._model_seen
        if time.time() - at > 20:
            ok = LocalModel().available()
            self._model_seen = (time.time(), ok)
        return ok

    def state(self):
        targets = []
        for t in self.store.q("SELECT * FROM targets ORDER BY id"):
            auth, why = current_authorization(self.store, t)
            last = self.store.one("SELECT * FROM authorizations WHERE target_id=? ORDER BY id DESC LIMIT 1", (t["id"],))
            runs = []
            for r in self.store.q("SELECT id, status, stop_reason, started, finished, baseline_run_id, summary "
                                  "FROM runs WHERE target_id=? ORDER BY id DESC LIMIT 30", (t["id"],)):
                s = r.pop("summary") if isinstance(r["summary"], dict) else {}
                r["findings_by_severity"] = s.get("findings_by_severity", {})
                r["requests_sent"] = s.get("requests_sent", 0)
                r["progress"] = self.engine.progress(r["id"])
                runs.append(r)
            origins = [t["config"]["base_url"], *t["config"].get("extra_origins", [])]
            targets.append({
                "id": t["id"], "name": t["name"], "config": t["config"],
                "verified_method": t["verified_method"], "verified_at": t["verified_at"],
                "verify_token": t["verify_token"], "verify_path": VERIFY_PATH,
                "local": all(is_loopback(o) for o in origins),
                "authorization": {"valid": bool(auth), "why": why, "record": last},
                "credentials": {r["name"]: bool(self.secrets.get(account(t["id"], r["name"])))
                                for r in t["config"].get("roles", [])},
                "runs": runs})
        return {"targets": targets,
                "checks": [{"id": c.id, "title": c.title, "impact": c.impact, "group": c.group, "about": c.about,
                            "version": c.version} for c in REGISTRY],
                "model": {"name": "qwen3:14b", "available": self.model_available()},
                "browser": browser.AVAILABLE,
                "presets": {"mock": mock_preset() is not None, "qwen": True},
                "secret_store": self.secrets.kind, "retention_days": RETENTION_DAYS}

    def target(self, tid):
        t = self.store.one("SELECT * FROM targets WHERE id=?", (tid,))
        if not t:
            raise BadRequest("Unknown target.")
        return t

    # -- writes ------------------------------------------------------------
    def add_preset(self, which):
        preset = mock_preset() if which == "mock" else qwen_chat_preset() if which == "qwen" else None
        if not preset:
            raise BadRequest("Start the mock app once first (python3 mockapp/app.py), so its test accounts exist.")
        tid = create_target(self.store, preset["name"], preset["config"])
        for role, cred in preset["credentials"].items():
            self.secrets.set(account(tid, role), cred)
        return {"id": tid}

    def save_target(self, tid, body):
        try:
            cfg = validate_config(body.get("config") or {})
        except (ValueError, TypeError, AttributeError) as e:
            raise BadRequest(str(e))
        name = str(body.get("name") or cfg["base_url"]).strip()[:80]
        if tid is None:
            return {"id": create_target(self.store, name, cfg)}
        t = self.target(tid)
        old = [t["config"]["base_url"], *t["config"].get("extra_origins", [])]
        new = [cfg["base_url"], *cfg["extra_origins"]]
        self.store.x("UPDATE targets SET name=?, config=? WHERE id=?", (name, json.dumps(cfg), tid))
        if old != new:       # different hosts: control must be proven again
            self.store.x("UPDATE targets SET verified_method='', verified_at=0 WHERE id=?", (tid,))
        self.store.audit("target-changed", target_id=tid, hosts=new, excluded_paths=cfg["excluded_paths"],
                         allowed_paths=cfg["allowed_paths"])
        return {"id": tid}

    def delete_target(self, tid):
        t = self.target(tid)
        if any(s["target_id"] == tid for s in self.engine.live.values()):
            raise BadRequest("Stop the running assessment first.")
        for r in t["config"].get("roles", []):
            self.secrets.delete(account(tid, r["name"]))
        self.store.delete_target(tid)
        return {"ok": True}

    def set_credentials(self, tid, body):
        t = self.target(tid)
        role = str(body.get("role", ""))
        if role not in [r["name"] for r in t["config"].get("roles", [])]:
            raise BadRequest("Unknown test account.")
        if not body.get("password"):
            self.secrets.delete(account(tid, role))
        else:
            self.secrets.set(account(tid, role), {"username": str(body.get("username") or role),
                                                  "password": str(body["password"])})
        self.store.audit("credentials-saved" if body.get("password") else "credentials-removed", target_id=tid, role=role)
        return {"ok": True}

    def start_run(self, tid, body):
        approved = [c for c in body.get("approved_checks") or [] if any(d.id == c and d.impact == "higher" for d in REGISTRY)]
        options = {"approved_checks": approved, "use_model": bool(body.get("use_model")),
                   "use_browser": bool(body.get("use_browser"))}
        if body.get("baseline_run_id"):
            base = self.store.one("SELECT id FROM runs WHERE id=? AND target_id=?", (int(body["baseline_run_id"]), tid))
            if not base:
                raise BadRequest("That earlier run does not belong to this target.")
            options["baseline_run_id"] = base["id"]
        return {"run_id": self.engine.start(tid, options)}

    def run(self, run_id):
        b = run_bundle(self.store, run_id)
        if not b:
            raise BadRequest("Unknown run.")
        b["progress"] = self.engine.progress(run_id)
        return b

    def delete_run(self, run_id):
        run = self.store.one("SELECT * FROM runs WHERE id=?", (run_id,))
        if not run or run["status"] == "running":
            raise BadRequest("That run cannot be deleted right now.")
        self.store.delete_run_data(run_id)
        self.store.x("DELETE FROM audit WHERE run_id=? AND event IN ('request','blocked')", (run_id,))
        self.store.audit("run-deleted", target_id=run["target_id"], run_id=run_id)
        return {"ok": True}


def make_handler(api: Api, port: int):
    hosts = {f"localhost:{port}", f"127.0.0.1:{port}"}

    class Handler(BaseHTTPRequestHandler):
        server_version = "SecurityAgent/0.1"

        def log_message(self, *a):
            pass

        def _send(self, status, body, ctype="application/json", extra=()):
            data = body if isinstance(body, bytes) else body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _json(self, obj, status=200):
            self._send(status, json.dumps(obj))

        def _guard(self):
            if self.headers.get("Host", "") not in hosts:
                self._json({"error": "This tool only answers on localhost."}, 403)
                return False
            return True

        def do_GET(self):
            if not self._guard():
                return
            parts = urlsplit(self.path)
            path = parts.path
            try:
                if path in STATIC:
                    name, ctype = STATIC[path]
                    with open(os.path.join(UI, name), "rb") as f:
                        return self._send(200, f.read(), ctype)
                if path == "/api/state":
                    return self._json(api.state())
                m = re.fullmatch(r"/api/runs/(\d+)(/report\.(html|md|pdf))?", path)
                if m:
                    b = api.run(int(m.group(1)))
                    if not m.group(2):
                        return self._json(b)
                    name = f"security-assessment-run-{m.group(1)}.{m.group(3)}"
                    query = parse_qs(parts.query)
                    sample = "sample" in query
                    if m.group(3) == "pdf":
                        try:
                            pdf = to_pdf(to_html(b, sample))
                        except RuntimeError as e:
                            raise BadRequest(str(e))
                        self.send_response(200)
                        for k, v in (("Content-Type", "application/pdf"), ("Content-Length", str(len(pdf))),
                                     ("Content-Disposition", f'attachment; filename="{name}"'), ("Cache-Control", "no-store")):
                            self.send_header(k, v)
                        self.end_headers()
                        return self.wfile.write(pdf)
                    text, ctype = (to_html(b, sample), "text/html; charset=utf-8") if m.group(3) == "html" else (to_markdown(b), "text/markdown; charset=utf-8")
                    disp = "attachment" if "download" in query else "inline"
                    # the report is a standalone page with its own inline style
                    self.send_response(200)
                    for k, v in (("Content-Type", ctype), ("Content-Disposition", f'{disp}; filename="{name}"'),
                                 ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                                 ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")):
                        self.send_header(k, v)
                    data = text.encode()
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    return self.wfile.write(data)
                if path == "/api/audit":
                    q = parse_qs(parts.query)
                    tid = int(q.get("target", ["0"])[0])
                    rows = api.store.q("SELECT id, ts, run_id, event, detail FROM audit WHERE target_id=? "
                                       "ORDER BY id DESC LIMIT 300", (tid,))
                    return self._json({"rows": rows})
                self._json({"error": "Not found."}, 404)
            except BadRequest as e:
                self._json({"error": str(e)}, 400)

        def do_POST(self):
            if not self._guard():
                return
            # A custom header cannot be sent by another website's form or script without our say-so.
            if self.headers.get("X-Requested-With") != "security-agent":
                return self._json({"error": "Requests must come from this tool's own page."}, 403)
            path = urlsplit(self.path).path
            try:
                length = min(int(self.headers.get("Content-Length") or 0), 2_000_000)
                body = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(body, dict):
                    raise BadRequest("Send a JSON object.")
                out = self._route(path, body)
                if out is None:
                    return self._json({"error": "Not found."}, 404)
                self._json(out)
            except (BadRequest, NotAllowed) as e:
                self._json({"error": str(e)}, 400)
            except ValueError:
                self._json({"error": "That was not valid JSON."}, 400)

        def _route(self, path, body):
            if path == "/api/stop-all":
                api.engine.stop_all()
                api.store.audit("emergency-stop")
                return {"ok": True}
            m = re.fullmatch(r"/api/presets/(mock|qwen)", path)
            if m:
                return api.add_preset(m.group(1))
            if path == "/api/targets":
                return api.save_target(None, body)
            m = re.fullmatch(r"/api/targets/(\d+)(?:/(\w+))?", path)
            if m:
                tid, action = int(m.group(1)), m.group(2)
                if action is None:
                    return api.save_target(tid, body)
                if action == "delete":
                    return api.delete_target(tid)
                if action == "verify":
                    return {"method": verify_control(api.store, api.target(tid))}
                if action == "authorize":
                    return {"auth_id": authorize(api.store, api.target(tid), str(body.get("approver", "")),
                                                 str(body.get("environment", "")), body.get("hours", 8),
                                                 body.get("confirmed") is True)}
                if action == "revoke":
                    api.store.x("UPDATE authorizations SET revoked=? WHERE target_id=? AND revoked=0", (time.time(), tid))
                    api.store.audit("authorization-revoked", target_id=tid)
                    return {"ok": True}
                if action == "credentials":
                    return api.set_credentials(tid, body)
                if action == "runs":
                    return api.start_run(tid, body)
            m = re.fullmatch(r"/api/runs/(\d+)/(stop|delete)", path)
            if m:
                run_id = int(m.group(1))
                if m.group(2) == "stop":
                    return {"stopping": api.engine.stop(run_id)}
                return api.delete_run(run_id)
            return None

    return Handler


def build(port=8780, db_path=None, secrets=None):
    os.makedirs(DATA, exist_ok=True)
    store = Store(db_path or os.path.join(DATA, "agent.db"))
    # runs cut short by a restart
    store.x("UPDATE runs SET status='stopped', stop_reason='the tool was restarted', finished=? WHERE status='running'", (time.time(),))
    store.purge_older_than(RETENTION_DAYS)
    secrets = secrets or default_store()
    api = Api(store, secrets, Engine(store, secrets))
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(api, port))
    httpd.api = api
    return httpd


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8780"))
    httpd = build(port)
    print(f"Security agent on http://localhost:{port}  (Ctrl-C to quit)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        httpd.api.engine.stop_all()
        sys.exit(0)
