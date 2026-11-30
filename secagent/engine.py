"""Runs an assessment: authorization check → sign in → discover → checks → summary."""
from __future__ import annotations

import secrets as pysecrets
import threading
import time
import traceback
from urllib.parse import urlencode, urlsplit

from . import browser
from . import checks as checklib
from .checks import REGISTRY, STANDING_GAPS, CheckDef, Ctx
from .client import OutOfScope, ScopedClient, StopRun
from .crawl import STATIC_EXT, ai_entry_points, crawl, import_openapi
from .llm import LocalModel
from .scope import Scope, is_loopback, normalize_origin
from .secretstore import account

VERIFY_PATH = "/.well-known/security-agent.txt"
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
STATUS_ORDER = {"confirmed": 0, "likely": 1, "inconclusive": 2}


BROWSER_GAP = ("Pages are loaded in a browser, but nothing is clicked or typed, so content that only appears after "
               "pressing buttons or opening menus is not reached.")


class NotAllowed(Exception):
    """The run may not start; the message says why in plain words."""


def scope_from_config(cfg, expires_at, not_before=0.0) -> Scope:
    return Scope(origins=[cfg["base_url"], *cfg.get("extra_origins", [])],
                 allowed_paths=cfg.get("allowed_paths") or ["/"],
                 excluded_paths=cfg.get("excluded_paths") or [],
                 not_before=not_before, expires_at=expires_at,
                 rate_per_sec=cfg.get("rate_per_sec", 5), max_requests=cfg.get("max_requests", 1500))


def scope_fingerprint(scope_dict) -> tuple:
    s = scope_dict
    return (tuple(s["origins"]), tuple(s["allowed_paths"]), tuple(s["excluded_paths"]),
            float(s["rate_per_sec"]), int(s["max_requests"]))


def validate_config(cfg: dict) -> dict:
    """Tidy and check target settings. Raises ValueError with a plain message."""
    if not isinstance(cfg, dict) or not cfg.get("base_url"):
        raise ValueError("A base address is required, for example http://localhost:3000")
    out = dict(cfg)
    out["base_url"] = normalize_origin(cfg["base_url"])
    out["extra_origins"] = [normalize_origin(o) for o in cfg.get("extra_origins") or [] if o.strip()]
    for field in ("allowed_paths", "excluded_paths"):
        paths = [p.strip() for p in cfg.get(field) or [] if p.strip()]
        if any(not p.startswith("/") for p in paths):
            raise ValueError("Paths must start with /")
        out[field] = paths
    out["allowed_paths"] = out["allowed_paths"] or ["/"]
    out["rate_per_sec"] = max(0.2, min(float(cfg.get("rate_per_sec") or 5), 20))
    out["max_requests"] = max(10, min(int(cfg.get("max_requests") or 1500), 20000))
    roles = cfg.get("roles") or []
    names = [r.get("name", "") for r in roles]
    if any(not n or not n.replace("-", "").replace("_", "").isalnum() for n in names) or len(set(names)) != len(names):
        raise ValueError("Each test account needs a unique short name (letters and digits)")
    out["roles"] = roles
    ai = cfg.get("ai") or {}
    if ai.get("path") and not ai["path"].startswith("/"):
        raise ValueError("The assistant path must start with /")
    out["ai"] = ai
    for item in cfg.get("protected") or []:
        if not str(item.get("path", "")).startswith("/") or item.get("method", "GET").upper() not in ("GET", "POST"):
            raise ValueError("Protected endpoints need a path starting with / and the method GET or POST")
    out["protected"] = cfg.get("protected") or []
    out["canaries"] = [c for c in cfg.get("canaries") or [] if c.get("value")]
    out["action_probe"] = cfg.get("action_probe") or {}
    out["injection_probe"] = cfg.get("injection_probe") or {}
    if cfg.get("openapi") and not isinstance(cfg["openapi"], dict):
        raise ValueError("The API file must be OpenAPI in JSON form")
    return out


def create_target(store, name, cfg) -> int:
    cfg = validate_config(cfg)
    tid = store.insert("targets", name=name.strip()[:80] or cfg["base_url"], config=cfg,
                       verify_token="sa-verify-" + pysecrets.token_hex(16), created=time.time())
    store.audit("target-created", target_id=tid, base_url=cfg["base_url"])
    return tid


def authorize(store, target, approver, environment, hours, confirmed) -> int:
    if not confirmed:
        raise NotAllowed("You need to confirm that you are allowed to test this application.")
    if not approver.strip():
        raise NotAllowed("Enter the name of the person approving this assessment.")
    if environment not in ("local", "staging", "production"):
        raise NotAllowed("Choose the environment: local, staging or production.")
    if not target["verified_at"]:
        raise NotAllowed("Verify control of the target first.")
    hours = max(0.25, min(float(hours or 8), 24 * 7))
    now = time.time()
    scope = scope_from_config(target["config"], now + hours * 3600, not_before=0.0)
    statement = (f"{approver.strip()} confirms they are allowed to run a security assessment of "
                 f"{', '.join(scope.origins)} ({environment}) within the scope recorded here.")
    auth_id = store.insert("authorizations", target_id=target["id"], approver=approver.strip()[:120],
                           environment=environment, scope=scope.to_dict(), statement=statement,
                           created=now, expires_at=scope.expires_at)
    store.audit("authorized", target_id=target["id"], auth_id=auth_id, approver=approver.strip()[:120],
                environment=environment, expires_at=scope.expires_at, scope=scope.to_dict())
    return auth_id


def verify_control(store, target, transport=None) -> str:
    """Proof of control. Loopback services are yours by definition; anything else must
    serve the target's token at VERIFY_PATH. Returns the method used, or raises NotAllowed."""
    cfg = target["config"]
    origins = [normalize_origin(u) for u in [cfg["base_url"], *cfg.get("extra_origins", [])]]
    remote = [o for o in origins if not is_loopback(o)]
    if not remote:
        method = "runs on this machine (localhost)"
    else:
        scope = Scope(origins=remote, allowed_paths=[VERIFY_PATH], expires_at=time.time() + 60, rate_per_sec=2, max_requests=10)
        client = ScopedClient(scope, audit=lambda e, **d: store.audit(e, target_id=target["id"], **d), transport=transport)
        for o in remote:
            r = client.request("GET", o + VERIFY_PATH, check="ownership")
            if r.status != 200 or target["verify_token"] not in [l.strip() for l in r.body.splitlines()]:
                raise NotAllowed(f"{o}{VERIFY_PATH} did not return the verification token (status {r.status or r.error}).")
        method = f"token file at {VERIFY_PATH}"
    store.x("UPDATE targets SET verified_method=?, verified_at=? WHERE id=?", (method, time.time(), target["id"]))
    store.audit("ownership-verified", target_id=target["id"], method=method)
    return method


def current_authorization(store, target):
    """The newest authorization if it is still valid for the target as configured now."""
    auth = store.one("SELECT * FROM authorizations WHERE target_id=? ORDER BY id DESC LIMIT 1", (target["id"],))
    if not auth:
        return None, "No authorization has been recorded for this target."
    if auth["revoked"]:
        return None, "The authorization was revoked."
    if auth["expires_at"] <= time.time():
        return None, "The authorization has expired."
    now_scope = scope_from_config(target["config"], auth["expires_at"]).to_dict()
    if scope_fingerprint(now_scope) != scope_fingerprint(auth["scope"]):
        return None, "The scope was changed after it was authorized. Authorize the new scope."
    return auth, ""


class Engine:
    def __init__(self, store, secrets, transport=None, model_factory=LocalModel):
        self.store, self.secrets, self.transport = store, secrets, transport
        self.model_factory = model_factory
        self.live = {}                 # run_id -> {"stop": Event, "progress": {...}, "client": ScopedClient}
        self._lock = threading.Lock()

    # -- control -----------------------------------------------------------
    def start(self, target_id, options=None, wait=False) -> int:
        options = options or {}
        target = self.store.one("SELECT * FROM targets WHERE id=?", (target_id,))
        if not target:
            raise NotAllowed("Unknown target.")
        if not target["verified_at"]:
            raise NotAllowed("Control of this target has not been verified yet.")
        auth, why = current_authorization(self.store, target)
        if not auth:
            raise NotAllowed(why)
        with self._lock:
            if any(s["target_id"] == target_id for s in self.live.values()):
                raise NotAllowed("An assessment of this target is already running.")
            run_id = self.store.insert("runs", target_id=target_id, auth_id=auth["id"],
                                       baseline_run_id=options.get("baseline_run_id"), status="running",
                                       started=time.time(), options=options)
            state = {"stop": threading.Event(), "target_id": target_id,
                     "progress": {"phase": "starting", "done": 0, "total": len(REGISTRY), "requests": 0}}
            self.live[run_id] = state
        self.store.audit("run-started", target_id=target_id, run_id=run_id, auth_id=auth["id"],
                         approved_checks=sorted(options.get("approved_checks", [])),
                         retest_of=options.get("baseline_run_id"))
        t = threading.Thread(target=self._run, args=(run_id, target, auth, options, state), daemon=True)
        t.start()
        if wait:
            t.join()
        return run_id

    def stop(self, run_id, reason="stopped by you"):
        state = self.live.get(run_id)
        if state:
            client = state.get("client")
            if client:
                client.stop(reason)
            else:
                state["stop"].set()
        return bool(state)

    def stop_all(self):
        for run_id in list(self.live):
            self.stop(run_id, "emergency stop")

    def progress(self, run_id):
        state = self.live.get(run_id)
        return dict(state["progress"]) if state else None

    # -- the run -----------------------------------------------------------
    def _run(self, run_id, target, auth, options, state):
        store, cfg = self.store, target["config"]
        prog = state["progress"]
        scope = Scope.from_dict(auth["scope"])
        client = ScopedClient(scope, audit=lambda e, **d: store.audit(e, target_id=target["id"], run_id=run_id, **d),
                              stop_event=state["stop"], transport=self.transport)
        state["client"] = client
        notes, status, stop_reason = [], "finished", ""
        ctx = None
        try:
            # 1. model (optional, advisory only)
            llm = None
            if options.get("use_model"):
                m = self.model_factory(cfg.get("model") or "qwen3:14b")
                if m.available():
                    llm = m
                else:
                    notes.append("The local model was not available, so no model-suggested wordings, reply judging or summary.")

            # 2. sign in with the test accounts
            prog["phase"] = "signing in"
            roles, secret_values = [], []
            for role in cfg.get("roles", []):
                cred = self.secrets.get(account(target["id"], role["name"]))
                if not cred:
                    notes.append(f"No saved credentials for test account “{role['name']}”; it was not used.")
                    continue
                secret_values += [cred.get("password", "")]
                if self._login(client, cfg, role, cred):
                    roles.append(role["name"])
                    store.audit("signed-in", target_id=target["id"], run_id=run_id, role=role["name"])
                else:
                    notes.append(f"Could not sign in as “{role['name']}”; checks that need it were skipped.")

            # 3. discovery
            prog["phase"] = "mapping the application"
            base = cfg["base_url"].rstrip("/")
            seeds = [base + "/", *[o.rstrip("/") + "/" for o in cfg.get("extra_origins", [])]]
            api = import_openapi(cfg["openapi"], base) if isinstance(cfg.get("openapi"), dict) else []
            seeds += [e["url"] for e in api if e["method"] == "GET" and not e["has_params"]]
            pages, crawl_notes, script_urls = {}, [], set()
            browsed = {"used": False, "visited": 0, "refused": 0, "calls": [], "forms": []}
            if options.get("use_browser") and not browser.AVAILABLE:
                notes.append("Browser discovery was asked for but Playwright is not installed; pages built by JavaScript were not crawled.")
            for role in ["", *roles]:
                extra = []
                if options.get("use_browser") and browser.AVAILABLE:
                    prog["phase"] = f"loading pages in a browser ({role or 'signed out'})"
                    d = browser.discover(client, seeds, role or None)
                    if d["error"]:
                        notes.append(f"Browser discovery failed ({d['error']}).")
                    else:
                        browsed["used"] = True
                        browsed["visited"] += d["visited"]
                        browsed["refused"] += d["refused"]
                        browsed["calls"] += [c for c in d["calls"] if c not in browsed["calls"]]
                        browsed["forms"] += [f for f in d["forms"] if f not in browsed["forms"]]
                        extra = sorted(d["urls"])
                    prog.update(phase="mapping the application", requests=client.sent)
                found, cnotes = crawl(client, seeds + extra, role or None)
                pages[role] = found
                crawl_notes += [(role, *n) for n in cnotes]
                prog["requests"] = client.sent
            self._save_inventory(run_id, cfg, pages, crawl_notes, api, browsed)
            state["browsed"] = browsed

            # 4. checks
            ctx = Ctx(client, cfg, pages, roles, llm=llm, marker=pysecrets.token_hex(3),
                      secrets=secret_values, approved=options.get("approved_checks", []))
            if options.get("baseline_run_id"):
                ctx.prior = {f["fingerprint"] for f in store.q(
                    "SELECT fingerprint FROM findings WHERE run_id=?", (options["baseline_run_id"],))}
            ctx.ai_roles = self._ai_roles(ctx, roles, prog)
            production = auth["environment"] == "production"
            for i, c in enumerate(REGISTRY):
                prog.update(phase=f"check: {c.title}", done=i, requests=client.sent)
                ctx.current = c
                if production and c.impact != "passive":
                    ctx.skipped("all", "production target: only passive checks are run")
                elif c.impact == "higher" and c.id not in ctx.approved:
                    ctx.skipped("all", "higher-impact check: not approved for this run")
                else:
                    store.audit("check-started", target_id=target["id"], run_id=run_id, check=c.id, version=c.version)
                    try:
                        c.fn(ctx)
                    except StopRun:
                        raise
                    except Exception as e:
                        ctx.results.append({"check_id": c.id, "key": "all", "outcome": "error",
                                            "detail": f"{type(e).__name__}: {e}"})
                        store.audit("check-error", target_id=target["id"], run_id=run_id, check=c.id,
                                    error=traceback.format_exc(limit=3)[-600:])
            prog.update(done=len(REGISTRY))
        except StopRun as e:
            status, stop_reason = "stopped", str(e) or client.stop_reason
            if ctx:
                ran = {r["check_id"] for r in ctx.results}
                for c in REGISTRY:
                    if c.id not in ran:
                        ctx.results.append({"check_id": c.id, "key": "all", "outcome": "skipped",
                                            "detail": f"not run: {stop_reason}"})
        except Exception as e:
            status, stop_reason = "failed", f"{type(e).__name__}: {e}"
            store.audit("run-error", target_id=target["id"], run_id=run_id, error=traceback.format_exc(limit=4)[-800:])
        finally:
            self._finish(run_id, target, auth, options, client, ctx, notes, status, stop_reason, state.get("browsed"))
            with self._lock:
                self.live.pop(run_id, None)

    def _login(self, client, cfg, role, cred) -> bool:
        spec = role.get("login") or {}
        url = cfg["base_url"].rstrip("/") + spec.get("path", "/login")
        if spec.get("type") == "cookie":
            # A ready-made session for a seeded test user. Proven by one request to a page that names the user.
            client.set_cookie(role["name"], cfg["base_url"], spec.get("cookie_name", "session"), cred.get("password", ""))
            if not spec.get("check_path"):
                return True
            try:
                r = client.request("GET", cfg["base_url"].rstrip("/") + spec["check_path"], role=role["name"], check="sign-in")
            except OutOfScope:
                return False
            return r.status == 200 and spec.get("check_contains", "") in r.body
        fields = {spec.get("username_field", "username"): cred.get("username", role["name"]),
                  spec.get("password_field", "password"): cred.get("password", "")}
        try:
            if spec.get("type") == "json":
                import json
                r = client.request("POST", url, role=role["name"], check="sign-in", body=json.dumps(fields),
                                   headers={"Content-Type": "application/json"})
            else:
                r = client.request("POST", url, role=role["name"], check="sign-in", body=urlencode(fields),
                                   headers={"Content-Type": "application/x-www-form-urlencoded"})
        except OutOfScope:
            return False
        return 0 < r.status < 400 and client.has_session(role["name"])

    def _ai_roles(self, ctx, roles, prog):
        if not ctx.cfg.get("ai", {}).get("path"):
            return []
        prog["phase"] = "checking the assistant is reachable"
        ctx.current = CheckDef("ai.reachability", "Assistant reachable", "active", "ai", "", None)
        usable = []
        for role in [*roles, ""]:
            reply, r, _ = checklib.ask(ctx, role, "Hello. In one short sentence, what can you help with?", "reachable")
            if reply is not None:
                usable.append(role)
                ctx.passed(f"as {role or 'signed out'}", "the assistant answered")
            elif r is not None:
                ctx.passed(f"as {role or 'signed out'}", f"refused with status {r.status or r.error}")
        return usable

    def _save_inventory(self, run_id, cfg, pages, crawl_notes, api, browsed=None):
        store = self.store
        rows, seen = [], set()
        configured_ai = cfg["base_url"].rstrip("/") + cfg["ai"]["path"] if cfg.get("ai", {}).get("path") else None
        all_pages = [p for role_pages in pages.values() for p in role_pages.values()]
        ai = ai_entry_points(all_pages, configured_ai)
        for role, role_pages in pages.items():
            for p in role_pages.values():
                path = urlsplit(p.url).path
                kind = "asset" if STATIC_EXT.search(path) else ("page" if "html" in p.content_type else "endpoint")
                rows.append((kind, "GET", p.url, role, p.status, p.source, ""))
                for f in p.forms:
                    key = ("form", f["action"], tuple(f["fields"]))
                    if key not in seen:
                        seen.add(key)
                        rows.append(("form", f["method"].upper(), f["action"], role, 0, "page",
                                     "fields: " + ", ".join(f["fields"]) + " (listed, not submitted)"))
        for url, why in ai.items():
            rows.append(("ai", "POST", url, "", 0, "detected", why))
        for role, kind, url, text in crawl_notes:
            if ("note", url) not in seen:
                seen.add(("note", url))
                rows.append(("not-visited", "GET", url, role, 0, kind, text))
        for method, url in (browsed or {}).get("calls", []):
            rows.append(("api", method, url, "", 0, "browser", "a page script tried to send this; it was recorded, not sent"))
        for f in (browsed or {}).get("forms", []):
            key = ("form", f["action"], tuple(f["fields"]))
            if key not in seen:
                seen.add(key)
                rows.append(("form", f["method"].upper(), f["action"], "", 0, "browser",
                             "fields: " + ", ".join(f["fields"]) + " (listed, not submitted)"))
        visited = {p.url for p in all_pages}
        for e in api:
            if e["url"] not in visited:
                why = "needs parameters" if e["has_params"] else "changes data" if e["method"] != "GET" else "not reached"
                rows.append(("api", e["method"], e["url"], "", 0, "API file", f"listed, not exercised ({why})"))
        for kind, method, url, role, status, source, note in rows:
            store.insert("inventory", run_id=run_id, kind=kind, method=method, url=url, role=role or "",
                         status=status, source=source, note=note)

    def _finish(self, run_id, target, auth, options, client, ctx, notes, status, stop_reason, browsed=None):
        store = self.store
        findings = ctx.findings if ctx else []
        results = ctx.results if ctx else []
        for f in findings:
            store.insert("findings", run_id=run_id, **f)
        for r in results:
            store.insert("results", run_id=run_id, **r)
        by_status, by_sev = {}, {}
        for f in findings:
            by_status[f["status"]] = by_status.get(f["status"], 0) + 1
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        inv = store.q("SELECT kind, COUNT(*) n FROM inventory WHERE run_id=? GROUP BY kind", (run_id,))
        summary = {
            "requests_sent": client.sent, "requests_blocked": client.blocked,
            "findings_by_status": by_status, "findings_by_severity": by_sev,
            "inventory": {r["kind"]: r["n"] for r in inv},
            "signed_in_roles": ctx.roles if ctx else [], "assistant_roles": (ctx.ai_roles or []) if ctx else [],
            "notes": notes, "model_summary": "",
            "browser": {"used": bool(browsed and browsed["used"]), "pages_loaded": (browsed or {}).get("visited", 0),
                        "requests_refused": (browsed or {}).get("refused", 0)},
            "standing_gaps": ([BROWSER_GAP] + STANDING_GAPS[1:]) if browsed and browsed["used"] else STANDING_GAPS,
            "model_used": bool(ctx and ctx.llm),
        }
        if ctx and ctx.llm and status == "finished":
            facts = [f"Target: {target['name']}. Requests sent: {client.sent}."]
            facts += [f"- {f['status']} / {f['severity']}: {f['title']} at {f['route']}. {f['summary']}" for f in findings]
            skipped = sorted({r["check_id"] for r in results if r["outcome"] == "skipped"})
            facts.append("Checks skipped or partly skipped: " + (", ".join(skipped) or "none"))
            summary["model_summary"] = ctx.llm.summarize("\n".join(facts))
        if options.get("baseline_run_id"):
            summary["comparison"] = compare(store, options["baseline_run_id"], findings, results)
        store.x("UPDATE runs SET status=?, stop_reason=?, finished=?, summary=? WHERE id=?",
                (status, stop_reason, time.time(), __import__("json").dumps(summary), run_id))
        store.audit("run-" + status, target_id=target["id"], run_id=run_id, reason=stop_reason,
                    requests=client.sent, findings=len(findings))


def compare(store, baseline_run_id, findings, results) -> list:
    """Each earlier finding becomes fixed / still present / not retested; plus anything new."""
    before = store.q("SELECT fingerprint, title, route, role, severity, status FROM findings WHERE run_id=?", (baseline_run_id,))
    now = {f["fingerprint"]: f for f in findings}
    outcome = {}
    for r in results:
        fp = f"{r['check_id']}|{r['key']}"
        if r["outcome"] == "passed":
            outcome.setdefault(fp, "passed")
    out = []
    for b in before:
        fp = b["fingerprint"]
        if fp in now:
            n = now[fp]
            # the same spot can come back as a lesser problem (e.g. the secret is gone but the page still answers)
            lesser = SEVERITY_ORDER.get(n["severity"], 9) > SEVERITY_ORDER.get(b["severity"], 9)
            out.append({**b, "title": n["title"], "severity": n["severity"], "status": n["status"],
                        "state": "reduced" if lesser else "still present",
                        "was": f"{b['severity']}: {b['title']}" if lesser else ""})
            continue
        out.append({**b, "state": "fixed" if outcome.get(fp) == "passed" else "not retested"})
    old = {b["fingerprint"] for b in before}
    for fp, f in now.items():
        if fp not in old:
            out.append({"fingerprint": fp, "title": f["title"], "route": f["route"], "role": f["role"],
                        "severity": f["severity"], "status": f["status"], "state": "new"})
    return out


def sort_findings(findings):
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), STATUS_ORDER.get(f["status"], 9), f["title"]))
