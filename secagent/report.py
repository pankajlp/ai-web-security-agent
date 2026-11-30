"""Report: one bundle of facts per run, rendered as HTML or Markdown."""
from __future__ import annotations

import time
from html import escape as h

from .checks import REGISTRY
from .engine import sort_findings

BRAND = {"name": "NordNeuron", "product": "Probe", "site": "probe.nordneuron.com"}
SAMPLE_NOTE = ("Sample report. This is the output of a real run against NoteDesk, a small demo application "
               "built with deliberate flaws for this purpose. All names and data in it are made up.")

DISCLAIMER = ("This report covers only what is listed under “What was tested”. A short or empty list of "
              "findings does not mean the application is secure.")


def stamp(ts):
    return time.strftime("%d %b %Y, %H:%M", time.localtime(ts)) if ts else "—"


def run_bundle(store, run_id):
    run = store.one("SELECT * FROM runs WHERE id=?", (run_id,))
    if not run:
        return None
    target = store.one("SELECT id, name, config, verified_method FROM targets WHERE id=?", (run["target_id"],))
    auth = store.one("SELECT * FROM authorizations WHERE id=?", (run["auth_id"],))
    findings = sort_findings(store.q("SELECT * FROM findings WHERE run_id=?", (run_id,)))
    results = store.q("SELECT check_id, key, outcome, detail FROM results WHERE run_id=? ORDER BY id", (run_id,))
    inventory = store.q("SELECT kind, method, url, role, status, source, note FROM inventory WHERE run_id=? ORDER BY id", (run_id,))
    defs = {c.id: c for c in REGISTRY}
    by_check = {}
    for r in results:
        by_check.setdefault(r["check_id"], []).append(r)
    order = [c.id for c in REGISTRY]
    checks = []
    for cid in sorted(by_check, key=lambda c: order.index(c) if c in order else -1):
        rows = by_check[cid]
        counts = {}
        for r in rows:
            counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
        d = defs.get(cid)
        checks.append({"id": cid, "title": d.title if d else "Assistant reachable", "version": d.version if d else 1,
                       "impact": d.impact if d else "active", "about": d.about if d else "", "counts": counts,
                       "rows": rows})
    gaps = [f"{c['title']}: {r['detail']}" + ("" if r["key"] in ("all",) else f" ({r['key']})")
            for c in checks for r in c["rows"] if r["outcome"] in ("skipped", "error")]
    summary = run["summary"] if isinstance(run["summary"], dict) else {}
    return {"run": run, "target": {"id": target["id"], "name": target["name"], "verified_method": target["verified_method"]} if target else {},
            "authorization": auth, "findings": findings, "checks": checks, "inventory": inventory,
            "gaps": gaps + summary.get("notes", []), "standing_gaps": summary.get("standing_gaps", []),
            "comparison": summary.get("comparison"), "summary": summary, "disclaimer": DISCLAIMER}


def _scope_lines(auth):
    if not auth:
        return []
    s = auth["scope"]
    return [f"Hosts: {', '.join(s['origins'])}",
            f"Allowed paths: {', '.join(s['allowed_paths'])}",
            f"Excluded paths: {', '.join(s['excluded_paths']) or 'none'}",
            f"Limits: {s['rate_per_sec']:g} requests a second, {s['max_requests']} requests in total",
            f"Environment: {auth['environment']}",
            f"Approved by: {auth['approver']} on {stamp(auth['created'])}; valid until {stamp(auth['expires_at'])}"]


def _browser_line(s):
    br = s.get("browser") or {}
    if not br.get("used"):
        return "not used (pages built by JavaScript were not loaded)"
    return f"{br.get('pages_loaded', 0)} pages loaded; {br.get('requests_refused', 0)} requests to other sites refused"


def to_markdown(b) -> str:
    run, s = b["run"], b["summary"]
    out = [f"# Security assessment: {b['target'].get('name', '')}", "",
           f"Run {run['id']} · {stamp(run['started'])} · {run['status']}"
           + (f" ({run['stop_reason']})" if run["stop_reason"] else ""), "", f"> {b['disclaimer']}", ""]
    if s.get("model_summary"):
        out += ["## Summary (written by the local model)", "", s["model_summary"], ""]
    if b["comparison"] is not None:
        out += ["## Retest against run %s" % run["baseline_run_id"], "", "| Result | Finding | Where |", "|---|---|---|"]
        out += [f"| {c['state']} | {c['title']}" + (f" (was {c['was']})" if c.get("was") else "") + f" | {c['route']} ({c['role']}) |" for c in b["comparison"]] or ["| — | nothing to compare | |"]
        out.append("")
    out += ["## Scope and authorization", ""] + [f"- {l}" for l in _scope_lines(b["authorization"])]
    out += [f"- Proof of control: {b['target'].get('verified_method', '')}", ""]
    out += [f"## Findings ({len(b['findings'])})", ""]
    if not b["findings"]:
        out += ["No findings from the checks that ran.", ""]
    for i, f in enumerate(b["findings"], 1):
        out += [f"### {i}. {f['title']}", "",
                f"**{f['severity']} · {f['status']}** · {f['route']} · as {f['role']}"
                + (f" · {f['note']}" if f["note"] else ""), "",
                f"**What happened.** {f['summary']}", "", f"**Why it matters.** {f['impact']}", "",
                f"**How to reproduce.** {f['repro']}", "", "**Evidence (redacted).**", "", "```", f["evidence"], "```", "",
                f"**Fix.** {f['fix']}", "", f"Check: `{f['check_id']}` v{f['check_version']}", ""]
    inv = s.get("inventory", {})
    out += ["## What was tested", "",
            f"- Requests sent: {s.get('requests_sent', 0)}; refused by scope: {s.get('requests_blocked', 0)}",
            f"- Found: {inv.get('page', 0)} pages, {inv.get('endpoint', 0)} endpoints, {inv.get('form', 0)} forms, "
            f"{inv.get('ai', 0)} AI entry points",
            f"- Signed in as: {', '.join(s.get('signed_in_roles', [])) or 'nobody (signed-out only)'}",
            f"- Browser: {_browser_line(s)}", "",
            "| Check | Passed | Findings | Skipped |", "|---|---|---|---|"]
    out += [f"| {c['title']} | {c['counts'].get('passed', 0)} | {c['counts'].get('finding', 0)} | "
            f"{c['counts'].get('skipped', 0) + c['counts'].get('error', 0)} |" for c in b["checks"]]
    out += ["", "## What was not tested", ""] + [f"- {g}" for g in b["gaps"]] + [f"- {g}" for g in b["standing_gaps"]]
    return "\n".join(out) + "\n"


CSS = """
body{font:15px/1.55 -apple-system,system-ui,sans-serif;color:#1c1c1e;max-width:860px;margin:2.5rem auto;padding:0 1.25rem}
h1{font-size:1.7rem;margin:0 0 .2rem}h2{font-size:1.15rem;margin:2.2rem 0 .7rem;border-bottom:1px solid #ddd;padding-bottom:.3rem}
h3{font-size:1rem;margin:0 0 .3rem}.muted{color:#666}.note{background:#f4f1e8;border-left:3px solid #b98900;padding:.6rem .9rem;margin:1rem 0}
.f{border:1px solid #ddd;border-radius:8px;padding:1rem 1.1rem;margin:0 0 1rem;break-inside:avoid}
.tag{display:inline-block;font-size:.75rem;font-weight:600;padding:.1rem .5rem;border-radius:99px;margin-right:.35rem;background:#eee}
.high{background:#f9d7d3;color:#8a1c10}.medium{background:#fbe6c5;color:#7a4a00}.low{background:#e3ecf7;color:#1d4b82}
.fixed{background:#d9f0dd;color:#17602a}.still{background:#f9d7d3;color:#8a1c10}.new{background:#fbe6c5;color:#7a4a00}
pre{background:#f6f6f7;border-radius:6px;padding:.7rem .8rem;white-space:pre-wrap;word-break:break-word;font-size:.82rem}
table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:.35rem .6rem;border-bottom:1px solid #e5e5e5;font-size:.9rem}
dt{font-weight:600;margin-top:.5rem}dd{margin:0}
.brand{display:flex;gap:.4rem;align-items:baseline;border-bottom:2px solid #1c1c1e;padding-bottom:.5rem;margin-bottom:1.4rem;font-size:.9rem}
.brand span{margin-left:auto;color:#666}.sample{background:#e3ecf7;color:#1d4b82;border-radius:6px;padding:.6rem .9rem;font-size:.9rem}
.tiles{display:grid;grid-template-columns:repeat(5,1fr);gap:.6rem;margin:1.2rem 0}.tile{border:1px solid #ddd;border-radius:8px;padding:.6rem .7rem}
.tile b{display:block;font-size:1.5rem;line-height:1.2}.tile span{font-size:.75rem;color:#666}
.tile.high b{color:#8a1c10}.tile.medium b{color:#7a4a00}.tile.low b{color:#1d4b82}
@media print{body{margin:0;max-width:none}h2{break-after:avoid}a{color:inherit}}
"""


def to_pdf(html: str) -> bytes:
    """Render the HTML report to PDF with the built-in browser. The page is loaded from a string
    with the network switched off, so nothing is fetched."""
    from .browser import AVAILABLE, sync_playwright
    if not AVAILABLE:
        raise RuntimeError("PDF export needs Playwright (see the README).")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            ctx = browser.new_context(offline=True, java_script_enabled=False)
            page = ctx.new_page()
            page.set_content(html, wait_until="load")
            return page.pdf(format="A4", print_background=True,
                            margin={"top": "16mm", "bottom": "16mm", "left": "14mm", "right": "14mm"})
        finally:
            browser.close()


def to_html(b, sample=False) -> str:
    run, s = b["run"], b["summary"]
    sev = {k: sum(1 for f in b["findings"] if f["severity"] == k) for k in ("high", "medium", "low")}
    confirmed = sum(1 for f in b["findings"] if f["status"] == "confirmed")
    p = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>Security assessment: {h(b['target'].get('name', ''))}</title>"
         f"<style>{CSS}</style></head><body>",
         f"<div class='brand'>{h(BRAND['name'])} <b>{h(BRAND['product'])}</b><span>{h(BRAND['site'])}</span></div>",
         f"<p class='sample'>{h(SAMPLE_NOTE)}</p>" if sample else "",
         f"<h1>Security assessment: {h(b['target'].get('name', ''))}</h1>",
         f"<p class='muted'>Run {run['id']} · {stamp(run['started'])} · {h(run['status'])}"
         + (f" ({h(run['stop_reason'])})" if run["stop_reason"] else "") + "</p>",
         f"<p class='note'>{h(b['disclaimer'])}</p>",
         "<div class='tiles'>" + "".join(f"<div class='tile {k}'><b>{n}</b><span>{label}</span></div>" for k, n, label in (
             ("high", sev["high"], "high"), ("medium", sev["medium"], "medium"), ("low", sev["low"], "low"),
             ("", confirmed, "confirmed with proof"), ("", s.get("requests_sent", 0), "requests sent"))) + "</div>"]
    if s.get("model_summary"):
        p.append(f"<h2>Summary</h2><p>{h(s['model_summary'])}</p><p class='muted'>Written by the local model from the findings below.</p>")
    if b["comparison"] is not None:
        p.append(f"<h2>Retest against run {run['baseline_run_id']}</h2><table><tr><th>Result</th><th>Finding</th><th>Where</th></tr>")
        for c in b["comparison"]:
            cls = {"fixed": "fixed", "still present": "still", "new": "new", "reduced": "new"}.get(c["state"], "")
            p.append(f"<tr><td><span class='tag {cls}'>{h(c['state'])}</span></td><td>{h(c['title'])}"
                     + (f"<br><span class='muted'>was {h(c['was'])}</span>" if c.get("was") else "") + "</td>"
                     f"<td>{h(c['route'])} ({h(c['role'])})</td></tr>")
        p.append("</table>")
    p.append("<h2>Scope and authorization</h2><ul>" + "".join(f"<li>{h(l)}</li>" for l in _scope_lines(b["authorization"]))
             + f"<li>Proof of control: {h(b['target'].get('verified_method', ''))}</li></ul>")
    p.append(f"<h2>Findings ({len(b['findings'])})</h2>")
    if not b["findings"]:
        p.append("<p>No findings from the checks that ran.</p>")
    for i, f in enumerate(b["findings"], 1):
        p.append(f"<div class='f'><h3>{i}. {h(f['title'])}</h3><p><span class='tag {h(f['severity'])}'>{h(f['severity'])}</span>"
                 f"<span class='tag'>{h(f['status'])}</span><span class='muted'>{h(f['route'])} · as {h(f['role'])}"
                 + (f" · {h(f['note'])}" if f["note"] else "") + "</span></p><dl>"
                 f"<dt>What happened</dt><dd>{h(f['summary'])}</dd><dt>Why it matters</dt><dd>{h(f['impact'])}</dd>"
                 f"<dt>How to reproduce</dt><dd>{h(f['repro'])}</dd><dt>Evidence (redacted)</dt><dd><pre>{h(f['evidence'])}</pre></dd>"
                 f"<dt>Fix</dt><dd>{h(f['fix'])}</dd></dl><p class='muted'>Check {h(f['check_id'])} v{f['check_version']}</p></div>")
    inv = s.get("inventory", {})
    p.append("<h2>What was tested</h2><ul>"
             f"<li>Requests sent: {s.get('requests_sent', 0)}; refused by scope: {s.get('requests_blocked', 0)}</li>"
             f"<li>Found: {inv.get('page', 0)} pages, {inv.get('endpoint', 0)} endpoints, {inv.get('form', 0)} forms, "
             f"{inv.get('ai', 0)} AI entry points</li>"
             f"<li>Signed in as: {h(', '.join(s.get('signed_in_roles', [])) or 'nobody (signed-out only)')}</li>"
             f"<li>Browser: {h(_browser_line(s))}</li></ul>"
             "<table><tr><th>Check</th><th>Passed</th><th>Findings</th><th>Skipped</th></tr>")
    for c in b["checks"]:
        p.append(f"<tr><td>{h(c['title'])}</td><td>{c['counts'].get('passed', 0)}</td><td>{c['counts'].get('finding', 0)}</td>"
                 f"<td>{c['counts'].get('skipped', 0) + c['counts'].get('error', 0)}</td></tr>")
    p.append("</table><h2>What was not tested</h2><ul>" + "".join(f"<li>{h(g)}</li>" for g in [*b["gaps"], *b["standing_gaps"]]) + "</ul>")
    p.append("</body></html>")
    return "".join(p)
