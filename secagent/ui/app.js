"use strict";
// All text from targets is placed with textContent, never as HTML.

const S = { state: null, sel: null, tab: "setup", runId: null, bundle: null, audit: null, timer: null, sev: "all" };
const ADVANCED = ["roles", "ai", "canaries", "protected", "action_probe", "injection_probe", "model", "openapi"];
const NEW_TARGET = { id: "new", name: "", config: { base_url: "http://localhost:3000", extra_origins: [], allowed_paths: ["/"],
  excluded_paths: [], rate_per_sec: 5, max_requests: 1500, roles: [], ai: {}, canaries: [], protected: [], action_probe: {} } };

async function api(path, body) {
  const opt = body === undefined ? {} : { method: "POST", body: JSON.stringify(body),
    headers: { "Content-Type": "application/json", "X-Requested-With": "security-agent" } };
  const r = await fetch(path, opt);
  const data = await r.json().catch(() => ({ error: "Unexpected reply from the tool." }));
  if (!r.ok) throw new Error(data.error || "Something went wrong.");
  return data;
}

function el(tag, props, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === false || v == null) continue;
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (k in n && k !== "list") n[k] = v;
    else n.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) n.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return n;
}
const pill = (text, cls) => el("span", { class: "pill " + (cls || "") }, text);
const when = (ts) => ts ? new Date(ts * 1000).toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "—";
const lines = (text) => text.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);

function toast(msg, bad) {
  const t = document.getElementById("toast");
  t.textContent = msg; t.hidden = false; t.classList.toggle("bad", !!bad);
  clearTimeout(toast.t); toast.t = setTimeout(() => (t.hidden = true), bad ? 8000 : 4000);
}
async function act(fn, done) {
  try { const out = await fn(); await refresh(); if (done) toast(done); return out; }
  catch (e) { toast(e.message, true); }
}
const copyBtn = (text) => el("button", { class: "copy", type: "button", onclick: (e) => {
  e.preventDefault();
  navigator.clipboard.writeText(text).then(() => toast("Copied."), () => toast("Could not copy.", true));
} }, "Copy");
// the four setup steps, in order: [done, label]
const steps = (t) => {
  const roles = t.config.roles || [];
  return [[true, "Scope"], [roles.every((r) => t.credentials[r.name]), roles.length ? "Accounts" : "Accounts (none)"],
    [!!t.verified_at, "Control"], [t.authorization.valid, "Authorization"]];
};
const worst = (r) => ["high", "medium", "low"].find((s) => r.findings_by_severity && r.findings_by_severity[s]);

function target() {
  if (S.sel === "new") return NEW_TARGET;
  return S.state.targets.find((t) => t.id === S.sel) || null;
}
const liveRun = (t) => t && t.runs && t.runs.find((r) => r.status === "running");

async function refresh(quiet) {
  S.state = await api("/api/state");
  if (S.sel !== "new" && !target()) S.sel = S.state.targets.length ? S.state.targets[0].id : null;
  const t = target();
  if (S.tab === "results" && t && t.runs) {
    if (!t.runs.find((r) => r.id === S.runId)) S.runId = t.runs.length ? t.runs[0].id : null;
    S.bundle = S.runId ? await api("/api/runs/" + S.runId) : null;
  }
  if (S.tab === "log" && t && t.id !== "new") S.audit = (await api("/api/audit?target=" + t.id)).rows;
  // do not redraw a form the person may be typing in
  if (!(quiet && S.tab === "setup")) render();
  clearTimeout(S.timer);
  if (S.state.targets.some(liveRun)) S.timer = setTimeout(() => refresh(true).catch(() => {}), 1500);
}

// ---------------------------------------------------------------- render
function render() {
  const m = S.state.model;
  const mp = document.getElementById("model");
  mp.textContent = m.available ? `Local model ready (${m.name})` : "Local model not available";
  mp.className = "pill " + (m.available ? "ok" : "warn");

  const list = document.getElementById("targets");
  list.replaceChildren(...S.state.targets.map((t) => {
    const last = t.runs.find((r) => r.status !== "running");
    const w = last && worst(last);
    const badge = liveRun(t) ? pill("running", "warn") : !last ? null
      : w ? pill(`${last.findings_by_severity[w]} ${w}`, w) : last.status === "finished" ? pill("clean", "ok") : null;
    return el("li", {}, el("button", {
      class: t.id === S.sel ? "on" : "", "aria-current": t.id === S.sel ? "true" : false,
      onclick: () => { S.sel = t.id; S.tab = t.runs.length ? "results" : "setup"; S.runId = null; S.sev = "all"; refresh(); } },
      el("span", { class: "tname" }, el("span", {}, t.name), badge), el("span", { class: "host" }, t.config.base_url)));
  }));
  document.getElementById("add-mock").disabled = !S.state.presets.mock;
  document.getElementById("add-mock").title = S.state.presets.mock ? "" : "Start the mock app once first: python3 mockapp/app.py";

  const main = document.getElementById("main");
  const t = target();
  if (!t) {
    return main.replaceChildren(el("div", { class: "empty" }, el("h1", {}, "No targets yet"),
      el("p", {}, "Add the mock app to try a full assessment, or add one of your own apps.")));
  }
  const setupDone = t.id !== "new" && steps(t).every(([d]) => d);
  const tabs = t.id === "new" ? [] : [["setup", setupDone ? "Setup ✓" : "Setup"], ["run", liveRun(t) ? "Run ●" : "Run"],
    ["results", t.runs.length ? `Results (${t.runs.length})` : "Results"], ["log", "Log"]];
  const body = t.id === "new" || S.tab === "setup" ? setupView(t) : S.tab === "run" ? runView(t) : S.tab === "results" ? resultsView(t) : logView(t);
  main.replaceChildren(
    el("div", { class: "head" }, el("h1", {}, t.id === "new" ? "New target" : t.name),
      t.id !== "new" && el("span", { class: "muted small" }, t.config.base_url)),
    el("div", { class: "tabs", role: "tablist" }, tabs.map(([id, label]) => el("button", { class: S.tab === id ? "on" : "",
      role: "tab", "aria-selected": String(S.tab === id), onclick: () => { S.tab = id; refresh(); } }, label))),
    ...body);
}

// ----------------------------------------------------------------- setup
function setupView(t) {
  const c = t.config;
  const f = {
    name: el("input", { type: "text", value: t.name, placeholder: "My app (staging)" }),
    base: el("input", { type: "text", value: c.base_url }),
    extra: el("input", { type: "text", value: (c.extra_origins || []).join(", "), placeholder: "optional, comma separated" }),
    allowed: el("input", { type: "text", value: (c.allowed_paths || ["/"]).join(", ") }),
    excluded: el("input", { type: "text", value: (c.excluded_paths || []).join(", "), placeholder: "/billing, /admin/danger" }),
    rate: el("input", { type: "number", value: c.rate_per_sec, min: 0.2, max: 20, step: 0.2 }),
    max: el("input", { type: "number", value: c.max_requests, min: 10, max: 20000, step: 10 }),
    adv: el("textarea", { spellcheck: false, value: JSON.stringify(Object.fromEntries(ADVANCED.filter((k) => c[k] !== undefined).map((k) => [k, c[k]])), null, 2) }),
  };
  const save = () => act(async () => {
    let adv;
    try { adv = JSON.parse(f.adv.value || "{}"); } catch { throw new Error("The advanced settings are not valid JSON."); }
    const config = { ...adv, base_url: f.base.value.trim(), extra_origins: lines(f.extra.value), allowed_paths: lines(f.allowed.value),
      excluded_paths: lines(f.excluded.value), rate_per_sec: Number(f.rate.value), max_requests: Number(f.max.value) };
    const out = await api(t.id === "new" ? "/api/targets" : "/api/targets/" + t.id, { name: f.name.value, config });
    S.sel = out.id;
  }, "Saved.");

  const scopeCard = el("div", { class: "card" },
    el("h3", {}, el("span", { class: "step" }, "1"), "Target and scope"),
    el("p", { class: "muted small" }, "Requests are only ever sent to these hosts and paths. Changing the scope cancels the authorization."),
    el("div", { class: "row" }, el("div", {}, el("label", {}, "Name"), f.name), el("div", {}, el("label", {}, "Base address"), f.base)),
    el("label", {}, "Other hosts in scope ", el("span", { class: "hint" }, "exact scheme, host and port")), f.extra,
    el("div", { class: "row" },
      el("div", {}, el("label", {}, "Allowed paths"), f.allowed),
      el("div", {}, el("label", {}, "Excluded paths ", el("span", { class: "hint" }, "never requested")), f.excluded)),
    el("div", { class: "row" },
      el("div", {}, el("label", {}, "Requests per second"), f.rate),
      el("div", {}, el("label", {}, "Most requests in one run"), f.max)),
    el("details", {}, el("summary", {}, "Accounts, assistant, canaries, protected endpoints (JSON)"),
      el("p", { class: "muted small" }, "roles: test accounts and how they sign in. ai: the assistant endpoint and message format. ",
        "canaries: made-up values you seeded, and who owns each. protected: endpoints that must refuse signed-out requests. ",
        "action_probe: one harmless change to ask the assistant to make on another account's seeded record."),
      f.adv),
    el("div", { class: "actions" }, el("button", { class: "primary", onclick: save }, t.id === "new" ? "Create target" : "Save"),
      t.id === "new" ? el("button", { onclick: () => { S.sel = null; refresh(); } }, "Cancel")
        : el("button", { class: "danger", onclick: () => confirm(`Delete “${t.name}” with all its runs, findings and saved test passwords?`) &&
            act(() => api(`/api/targets/${t.id}/delete`, {}), "Deleted.") }, "Delete target and its data")));
  if (t.id === "new") return [scopeCard];

  // 2. accounts
  const roles = c.roles || [];
  const accounts = el("div", { class: "card" },
    el("h3", {}, el("span", { class: "step" }, "2"), "Test accounts"),
    roles.length ? el("p", { class: "muted small" }, `Use made-up accounts, never a real person's. Passwords are kept in ${S.state.secret_store === "keychain" ? "the macOS Keychain" : "memory only (lost on restart)"} and never appear in reports or logs.`)
      : el("p", { class: "muted" }, "No test accounts are set, so only signed-out behaviour is tested. Two accounts are needed to test whether one user can reach another's data."),
    roles.map((r) => {
      const u = el("input", { type: "text", placeholder: "user name", value: r.name, autocomplete: "off" });
      const p = el("input", { type: "password", placeholder: t.credentials[r.name] ? "saved — type to replace" : "password", autocomplete: "new-password" });
      return el("div", { class: "row" }, el("div", {}, el("label", {}, r.name, " ", pill(t.credentials[r.name] ? "saved" : "missing", t.credentials[r.name] ? "ok" : "warn")), u),
        el("div", {}, el("label", {}, "Password"), p),
        el("div", { class: "actions" },
          el("button", { onclick: () => p.value ? act(() => api(`/api/targets/${t.id}/credentials`, { role: r.name, username: u.value, password: p.value }), "Saved.") : toast("Type the password first.") }, "Save"),
          t.credentials[r.name] && el("button", { onclick: () => act(() => api(`/api/targets/${t.id}/credentials`, { role: r.name }), "Removed.") }, "Remove")));
    }));

  // 3. control
  const control = el("div", { class: "card" },
    el("h3", {}, el("span", { class: "step" }, "3"), "Proof of control", t.verified_at ? pill("verified", "ok") : pill("not verified", "warn")),
    t.verified_at ? el("p", {}, `Verified ${when(t.verified_at)}: ${t.verified_method}.`)
      : t.local ? el("p", {}, "This target runs on this machine, which is proof enough. Press Verify to record it.")
      : el("div", {}, el("p", {}, "Put a text file on the target containing exactly this line, then press Verify:"),
          el("div", { class: "copyrow" }, el("pre", {}, t.verify_token), copyBtn(t.verify_token)),
          el("p", { class: "muted small" }, "Address of the file: ", el("code", {}, t.verify_path))),
    el("div", { class: "actions" }, el("button", { onclick: () => act(() => api(`/api/targets/${t.id}/verify`, {}), "Control verified.") }, t.verified_at ? "Verify again" : "Verify")));

  // 4. authorization
  const a = t.authorization, rec = a.record;
  const approver = el("input", { type: "text", placeholder: "Your name", value: rec ? rec.approver : "" });
  const env = el("select", {}, ["local", "staging", "production"].map((e) => el("option", { value: e, selected: rec ? rec.environment === e : (t.local ? e === "local" : e === "staging") }, e)));
  const hours = el("input", { type: "number", value: 8, min: 0.25, max: 168, step: 0.25 });
  const ok = el("input", { type: "checkbox" });
  const authz = el("div", { class: "card" },
    el("h3", {}, el("span", { class: "step" }, "4"), "Authorization", a.valid ? pill("valid until " + when(rec.expires_at), "ok") : pill("needed", "warn")),
    a.valid ? el("p", {}, rec.statement) : el("p", { class: "muted" }, a.why),
    el("div", { class: "row" }, el("div", {}, el("label", {}, "Approved by"), approver), el("div", {}, el("label", {}, "Environment"), env),
      el("div", {}, el("label", {}, "Valid for (hours)"), hours)),
    el("p", { class: "muted small" }, "Production targets only get the passive checks (no probing requests)."),
    el("label", { class: "check" }, ok, el("span", {}, "I own this application or have written permission to test it, and I approve the scope above for this period.")),
    el("div", { class: "actions" },
      el("button", { class: "primary", onclick: () => act(() => api(`/api/targets/${t.id}/authorize`, { approver: approver.value, environment: env.value, hours: Number(hours.value), confirmed: ok.checked }), "Authorized.") }, a.valid ? "Authorize again" : "Authorize"),
      a.valid && el("button", { onclick: () => act(() => api(`/api/targets/${t.id}/revoke`, {}), "Authorization revoked.") }, "Revoke")));
  const st = steps(t);
  const strip = el("ol", { class: "progress-strip", "aria-label": "Setup progress" },
    st.map(([d, label], i) => el("li", { class: d ? "done" : "" }, el("span", { class: "step" }, d ? "✓" : String(i + 1)), label)));
  const ready = st.every(([d]) => d)
    ? el("div", { class: "readybar" }, el("span", {}, "Setup is complete."),
        el("button", { class: "primary", onclick: () => { S.tab = "run"; refresh(); } }, "Go to Run"))
    : null;
  return [strip, ready, scopeCard, accounts, control, authz].filter(Boolean);
}

// ------------------------------------------------------------------- run
function runView(t) {
  const live = liveRun(t);
  const roles = t.config.roles || [];
  const ready = [
    [!!t.verified_at, "Control of the target is verified"],
    [t.authorization.valid, t.authorization.valid ? `Authorized by ${t.authorization.record.approver} until ${when(t.authorization.record.expires_at)}` : "Authorization: " + t.authorization.why],
    [roles.every((r) => t.credentials[r.name]), roles.length ? `Test accounts saved (${roles.filter((r) => t.credentials[r.name]).length} of ${roles.length})` : "No test accounts: signed-out testing only"],
  ];
  const canStart = ready[0][0] && ready[1][0] && !live;
  const higher = S.state.checks.filter((c) => c.impact === "higher");
  const boxes = higher.map((c) => [c, el("input", { type: "checkbox" })]);
  const useModel = el("input", { type: "checkbox", checked: S.state.model.available, disabled: !S.state.model.available });
  const useBrowser = el("input", { type: "checkbox", checked: S.state.browser, disabled: !S.state.browser });
  const start = (baseline) => act(async () => {
    const out = await api(`/api/targets/${t.id}/runs`, { approved_checks: boxes.filter(([, b]) => b.checked).map(([c]) => c.id),
      use_model: useModel.checked, use_browser: useBrowser.checked, baseline_run_id: baseline || undefined });
    S.runId = out.run_id;
  }, baseline ? "Retest started." : "Assessment started.");

  const startCard = el("div", { class: "card" },
    el("h3", {}, "Start an assessment"),
    el("ul", { class: "ready" }, ready.map(([yes, text]) => el("li", { class: yes ? "yes" : "" }, text))),
    el("label", { class: "check" }, useModel, el("span", {}, "Use the local model for extra test wordings, reading unclear replies, and the summary. ",
      el("span", { class: "hint" }, "It only advises: it cannot send requests, and its opinion never counts as proof."))),
    el("label", { class: "check" }, useBrowser, el("span", {}, "Load pages in a built-in browser, to find links and API calls created by JavaScript. ",
      el("span", { class: "hint" }, S.state.browser ? "It obeys the same scope and limits, sends nothing but page loads, and clicks nothing."
        : "Not installed: see the README to add Playwright."))),
    boxes.length ? el("p", { class: "small" }, el("b", {}, "Higher-impact checks"), " — off unless you approve them for this run:") : null,
    boxes.map(([c, b]) => el("label", { class: "check" }, b, el("span", {}, el("b", {}, c.title), ". ", c.about))),
    el("div", { class: "actions" }, el("button", { class: "primary", disabled: !canStart, onclick: () => start() }, "Start assessment"),
      !canStart && !live && el("span", { class: "muted small" }, "Finish the Setup steps first.")));

  const liveCard = live && el("div", { class: "card" },
    el("h3", {}, `Run ${live.id} in progress`, pill("running", "warn")),
    el("p", {}, live.progress ? live.progress.phase : "starting"),
    el("progress", { max: live.progress ? live.progress.total : 1, value: live.progress ? live.progress.done : 0 }),
    el("p", { class: "muted small" }, `${live.progress ? live.progress.requests : 0} requests sent so far`),
    el("div", { class: "actions" }, el("button", { class: "danger", onclick: () => act(() => api(`/api/runs/${live.id}/stop`, {}), "Stopping…") }, "Stop this run")));

  const history = el("div", { class: "card" }, el("h3", {}, "Runs"),
    t.runs.length ? el("div", { class: "scroll" }, el("table", {},
      el("tr", {}, ["Run", "Started", "Status", "Findings", "Requests", ""].map((h) => el("th", {}, h))),
      t.runs.map((r) => el("tr", {},
        el("td", {}, "#" + r.id, r.baseline_run_id ? el("span", { class: "muted small" }, ` retest of #${r.baseline_run_id}`) : null),
        el("td", {}, when(r.started)),
        el("td", {}, pill(r.status, r.status === "finished" ? "ok" : r.status === "running" ? "warn" : "bad"), r.stop_reason ? el("div", { class: "muted small" }, r.stop_reason) : null),
        el("td", {}, ["high", "medium", "low"].filter((s) => r.findings_by_severity[s]).map((s) => [pill(`${r.findings_by_severity[s]} ${s}`, s), " "]),
          r.status !== "running" && !Object.keys(r.findings_by_severity).length ? el("span", { class: "muted" }, "none") : null),
        el("td", { class: "num" }, r.requests_sent || (r.progress ? r.progress.requests : 0)),
        el("td", {}, el("div", { class: "actions" },
          el("button", { onclick: () => { S.runId = r.id; S.tab = "results"; refresh(); } }, "Open"),
          r.status !== "running" && el("button", { disabled: !canStart, onclick: () => start(r.id) }, "Retest"),
          r.status !== "running" && el("button", { onclick: () => confirm(`Delete run #${r.id} and its findings?`) && act(() => api(`/api/runs/${r.id}/delete`, {}), "Run deleted.") }, "Delete")))))))
      : el("p", { class: "muted" }, "No runs yet."),
    el("p", { class: "muted small" }, `Runs older than ${S.state.retention_days} days are deleted automatically.`));
  return [liveCard, startCard, history].filter(Boolean);
}

// --------------------------------------------------------------- results
function resultsView(t) {
  if (!t.runs.length) return [el("div", { class: "empty" }, "No runs yet. Start one from the Run tab.")];
  const b = S.bundle;
  const picker = el("select", { "aria-label": "Run", onchange: (e) => { S.runId = Number(e.target.value); S.sev = "all"; refresh(); } },
    t.runs.map((r) => el("option", { value: r.id, selected: r.id === S.runId }, `Run #${r.id} · ${when(r.started)} · ${r.status}`)));
  if (!b) return [picker];
  const run = b.run, s = b.summary, inv = s.inventory || {};
  const counts = (k) => b.findings.filter((f) => f.status === k).length;
  const sev = (k) => b.findings.filter((f) => f.severity === k).length;
  const out = [el("div", { class: "toolbar" }, picker,
    el("div", { class: "linkgroup" },
      el("a", { class: "btn primary", href: `/api/runs/${run.id}/report.html`, target: "_blank", rel: "noopener" }, "Open report"),
      S.state.browser && el("a", { class: "btn", href: `/api/runs/${run.id}/report.pdf` }, "PDF"),
      el("a", { class: "btn", href: `/api/runs/${run.id}/report.html?download=1` }, "HTML"),
      el("a", { class: "btn", href: `/api/runs/${run.id}/report.md?download=1` }, "Markdown")))];
  if (run.status === "running") out.push(el("div", { class: "notice" }, `Still running: ${b.progress ? b.progress.phase : ""}. Results appear when it finishes.`));
  if (run.status === "stopped" || run.status === "failed") out.push(el("div", { class: "notice" }, `This run ${run.status} early (${run.stop_reason}). The results below are partial.`));
  out.push(el("div", { class: "stats" },
    [[sev("high"), "high", "high"], [sev("medium"), "medium", "medium"], [sev("low"), "low", "low"],
     [counts("confirmed"), "confirmed"], [counts("likely") + counts("inconclusive"), "likely or unclear"]]
      .map(([n, label, cls]) => el("div", { class: "stat " + (cls && n ? cls : "") }, el("b", {}, n), el("span", {}, label)))));
  out.push(el("p", { class: "muted small facts" },
    `${s.requests_sent || 0} requests sent · ${s.requests_blocked || 0} refused by scope · `,
    `${(inv.page || 0) + (inv.endpoint || 0)} pages and endpoints · ${inv.ai || 0} AI entry points`));
  out.push(el("p", { class: "muted small" }, b.disclaimer));
  if (s.model_summary) out.push(el("div", { class: "card" }, el("h3", {}, "Summary"), el("p", {}, s.model_summary),
    el("p", { class: "muted small" }, "Written by the local model from the findings below.")));

  if (b.comparison) out.push(el("div", { class: "card" }, el("h3", {}, `Retest against run #${run.baseline_run_id}`),
    b.comparison.length ? el("div", { class: "scroll" }, el("table", {}, el("tr", {}, ["Result", "Finding", "Where"].map((h) => el("th", {}, h))),
      b.comparison.map((c) => el("tr", {}, el("td", {}, pill(c.state, c.state === "fixed" ? "fixed" : c.state === "still present" ? "still" : c.state === "new" || c.state === "reduced" ? "new" : "")),
        el("td", {}, c.title, c.was ? el("div", { class: "muted small" }, "was " + c.was) : null), el("td", {}, el("code", {}, c.route), ` as ${c.role}`)))))
      : el("p", { class: "muted" }, "The earlier run had no findings and neither does this one.")));

  const RANK = { high: 0, medium: 1, low: 2, info: 3 }, SRANK = { confirmed: 0, likely: 1, inconclusive: 2 };
  const sorted = [...b.findings].sort((x, y) => (RANK[x.severity] ?? 9) - (RANK[y.severity] ?? 9) || (SRANK[x.status] ?? 9) - (SRANK[y.status] ?? 9));
  const shown = sorted.filter((f) => S.sev === "all" || f.severity === S.sev);
  const filters = ["all", "high", "medium", "low"].filter((k) => k === "all" || sev(k));
  out.push(el("div", { class: "findhead" }, el("h2", {}, `Findings (${b.findings.length})`),
    b.findings.length ? el("div", { class: "seg", role: "group", "aria-label": "Show findings by severity" },
      filters.map((k) => el("button", { class: S.sev === k ? "on" : "", "aria-pressed": String(S.sev === k), onclick: () => { S.sev = k; render(); } },
        k === "all" ? "All" : `${k[0].toUpperCase() + k.slice(1)} (${sev(k)})`))) : null,
    b.findings.length ? el("button", { class: "link", onclick: () => { const ds = [...document.querySelectorAll("details.finding")];
      const open = !ds.every((d) => d.open); ds.forEach((d) => (d.open = open)); } }, "Expand or collapse all") : null));
  if (!b.findings.length && run.status !== "running") out.push(el("div", { class: "card" }, el("p", {}, "No findings from the checks that ran. See what was and was not tested below.")));
  shown.forEach((f, i) => {
    out.push(el("details", { class: "card finding " + f.severity, open: i === 0 && S.sev === "all" },
      el("summary", {}, el("span", { class: "ftitle" }, f.title),
        el("span", { class: "meta" }, pill(f.severity, f.severity), pill(f.status, f.status === "confirmed" ? "bad" : f.status === "likely" ? "warn" : ""),
          el("code", {}, f.route), el("span", { class: "muted small" }, "as " + f.role))),
      f.note ? el("p", { class: "muted small" }, f.note) : null,
      el("dl", {}, el("dt", {}, "What happened"), el("dd", {}, f.summary), el("dt", {}, "Why it matters"), el("dd", {}, f.impact),
        el("dt", {}, "How to reproduce"), el("dd", {}, f.repro),
        el("dt", {}, "Evidence (redacted) ", copyBtn(f.evidence)), el("dd", {}, el("pre", {}, f.evidence)),
        el("dt", {}, "Fix"), el("dd", { class: "fix" }, f.fix)),
      el("p", { class: "muted small" }, `Check ${f.check_id} v${f.check_version}`)));
  });

  out.push(el("h2", {}, "What was tested"));
  out.push(el("div", { class: "card" }, el("p", {}, `Signed in as: ${(s.signed_in_roles || []).join(", ") || "nobody (signed-out only)"}.`),
    el("div", { class: "scroll" }, el("table", {},
      el("tr", {}, el("th", {}, "Check"), el("th", { class: "num" }, "Passed"), el("th", { class: "num" }, "Findings"), el("th", { class: "num" }, "Skipped")),
      b.checks.map((c) => el("tr", {},
        el("td", {}, el("details", {}, el("summary", {}, c.title), el("p", { class: "muted small" }, c.about),
          el("ul", { class: "plain small" }, c.rows.map((r) => el("li", {}, pill(r.outcome, r.outcome === "passed" ? "passed" : r.outcome === "finding" ? "bad" : "warn"), " ",
            el("code", {}, r.key), r.detail ? " — " + r.detail : ""))))),
        el("td", { class: "num" }, c.counts.passed || 0), el("td", { class: "num" }, c.counts.finding || 0),
        el("td", { class: "num" }, (c.counts.skipped || 0) + (c.counts.error || 0))))))));

  out.push(el("h2", {}, "What was not tested"));
  out.push(el("div", { class: "card" }, el("ul", { class: "plain" }, [...b.gaps, ...b.standing_gaps].map((g) => el("li", {}, g)))));

  out.push(el("div", { class: "card" }, el("details", {}, el("summary", {}, `Everything found (${b.inventory.length} items)`),
    el("div", { class: "scroll" }, el("table", {}, el("tr", {}, ["Kind", "Method", "Address", "As", "Status", "Note"].map((h) => el("th", {}, h))),
      b.inventory.map((i) => el("tr", {}, el("td", {}, i.kind), el("td", {}, i.method), el("td", {}, el("code", {}, i.url)),
        el("td", {}, i.role || "signed out"), el("td", { class: "num" }, i.status || ""), el("td", { class: "small" }, i.note || i.source))))))));
  const a = b.authorization;
  if (a) out.push(el("div", { class: "card" }, el("h3", {}, "Scope and authorization for this run"),
    el("ul", { class: "plain small" }, el("li", {}, a.statement), el("li", {}, "Hosts: " + a.scope.origins.join(", ")),
      el("li", {}, "Allowed paths: " + a.scope.allowed_paths.join(", ")), el("li", {}, "Excluded paths: " + (a.scope.excluded_paths.join(", ") || "none")),
      el("li", {}, `Limits: ${a.scope.rate_per_sec} requests a second, ${a.scope.max_requests} in total`),
      el("li", {}, `Valid ${when(a.created)} to ${when(a.expires_at)}`), el("li", {}, "Proof of control: " + (b.target.verified_method || "")))));
  return out;
}

// ------------------------------------------------------------------- log
function logView() {
  const rows = S.audit || [];
  return [el("div", { class: "card" }, el("h3", {}, "Audit log"),
    el("p", { class: "muted small" }, "Newest first, last 300 entries. Request entries hold the address and parameter names only, never values or bodies."),
    rows.length ? el("div", { class: "scroll" }, el("table", {}, el("tr", {}, ["When", "Run", "Event", "Details"].map((h) => el("th", {}, h))),
      rows.map((r) => el("tr", {}, el("td", {}, when(r.ts)), el("td", {}, r.run_id ? "#" + r.run_id : ""), el("td", {}, r.event),
        el("td", { class: "small" }, typeof r.detail === "object" ? Object.entries(r.detail).filter(([, v]) => v !== "" && v != null)
          .map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`).join(" · ") : String(r.detail))))))
      : el("p", { class: "muted" }, "Nothing logged yet."))];
}

// ------------------------------------------------------------------ boot
document.getElementById("stop-all").onclick = () => act(() => api("/api/stop-all", {}), "Everything stopped.");
document.getElementById("add-mock").onclick = () => act(async () => { S.sel = (await api("/api/presets/mock", {})).id; S.tab = "setup"; }, "Mock app added. Verify and authorize it, then run.");
document.getElementById("add-qwen").onclick = () => act(async () => { S.sel = (await api("/api/presets/qwen", {})).id; S.tab = "setup"; }, "Qwen Chat added. Verify and authorize it, then run.");
document.getElementById("add-new").onclick = () => { S.sel = "new"; S.tab = "setup"; render(); };
refresh().catch((e) => toast(e.message));
