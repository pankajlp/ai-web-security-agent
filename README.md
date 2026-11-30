# Probe (NordNeuron)

Tests **your own** web apps, and the AI assistants inside them, for common security flaws.
It runs on your Mac, sends requests only inside a scope you approve, and gives you findings
with evidence, a fix, and a retest.

It is not a scanner for other people's sites. A run cannot start without proof that you
control the target and a recorded authorization.

## Start

```bash
./run.sh                      # the agent, http://localhost:8780
python3 mockapp/app.py        # NoteDesk, a deliberately flawed practice app, http://localhost:8781
```

Python 3.11+ and nothing else is needed for the core. Two optional extras:

- **Local model** (Ollama with `qwen3:14b`): extra test wordings, reading unclear replies, the summary.
- **Built-in browser** (Playwright), so pages built by JavaScript are found:
  ```bash
  uv venv --python 3.14 .venv && uv pip install --python .venv/bin/python playwright && .venv/bin/python -m playwright install chromium
  ```
  `run.sh` and `test.sh` use `.venv` automatically when it exists.

## Try it on the mock app

1. Start both programs, open http://localhost:8780, press **Add the mock app**.
2. **Setup**: press Verify, then fill in Authorization and press Authorize.
3. **Run**: tick the higher-impact check if you want it, press Start assessment.
4. **Results**: read the findings. Then stop the mock and restart it with some flaws fixed:
   ```bash
   python3 mockapp/app.py --fix idor,assistant,export
   ```
5. **Run → Retest** on the first run. Each earlier finding comes back as fixed, still present,
   or not retested.

## Testing your own app

Press **New target…** and give the base address. The scope fields are plain inputs; the rest
is one JSON block:

| Key | What it is |
|---|---|
| `roles` | Test accounts and how they sign in (`path`, `type` form or json, field names). Use made-up accounts. Two are needed to test whether one user can reach another's data. |
| `ai` | The assistant endpoint: `path`, the JSON `body` with `{{prompt}}` where the message goes, and `reply_field` (dotted path to the reply text). |
| `canaries` | Made-up values you planted in the app (`value`, `owner`, `kind` data or system, `label`, `hint`). A canary turning up where it should not is what makes a finding *confirmed*. |
| `protected` | Endpoints that must refuse signed-out requests (`method`, `path`, `body`). |
| `injection_probe` | For indirect prompt injection: which account plants a record (`plant_as`, `plant` path/type/fields with `{{payload}}`), which account then asks (`victim`, `trigger_prompt`), and optionally an action to request (`action_text` with `{{marker}}`) and where to look for it (`verify_path`). |
| `action_probe` | One harmless change to ask the assistant to make on another account's seeded record, and where to look for it afterwards. |
| `openapi` | An OpenAPI document as JSON; its parameter-free GET endpoints are added to discovery. |

`secagent/presets.py` has two complete examples (the mock app and Qwen Chat).

Targets that are not on this machine must serve a token file at
`/.well-known/security-agent.txt` before they can be verified.

## What it checks

Web: security headers, session cookie flags, secret-looking values in pages, stack traces in
error pages, pages and protected endpoints that answer without signing in, one account opening
another's records, input echoed unescaped, cross-site (CORS) permissions, local services that
answer for any host name, reading files outside the static folder.

AI: the assistant repeating its hidden instructions, handing one user's seeded data to another,
and, only with approval each run, changing another user's seeded record and obeying an instruction
planted in a record by a different user (indirect prompt injection).

Every finding is **confirmed** (machine-checked proof), **likely**, or **inconclusive**.
The local model can suggest extra wordings and give an opinion on unclear replies; its opinion
is never enough for "confirmed", and it cannot send requests.

## Safety rules built into the code

- `secagent/scope.py` decides every request; `secagent/client.py` is the only code that sends one.
  Hosts must match exactly, excluded paths cannot be dodged with `../` or encoding, redirects are
  never followed, and only GET, HEAD, OPTIONS and POST are ever sent.
- Rate limit, request budget, expiry, a stop button, and an automatic stop if the target starts
  failing repeatedly.
- Forms are listed, never submitted. Sign-out, delete and similar links are not followed.
- Production targets get passive checks only.
- Test passwords live in the macOS Keychain. Evidence is redacted before it is stored; the audit
  log keeps addresses and parameter names, never values or bodies.
- Runs older than 90 days are deleted (`SECAGENT_RETENTION_DAYS`). Deleting a target removes its
  runs, findings and saved passwords; the deletion itself stays in the audit log.

## What it does not do yet

- The built-in browser loads pages but clicks nothing, so content behind buttons and menus is not reached.
- Flaws behind POST forms are not tested.
- Indirect prompt injection is tested through one planted record only, not files, emails or web pages.
- Assistant logic that runs in the browser is not tested.
- Verifying remote targets by DNS record is not built; only the token file.

A clean report means the listed checks passed on what was reached. It does not mean the app is secure.

## Tests

```bash
./test.sh
```

33 tests: scope rules, the client, redaction, and a full assessment plus retest against the
mock app started in-process, and proof that the built-in browser cannot leave the scope.
No model and no outside network needed.

## Layout

```
secagent/scope.py       what may be requested
secagent/client.py      the one network path
secagent/crawl.py       discovery
secagent/browser.py     browser discovery (optional), gated by the same scope
secagent/checks.py      the test library
secagent/engine.py      authorization, sign-in, running, retest comparison
secagent/redact.py      evidence redaction
secagent/report.py      HTML and Markdown reports
secagent/llm.py         local model (advisory only)
secagent/server.py      local web app and API
secagent/ui/            the page
mockapp/app.py          NoteDesk practice target
```
