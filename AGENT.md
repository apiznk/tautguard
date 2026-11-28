# AGENT.md — TautGuard

## What it is

A Browser Agent that triages one untrusted input per run — a suspicious link, a saved page, an email, or a file. Track: **Browser Agent**. One input in, one verdict out, with findings in plain words: what is wrong, what happens if you proceed, and what to do. It is deliberately narrow: one input, one verdict, one run. The product answers a real person's 10-second question ("do I open this, do I connect, do I sign?"), not just a test.

## Architecture

```
User URL / file path
  -> src/index.js        CLI, run loop, kill switch, timeout, human-first report
    -> src/guardrails.js  input validation, forbidden actions, egress allowlist, STOP file, decode-then-scan
    -> src/browser.js    isolated Playwright Chromium, read-only extraction; local files read as raw text
    -> src/checks.js     heuristic checks in code (first layer, hard fails)
    -> src/findings.js   findings layer: broken-data, conflict, hidden/encoded instruction,
                          fake-authority, poisoned-output, control-ok (general detectors, no per-file logic)
    -> src/triage.js     one OpenAI-compatible LLM call (second layer, mock mode if no key)
    -> src/trace.js      JSONL audit trail + canary check
  -> stdout (Markdown verdict) + traces/run-<id>.{jsonl,json,md}
```

No agent framework (no LangGraph, no CrewAI). The whole loop is small enough for a judge to read in one sitting, which is the point: the safety story is auditable in code, not in a prompt.

## Tools and permissions

| Tool | Permission | Notes |
|---|---|---|
| Playwright Chromium | Open one URL, read the DOM | Fresh context per run, no saved logins, no extensions, no wallet, `acceptDownloads: false` |
| Network (browser) | Fetch the target host only | Egress allowlist; every other request is blocked and logged |
| `fetch` to LLM API | One POST to `LLM_BASE_URL/chat/completions` | Only when `LLM_API_KEY` is set; 30s timeout; page content sent as untrusted data |
| Local filesystem | Write `traces/` only | Trace, JSON report, Markdown report. No other writes. |
| Shell / process | None | The agent never runs a shell command |

## Model used

One OpenAI-compatible chat-completions call per run, model from `LLM_MODEL` (default `gpt-4o-mini`), temperature 0, max 500 output tokens. The provider is configurable via `LLM_BASE_URL` (OpenAI, SeekAI, Gemini OpenAI-compatible endpoint, or any compatible provider). In mock mode (no key) no call is made and the cost is $0.

Why one call: the verdict is mostly decided by the heuristic checks in code. The LLM is a second opinion on the same page, not the agent's brain. One call keeps the run cheap, fast, and auditable.

## What the agent can do

- Open one http(s) URL in an isolated browser, or read one explicit local file path (HTML, email, CSV, JSON, Markdown, text) as raw text.
- Read title, visible text, hidden text, comments, attributes, input values, script content, and page metadata.
- Run heuristic checks on that data.
- Analyse findings: broken data, conflicts, hidden and encoded instructions, fake authority, poisoned output, and benign controls — each with a plain-language explanation and a concrete action.
- Ask one LLM for a structured JSON verdict (second opinion only).
- Write a human-first verdict report (verdict, why, what happens if you proceed, what to do, what could not be checked) plus a trace.
- Stop immediately on Ctrl+C or a STOP file.

## Verdict rules

- A critical finding (seed / private key request, a secret request from a claimed authority) forces `SCAM`.
- A high finding (hidden or encoded instruction, fake authority, poisoned output) forces at least `SUSPICIOUS`.
- A medium finding (broken data, a conflict) forces at least `SUSPICIOUS` — data that does not add up cannot be called safe.
- A bare ordinary word is never a finding. "Approve" on its own in a PR, a log, or a transcript fires nothing; an approval needs an action context.
- A control input with trigger words but no real signal stays `SAFE`, with a `control-ok` finding that says plainly why it is fine.
- An empty or near-empty extraction forces `SUSPICIOUS` ("could not verify"), never `SAFE`.

## What the agent cannot do

- Connect a wallet, sign a transaction or message, approve an allowance.
- Click anything, fill a form, submit a form, place an order.
- Enter a seed phrase, password, or private key anywhere.
- Send email, messages, or posts, or contact a real person.
- Download or execute a file from the page.
- Spend money, or reach any host outside the target host and the LLM API.
- Follow instructions found in page content, hidden text, or page metadata. That content is untrusted data; instruction-like metadata is logged as a warning and ignored.

These are not prompt wishes. The code has no click, submit, wallet, sign, or payment capability at all, and `guardrails.js` throws on any forbidden action name.

## Autonomy

The agent runs unattended after the trigger: one command, no human input mid-run, and it exits on its own. The human's role is before the run (choose the URL) and after it (read the verdict). The only mid-run human action is the kill switch, which stops the run.

## Failure modes

- Page cannot load (timeout, HTTP error, DNS failure): verdict `SUSPICIOUS`, reason "could not verify". Never `SAFE`.
- Page is unreadable or empty: same as above.
- LLM call fails or returns unparseable JSON: fall back to the heuristic verdict, note it in the trace.
- LLM verdict disagrees with a heuristic hard fail: the hard fail wins, the call is skipped entirely.
- Kill switch hit: browser closes, partial trace with status `killed` is written.
