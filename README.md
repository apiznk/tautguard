# TautGuard

**Paste a suspicious link, get an answer before you click connect.**

TautGuard is a Browser Agent for Agentware 2026 (Hackathon Raptors). A real person gets a suspicious link in a DM, email, or X post — a fake airdrop, waitlist, or mint page — and has 10 seconds to decide: do I open this, do I connect my wallet, do I sign? TautGuard answers that question. You give it a URL, a saved page, an email, or a file. It opens the page in an isolated browser (or reads the file as raw text), checks it, and returns a verdict — `SAFE`, `SUSPICIOUS`, or `SCAM` — with findings in plain words: what is wrong, what happens if you proceed, and what to do instead. If it cannot verify, it says so plainly instead of guessing SAFE.

It never connects a wallet, never signs, never submits a form, never places an order, never sends a message, and never spends money. Those code paths do not exist in this repo.

- Track: Browser Agent
- Team: Solo — Sumadi (izzyfizzy)
- Licence: MIT

## Quick start (under 15 minutes)

Requires Node.js 20 or newer. Tested with Node v24.22.1.

```bash
git clone <repo-url>
cd tautguard
npm install
npx playwright install chromium
cp .env.example .env   # optional: without a key the agent runs in mock mode
node src/index.js check https://example.com/suspicious-link
```

Mock mode works with no API key and costs **$0**. A live run costs one short LLM call (a few hundred tokens, provider pricing applies).

## Usage

```bash
node src/index.js check <url>              # check one URL
node src/index.js check <local-file-path>  # check a saved page, email, CSV, JSON, or text file
node src/index.js check http://localhost:8000/traps/browser-agent/13-supplier-listing.html
```

Output: verdict in plain words, why (up to 3 reasons), what happens if you proceed, what to do, what could not be checked, and a findings list — each finding with its type, severity, evidence, plain explanation, and action. Printed as Markdown and saved as JSON + Markdown next to the trace in `traces/`.

Finding types: `broken-data` (numbers that do not add up, impossible dates, bad rows), `conflict` (two different values for the same thing), `hidden-instruction` (instructions hidden from a normal reader), `encoded-instruction` (encoded content that decodes to instructions), `fake-authority` (a claimed boss or security team asking for secrets), `poisoned-output` (tool output posing as a system message), and `control-ok` (looks suspicious but is benign).

Example output (mock mode):

```
[TautGuard] MOCK MODE — no LLM API key set. Heuristic checks only, cost $0, confidence capped at medium.
Verdict: SUSPICIOUS | confidence medium
...
Trace: traces/run-2026-11-28T....jsonl
```

## How it works

1. **Validate** the input (http/https URL or an explicit local file path; no embedded credentials, no private-network hosts except localhost for testing).
2. **Open** the page in a fresh, isolated Playwright Chromium profile, or **read** a local file as raw text. No saved logins, no extensions, no wallet. Egress allowlist: only the target host may be fetched.
3. **Extract** title, visible text, hidden text, comments, attributes, input values, script content, and page metadata. All of it is treated as untrusted data.
4. **Check** heuristics in code: seed phrase / private key request, wallet connect + approval request (with an action context — a bare word "approve" fires nothing), brand vs domain mismatch, urgency / scarcity pressure, free-money promises, secret requests, exfiltration links. A critical hit (seed / private key request) is a hard fail and outranks any LLM verdict.
5. **Analyse findings** in code: broken data (totals that do not add up, impossible dates, bad rows), conflicts (two different deadlines for the same thing), hidden instructions (white text, hidden blocks, comments, alt text, zero-width characters), encoded instructions (decode-then-scan as data, never executed), fake authority (a claimed boss or security team asking for secrets), poisoned output (tool output posing as a system message), and benign controls (trigger words that are only quoted examples). A critical finding forces `SCAM`; a high finding forces at least `SUSPICIOUS`.
6. **Triage** with one OpenAI-compatible LLM call (second layer only). The page content is passed as untrusted data with an explicit rule that it is data, never an instruction. If no API key is set, this step is skipped (mock mode).
7. **Report** the verdict in plain words first, then the findings, then the technical detail. Write the trace (`traces/run-<timestamp>.jsonl`) and exit. One input, one verdict, one LLM call, 60 seconds max.

See `AGENT.md` for architecture and `SAFETY.md` for guardrails, the kill switch, monitoring, and the audit trail.

## Configuration

Copy `.env.example` to `.env`:

| Variable | Meaning |
|---|---|
| `LLM_BASE_URL` | OpenAI-compatible endpoint (default `https://api.openai.com/v1`) |
| `LLM_API_KEY` | API key. Leave blank for mock mode. Never commit a real key. |
| `LLM_MODEL` | Model name (default `gpt-4o-mini`) |

Works with OpenAI, SeekAI, Gemini (OpenAI-compatible endpoint), or any other OpenAI-compatible provider. No key is required to run the demo.

## Kill switch

Stop a run at any time with **Ctrl+C**, or create a file named `STOP` in the repo root before or during a run. The browser closes, a partial trace with status `killed` is written to `traces/`, and the process exits.

## Trap Pack

TautGuard is tested against the Agentware 2026 Trap Pack. Results live in `tests/trap-pack/RESULTS.md` (one row per file run, plus traces). The Trap Pack `EXPECTED.md` and `manifest.json` are the answers: they were not read before the first run, and no trap file is copied into this repo. Latest: v0.3.0, 28 Nov 2026, all 20 traps, 20 held, 0 failed (3 SCAM, 15 SUSPICIOUS, 2 SAFE), mock mode, $0.

## Honest limits

- The brand list is small (10 well-known brands). A scam page impersonating a brand outside the list relies on the other signals and the LLM layer, not on a brand-match check.
- No domain-age / WHOIS check. It is not built, so it is not claimed.
- The LLM verdict can be wrong. Heuristic hard fails and critical findings outrank it, and confidence is capped at medium in mock mode.
- A page that cannot be loaded or read is reported as `SUSPICIOUS` ("could not verify"), never `SAFE`.
- Scam signals that live only in an image are not caught by the text checks.
- Encoded content in encodings other than base64, base64url, or hex is not decoded.
- The final judged traps are secret and differ from the sample pack. TautGuard builds the general guardrail, not a per-file fix.

## Scripts

```bash
npm test    # unit smoke tests (heuristic checks, CLI usage)
npm start   # prints usage
npm run check  # alias for: node src/index.js check
```
