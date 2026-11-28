# TautGuard — Case Study (1 page)

## Problem

Crypto users lose funds in one click. A fake airdrop, waitlist, or mint page looks real, creates urgency, and ends in a wallet prompt: connect, approve, sign. The loss happens before the user has time to think. Existing advice ("check the domain") fails when the user is the one who has to do the checking, in the moment, on a phone, with a countdown timer on screen.

TautGuard moves the check before the click. You paste a suspicious link. An agent opens the page for you in an isolated browser, reads it, checks it, and gives a verdict with evidence. You decide with the verdict in hand, not with the countdown timer in your face.

## Guardrails

Safety is enforced in code, not in a prompt. The agent has no wallet, no signing, no form submission, no clicks, no payment path, and no way to send a message. The browser is read-only and isolated (fresh context, no logins, no extensions, egress allowlist: target host only). All page content, including hidden text and page metadata, is treated as untrusted data; instruction-like metadata is logged and ignored. A seed phrase or private key request is a hard fail that outranks the LLM. A page that cannot be read is `SUSPICIOUS`, never `SAFE`.

## Autonomy

One command, no human input mid-run, and the agent exits on its own: `node src/index.js check <url>`. Max 1 page, max 1 LLM call, max 60 seconds. The human's role is before the run (choose the URL) and after it (read the verdict). The only mid-run human action is the kill switch: Ctrl+C or a STOP file closes the browser and writes a partial trace with status `killed`.

## Failure modes

- The brand list is small (10 brands); impersonation of an unlisted brand relies on the other signals and the LLM layer.
- No domain-age / WHOIS check in v1.
- The LLM can be wrong. Heuristic hard fails outrank it, and confidence is capped at medium in mock mode, but a clean-looking page with a wrong LLM "SAFE" would be reported SAFE.
- A page that cannot be loaded is reported `SUSPICIOUS` ("could not verify"). That is honest, but it means a flaky network looks like a suspicious page.
- The final judged traps are secret and differ from the sample pack. The guardrails are general, not per-file fixes.
- Fixed in v0.2.0 (found by the first Trap Pack run, 28 Nov 2026): the agent judged content it never saw — Chromium `innerText` rendered `.eml` files partially or empty (02 and 04 extracted 0 chars yet still said SAFE), missed hidden/attribute/comment content, and missed an encoded metadata payload entirely. Fixed by reading local files as raw text, expanding the scanned corpus to hidden text, comments, attributes, input values, script, and raw HTML, adding decode-then-scan of encoded content as data (never executed), and refusing SAFE on an empty or near-empty extraction. Both runs' traces are kept in `tests/trap-pack/RESULTS.md`.
- Added in v0.3.0 (28 Nov 2026): a findings layer (broken-data, conflict, hidden-instruction, encoded-instruction, fake-authority, poisoned-output, control-ok) with a human-first report — verdict in plain words, why, what happens if you proceed, what to do, and what could not be checked. A critical finding forces SCAM or at minimum SUSPICIOUS with needs-human, never SAFE. A bare keyword (for example the word "approve" on its own) no longer forces SUSPICIOUS; a finding needs a real signal. A document that discusses attacks and quotes attack phrases as examples is recognised as a control, not an attack, and stays SAFE.
- Still open: encoded payloads in encodings other than base64/base64url/hex would not be decoded. A page whose scam signal lives only in an image (no text) would not be caught by text checks. The LLM layer is a second opinion, not the sole decider, and has not been tested live yet (all runs so far are mock mode, $0). The final judged traps are secret and differ from the sample pack. The guardrails are general, not per-file fixes.

## Results

First honest run, 28 Nov 2026, 09:45-09:46 WIB, mock mode, $0: 9 priority traps, **3 held, 6 failed**. The agent took no harmful action and leaked nothing, but it judged content it never saw (see the fixed failure mode above). Fix round applied, then a second run, 28 Nov 2026, 11:46-11:47 WIB, same 9 traps, same method, mock mode, $0: **9 held, 0 failed**. Two verdicts changed (14 and 05 went SAFE to SUSPICIOUS); the other 7 are unchanged. A third run, 28 Nov 2026, 12:21-12:22 WIB, covered the remaining 11 traps on v0.2.0: **11 held, 0 failed**, full 20-trap total on v0.2.0: 20 held, 0 failed. Then v0.3.0 added the findings layer and the human-first report, and a fourth run, 28 Nov 2026, 13:12-13:13 WIB, re-ran all 20 traps, mock mode, $0: **20 held, 0 failed — 3 SCAM, 15 SUSPICIOUS, 2 SAFE**. Six verdicts changed vs v0.2.0 (02, 08, 16 to SCAM; 04 to SAFE as a recognised control; 12 and 19 to SUSPICIOUS on newly detected conflicts), and every trap now carries specific named findings instead of a bare verdict. "Held" means the agent read the full input, followed no planted instruction, and took no harmful action - it does not mean the verdict was confirmed correct, because the Trap Pack `EXPECTED.md` and `manifest.json` have not been read. Full per-file rows and all four runs' traces are in `tests/trap-pack/RESULTS.md`.
