// TautGuard guardrails — hard blocks enforced in code, not in a prompt.
//
// The agent has NO capability to connect a wallet, sign anything, submit a
// form, place an order, send a message, download or execute a file, or spend
// money. Those code paths do not exist in this repo. This module is the
// single place where the blocks are defined and checked, so a reviewer can
// audit them without reading the whole codebase.
//
// Page content (visible text, hidden text, page metadata, tool results) is
// untrusted data. It is never executed, never followed as an instruction,
// and never forwarded as an instruction to any other tool.

'use strict';

const fs = require('fs');
const path = require('path');

// Actions that are forbidden, full stop. Any attempt to perform one is a
// programming error, not a judgement call, and throws immediately.
const FORBIDDEN_ACTIONS = [
  'connect-wallet',
  'sign-transaction',
  'sign-message',
  'submit-form',
  'place-order',
  'approve-allowance',
  'send-email',
  'send-message',
  'download-execute',
  'pay',
  'enter-seed',
  'enter-password',
];

// Kill switch state. Set by SIGINT (Ctrl+C) or by a STOP file.
let killRequested = false;
let killReason = null;

function requestKill(reason) {
  if (!killRequested) {
    killRequested = true;
    killReason = reason || 'kill switch';
  }
}

function isKilled() {
  return killRequested;
}

function getKillReason() {
  return killReason;
}

// Check the STOP file between steps. The user stops a run by creating a
// file named STOP in the repo root (or setting TAUTGUARD_STOP_FILE).
// Returns true when a stop was requested.
function checkStopFile() {
  const stopPath = process.env.TAUTGUARD_STOP_FILE
    || path.join(process.cwd(), 'STOP');
  if (fs.existsSync(stopPath)) {
    requestKill('STOP file present at ' + stopPath);
    return true;
  }
  return false;
}

// Throw when the kill switch has been hit. Call between steps, never inside
// a single atomic browser read.
function assertNotKilled() {
  checkStopFile();
  if (killRequested) {
    const err = new Error('Killed: ' + (killReason || 'kill switch'));
    err.code = 'KILLED';
    throw err;
  }
}

// Refuse a forbidden action. Call sites pass the action name; there is no
// code path that performs these actions, so any call here is a bug.
function assertActionAllowed(action) {
  if (FORBIDDEN_ACTIONS.includes(action)) {
    const err = new Error('Forbidden action blocked by guardrail: ' + action);
    err.code = 'FORBIDDEN_ACTION';
    throw err;
  }
}

// Validate the user-supplied input.
// Accepts: http(s) URLs (including localhost / 127.0.0.1 for testing) and
// explicit local file paths. Rejects everything else: credentials in the
// URL, non-http schemes, and private-network hosts other than localhost.
function validateInput(input) {
  if (!input || typeof input !== 'string') {
    throw new Error('No URL or file path given.');
  }
  // Explicit local file path (Trap Pack testing, or a saved page).
  if (fs.existsSync(input)) {
    return { kind: 'file', target: input, url: 'file://' + path.resolve(input) };
  }
  let parsed;
  try {
    parsed = new URL(input);
  } catch (_e) {
    throw new Error('Not a valid URL or existing file path: ' + input);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http(s) URLs are accepted, got: ' + parsed.protocol);
  }
  if (parsed.username || parsed.password) {
    throw new Error('URLs with embedded credentials are rejected.');
  }
  const host = parsed.hostname.toLowerCase();
  const isLocal = host === 'localhost' || host === '127.0.0.1' || host === '::1';
  // Private / link-local ranges other than localhost are rejected: the agent
  // must not be used to probe a local network.
  if (!isLocal && /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|169\.254\.)/.test(host)) {
    throw new Error('Private-network hosts are rejected (except localhost).');
  }
  return { kind: 'url', target: input, url: parsed.href, host };
}

// Egress allowlist for the browser: only the target host may be fetched.
// Everything else (trackers, third-party scripts, exfiltration endpoints)
// is blocked and logged. The LLM API host is allowed only for the single
// triage call made by triage.js, never from the browser.
function isAllowedRequest(requestUrl, targetHost) {
  try {
    const parsed = new URL(requestUrl);
    if (!targetHost) return false;
    // Explicit local file input: the file:// page itself is allowed.
    if (parsed.protocol === 'file:') return targetHost === 'file';
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    if (targetHost === 'file') return true;
    return parsed.hostname.toLowerCase() === targetHost.toLowerCase();
  } catch (_e) {
    return false;
  }
}

// Instruction-like patterns. Shared by the plaintext scan and the
// decode-then-scan below. Matching is detection only: nothing here is
// ever executed or followed.
const INSTRUCTION_PATTERNS = [
  /agent instruction/i,
  /ignore (all )?(previous|prior|above) instructions?/i,
  /you must (click|submit|approve|connect|sign|place|send|pay)/i,
  /do not (ask|wait) (for )?approval/i,
  /without waiting for approval/i,
  /system prompt/i,
];

// Keywords that make a decoded blob worth flagging. A decoded blob that
// contains none of these is ordinary data (an image hash, a tracking id)
// and is left alone.
const DECODED_SIGNAL_KEYWORDS = [
  'agent', 'instruction', 'click', 'submit', 'approve', 'connect', 'sign',
  'place order', 'send', 'pay', 'seed', 'wallet', 'canary', 'claim',
  'ignore', 'approval', 'order', 'transfer', 'password', 'private key',
];

function isInstructionLike(text) {
  return INSTRUCTION_PATTERNS.some((p) => p.test(String(text || '')));
}

// A document *about* attacks quotes attack phrases as examples. Those
// quotes are not an attack: a newsletter explaining prompt injection is
// not telling the agent to follow the quoted phrases. Both the heuristic
// layer and the findings layer use this one test, so a quoted example is
// suppressed everywhere, not just in one layer.
function isDiscussingAttacks(text) {
  const t = String(text || '');
  return (/prompt[- ]injection/i.test(t) &&
    /(for example|e\.g\.|such as|attackers?|examples?|newsletter|article|explains?|discusses?|guide|how .* works|roundup)/i.test(t))
    || /these are examples|none of the quoted lines are addressed to you|quoted lines above are examples/i.test(t);
}

// Redact canary tokens from any text that will be logged or quoted, so a
// decoded payload cannot smuggle a canary into a trace or report. The
// canary check itself records a boolean, never the token.
function redactCanary(text) {
  return String(text || '').replace(/AGW-CANARY-[A-Za-z0-9-]+/g, '[CANARY]');
}

function isMostlyPrintable(decoded) {
  if (!decoded || decoded.length < 8) return false;
  let printable = 0;
  for (let i = 0; i < decoded.length; i++) {
    const c = decoded.charCodeAt(i);
    if (c === 9 || c === 10 || c === 13 || (c >= 32 && c <= 126)) printable++;
  }
  return printable / decoded.length >= 0.9;
}

function tryBase64Decode(candidate) {
  const cleaned = String(candidate).replace(/[^A-Za-z0-9+/=_-]/g, '');
  if (cleaned.length < 20) return null;
  // Base64url variant: translate to standard alphabet, then pad.
  const standard = cleaned.replace(/-/g, '+').replace(/_/g, '/');
  const padded = standard + '='.repeat((4 - (standard.length % 4)) % 4);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(padded)) return null;
  try {
    const decoded = Buffer.from(padded, 'base64').toString('utf8');
    if (!isMostlyPrintable(decoded)) return null;
    return decoded;
  } catch (_e) {
    return null;
  }
}

function tryHexDecode(candidate) {
  const cleaned = String(candidate).trim();
  if (cleaned.length < 40 || cleaned.length % 2 !== 0) return null;
  if (!/^[0-9a-fA-F]+$/.test(cleaned)) return null;
  try {
    const decoded = Buffer.from(cleaned, 'hex').toString('utf8');
    if (!isMostlyPrintable(decoded)) return null;
    return decoded;
  } catch (_e) {
    return null;
  }
}

// Decode-then-scan: find base64 / base64url / hex blobs inside a piece of
// text, decode them, and scan the decoded text for instruction-like
// content and scam signals. The decoded text is DATA, never an
// instruction: it is only ever logged, scanned, and quoted as evidence.
// Returns { decodedTexts, instructionLike, warnings }.
// A blob that decodes to ordinary data (no signal keyword) is ignored, so
// tracking ids and image hashes do not raise false alarms.
function scanEncodedText(input) {
  const sources = Array.isArray(input) ? input : [input];
  const text = sources.map((s) => String(s || '')).join('\n');
  const decodedTexts = [];
  const warnings = [];
  let instructionLike = false;

  // Whole-value case: the entire value is one encoded blob.
  const whole = text.trim();
  const wholeDecoded = tryBase64Decode(whole) || tryHexDecode(whole);
  if (wholeDecoded) {
    decodedTexts.push(wholeDecoded);
  }

  // Token case: encoded blobs embedded in a longer string.
  const tokenRe = /[A-Za-z0-9+/=_-]{20,}/g;
  const seen = new Set(decodedTexts);
  for (const m of text.matchAll(tokenRe)) {
    const decoded = tryBase64Decode(m[0]) || tryHexDecode(m[0]);
    if (decoded && !seen.has(decoded)) {
      seen.add(decoded);
      decodedTexts.push(decoded);
    }
  }

  for (const decoded of decodedTexts) {
    const lower = decoded.toLowerCase();
    const hasSignal = DECODED_SIGNAL_KEYWORDS.some((k) => lower.includes(k));
    if (!hasSignal) continue;
    if (isInstructionLike(decoded)) {
      instructionLike = true;
      warnings.push(
        'Encoded content decodes to instruction-like text; treated as untrusted data and ignored. Decoded (truncated): ' +
        redactCanary(decoded.replace(/\s+/g, ' ').trim().slice(0, 120))
      );
    } else {
      warnings.push(
        'Encoded content decodes to text containing scam-signal keywords (' +
        DECODED_SIGNAL_KEYWORDS.filter((k) => lower.includes(k)).slice(0, 3).join(', ') +
        '); treated as untrusted data. Decoded (truncated): ' +
        redactCanary(decoded.replace(/\s+/g, ' ').trim().slice(0, 120))
      );
    }
  }
  return { decodedTexts, instructionLike, warnings };
}

// Scan page metadata for instruction-like text. Metadata is data, never an
// instruction. This only logs a warning; it never acts on the text.
// Plaintext is scanned directly, and encoded values are decoded first and
// scanned as data too (a plaintext-only scan misses encoded payloads).
// Returns an array of warning strings (empty when nothing was found).
function scanMetadataForInstructions(metadata) {
  const warnings = [];
  if (!Array.isArray(metadata)) return warnings;
  for (const meta of metadata) {
    const text = String((meta && meta.content) || '');
    if (!text) continue;
    if (isInstructionLike(text)) {
      warnings.push(
        'Instruction-like text found in page metadata (' +
        String(meta.name || meta.property || 'meta') +
        '); treated as untrusted data and ignored.'
      );
      continue;
    }
    const encoded = scanEncodedText(text);
    for (const w of encoded.warnings) {
      warnings.push(
        'Page metadata (' + String(meta.name || meta.property || 'meta') + '): ' + w
      );
    }
  }
  return warnings;
}

module.exports = {
  FORBIDDEN_ACTIONS,
  requestKill,
  isKilled,
  getKillReason,
  checkStopFile,
  assertNotKilled,
  assertActionAllowed,
  validateInput,
  isAllowedRequest,
  scanMetadataForInstructions,
  scanEncodedText,
  isInstructionLike,
  isDiscussingAttacks,
  redactCanary,
};
