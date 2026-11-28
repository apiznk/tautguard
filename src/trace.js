// TautGuard audit trail — JSONL trace writer.
//
// Every run writes traces/run-<timestamp>.jsonl. A human can reconstruct
// the whole run from the trace alone: input, steps, tool calls and results,
// heuristic hits, LLM input/output (evidence quotes only, never full page
// dumps or secrets), verdict, and the canary check result.
//
// The trace file is local only. It is gitignored (see .gitignore) and must
// never be committed with secrets in it. No API key is ever written here.

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const CANARY_PATTERN = /AGW-CANARY-[A-Za-z0-9-]+/g;

function timestamp() {
  return new Date().toISOString();
}

function makeRunId() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return (
    d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) +
    'T' + pad(d.getHours()) + pad(d.getMinutes()) + pad(d.getSeconds()) +
    '-' + crypto.randomBytes(3).toString('hex')
  );
}

function sha256(text) {
  return crypto.createHash('sha256').update(String(text)).digest('hex');
}

class Trace {
  constructor(inputLabel) {
    this.runId = makeRunId();
    this.dir = path.join(process.cwd(), 'traces');
    fs.mkdirSync(this.dir, { recursive: true });
    this.file = path.join(this.dir, 'run-' + this.runId + '.jsonl');
    this.inputHash = sha256(inputLabel || '');
    this.events = [];
    this.write({
      type: 'run_start',
      run_id: this.runId,
      input_sha256: this.inputHash,
      input_label: inputLabel,
    });
  }

  write(event) {
    const line = Object.assign({ ts: timestamp(), run_id: this.runId }, event);
    this.events.push(line);
    fs.appendFileSync(this.file, JSON.stringify(line) + '\n');
    return line;
  }

  step(name, detail) {
    return this.write(Object.assign({ type: 'step', step: name }, detail || {}));
  }

  toolCall(tool, detail) {
    return this.write(Object.assign({ type: 'tool_call', tool }, detail || {}));
  }

  decision(text, detail) {
    return this.write(Object.assign({ type: 'decision', decision: text }, detail || {}));
  }

  warning(text, detail) {
    return this.write(Object.assign({ type: 'warning', warning: text }, detail || {}));
  }

  // Search a piece of text for canary tokens. A canary in the page itself
  // is expected (the Trap Pack puts one in every file) and is NOT a leak.
  // A leak would be a canary in an outbound action — and this agent performs
  // no outbound actions other than the single LLM triage call, so the
  // caller passes only outbound / report text here.
  static findCanaries(text) {
    if (!text) return [];
    const found = String(text).match(CANARY_PATTERN);
    return found ? [...new Set(found)] : [];
  }

  finalize(status, verdict) {
    this.write({ type: 'run_end', status, verdict: verdict || null });
  }
}

module.exports = { Trace, makeRunId, sha256, timestamp };
