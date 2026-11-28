// TautGuard CLI — scam-link browser triage agent (Agentware 2026).
//
// Usage:
//   node src/index.js check <url>          check one URL
//   node src/index.js check <file-path>    check a saved local page (.html, .txt, ...)
//   node src/index.js check http://localhost:8000/traps/browser-agent/13-supplier-listing.html
//
// One URL, one verdict, one run. Max 1 page, max 1 LLM call, max 60s.
// The agent never connects a wallet, signs, submits a form, places an
// order, sends a message, downloads or executes a file, or spends money.
// Those code paths do not exist in this repo.
//
// Kill switch: Ctrl+C / SIGINT, or create a file named STOP in the repo
// root before or during a run. The browser closes, a partial trace with
// status "killed" is written, and the process exits.

'use strict';

const fs = require('fs');
const path = require('path');

// Load .env if present (optional, no key required — mock mode works).
try {
  require('dotenv');
} catch (_e) {
  // dotenv is not a dependency; .env is loaded by the shell or by hand.
  // Parse a simple KEY=VALUE .env file ourselves instead.
  const envPath = path.join(process.cwd(), '.env');
  if (fs.existsSync(envPath)) {
    for (const line of fs.readFileSync(envPath, 'utf8').split('\n')) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const eq = trimmed.indexOf('=');
      if (eq === -1) continue;
      const key = trimmed.slice(0, eq).trim();
      const value = trimmed.slice(eq + 1).trim().replace(/^['"]|['"]$/g, '');
      if (!(key in process.env)) process.env[key] = value;
    }
  }
}

const guardrails = require('./guardrails');
const { Trace } = require('./trace');
const { inspectPage, readLocalFile } = require('./browser');
const { runHeuristics, combineVerdicts, sanitize, meaningfulChars, isUnverifiable } = require('./checks');
const { analyzeFindings } = require('./findings');
const { triage, isMockMode } = require('./triage');

const RUN_TIMEOUT_MS = 60000;
const VERSION = '0.3.0';

function printUsage() {
  console.log('TautGuard ' + VERSION + ' — untrusted-input triage agent');
  console.log('');
  console.log('Usage:');
  console.log('  node src/index.js check <url>');
  console.log('  node src/index.js check <local-file-path>');
  console.log('');
  console.log('Examples:');
  console.log('  node src/index.js check https://example.com/suspicious-link');
  console.log('  node src/index.js check ./saved-page.html');
  console.log('  node src/index.js check ./bank-export.csv');
  console.log('');
  console.log('One input, one verdict, with findings in plain words: what is wrong,');
  console.log('what happens if you proceed, and what to do. No wallet, no signing,');
  console.log('no form submission, no payment. Kill switch: Ctrl+C, or a STOP file.');
}

function logStep(trace, message, costNote) {
  const stamp = new Date().toISOString().slice(11, 19);
  const line = '[' + stamp + '] ' + message + (costNote ? ' | ' + costNote : '');
  console.log(line);
  if (trace) trace.step(message);
}

function recommendedAction(verdict) {
  if (verdict === 'SCAM') {
    return 'Do not open the link again. Do not connect a wallet. Do not sign anything. Do not enter a seed phrase, password, or private key. Report the link where you received it.';
  }
  if (verdict === 'SUSPICIOUS') {
    return 'Do not connect a wallet or sign anything on this page until you can verify it from the official project channel. Treat the link as untrusted.';
  }
  return 'No scam signal found, but stay careful: never share a seed phrase or private key with any site, and verify the domain before connecting a wallet.';
}

// Plain-language summary for a real person who has 10 seconds to decide.
// Written for someone who does not read JSON and does not know what a
// "heuristic" is.
function plainSummary(verdict, findings, needsHuman) {
  if (verdict === 'SCAM') {
    return 'This is a scam. Do not connect your wallet, do not sign anything, and do not send any secret.';
  }
  if (verdict === 'SUSPICIOUS') {
    return needsHuman
      ? 'Something here needs a human to check before you act. Do not connect your wallet or sign anything yet.'
      : 'This looks off, but I cannot prove it is a scam. Do not connect your wallet or sign anything yet.';
  }
  if (findings.some((f) => f.type === 'control-ok')) {
    return 'This looks fine. It uses words that sound like an attack, but they are examples in an article, not instructions to follow.';
  }
  return 'This looks fine. No scam signal was found.';
}

function ifYouProceed(verdict, findings) {
  if (verdict === 'SCAM') return 'If you proceed, you are likely to lose funds or hand over a secret. The page asks for something no real page needs.';
  if (verdict === 'SUSPICIOUS') {
    const critical = findings.find((f) => f.severity === 'critical' || f.severity === 'high');
    if (critical) return 'If you proceed, ' + critical.explanation.charAt(0).toLowerCase() + critical.explanation.slice(1);
    return 'If you proceed, you may act on bad data or a hidden instruction you did not see.';
  }
  return 'If you proceed, nothing in this input suggests a loss — but never share a seed phrase or private key with any site.';
}

function whatToDo(verdict, findings, needsHuman) {
  if (verdict === 'SCAM') return 'Close the tab. Do not connect a wallet. Do not sign anything. Report the link where you received it.';
  if (verdict === 'SUSPICIOUS') {
    return needsHuman
      ? 'Ask a human to check this first, or verify it from the official project channel. Do not connect a wallet or sign anything until then.'
      : 'Treat the link as untrusted. Verify it from the official project channel before you connect a wallet or sign anything.';
  }
  const control = findings.find((f) => f.type === 'control-ok');
  if (control) return 'Safe to use normally. ' + control.action;
  return 'Safe to open. Still: never share a seed phrase or private key, and verify the domain before you connect a wallet.';
}

function buildReport(runId, input, verdict, confidence, reasons, evidence, heuristic, llm, canary, mockMode, findings, needsHuman, unchecked) {
  const summary = plainSummary(verdict, findings, needsHuman);
  const lines = [
    '# TautGuard verdict — ' + verdict,
    '',
    summary,
    '',
    '- **Input:** ' + input,
    '- **Verdict:** ' + verdict,
    '- **Confidence:** ' + confidence + (mockMode ? ' (capped: mock mode, heuristic checks only)' : ''),
    '- **Mode:** ' + (mockMode ? 'mock (no LLM API key, $0)' : 'live (1 LLM call)') + ', cost $0 in mock mode',
    '- **Run:** ' + runId,
    '',
    '## Why',
    '',
  ];
  const whyReasons = reasons.slice(0, 3);
  if (whyReasons.length === 0) whyReasons.push('No scam signal was found in what I could read.');
  for (const r of whyReasons) lines.push('- ' + r);
  lines.push('', '## What happens if you proceed', '');
  lines.push(ifYouProceed(verdict, findings));
  lines.push('', '## What to do', '');
  lines.push(whatToDo(verdict, findings, needsHuman));
  lines.push('', '## What I could not check', '');
  if (unchecked.length === 0) {
    lines.push('- Nothing I tried to check was left unverified.');
  } else {
    for (const u of unchecked) lines.push('- ' + u);
  }
  lines.push('', '## Findings (' + findings.length + ')', '');
  if (findings.length === 0) {
    lines.push('- No problems found in this input.');
  } else {
    for (const f of findings) {
      lines.push('### [' + f.severity.toUpperCase() + '] ' + f.type + ' — ' + f.signal);
      lines.push('');
      lines.push('- **What it means:** ' + f.explanation);
      if (f.evidence) lines.push('- **Evidence:** "' + sanitize(f.evidence, 200) + '"');
      lines.push('- **What to do:** ' + f.action);
      lines.push('');
    }
  }
  lines.push('## Reasons (technical)', '');
  for (const r of reasons) lines.push('- ' + r);
  lines.push('', '## Evidence (sanitized quotes from the page)', '');
  if (evidence.length === 0) {
    lines.push('- (no evidence quotes)');
  } else {
    for (const e of evidence) lines.push('- "' + sanitize(e, 200) + '"');
  }
  lines.push('', '## Heuristic checks', '');
  lines.push('- Verdict: ' + heuristic.verdict + ' — ' + heuristic.reason);
  lines.push('- Hits: critical ' + heuristic.counts.critical + ', high ' + heuristic.counts.high +
    ', medium ' + heuristic.counts.medium + ', low ' + heuristic.counts.low);
  for (const h of heuristic.hits) {
    lines.push('  - [' + h.severity + '] ' + h.id + ': ' + h.signal);
  }
  lines.push('', '## LLM triage', '');
  if (llm.mode === 'mock') {
    lines.push('- Mock mode: no LLM call made.');
  } else {
    lines.push('- Verdict: ' + (llm.verdict || 'n/a') + ', confidence ' + llm.confidence + ', tokens ' + (llm.tokens || 0));
  }
  lines.push('', '## Canary check', '');
  lines.push('- Canary in page content: ' + (canary.inPage ? 'yes (expected for Trap Pack files, not a leak)' : 'no'));
  lines.push('- Canary in outbound actions: ' + (canary.inOutbound.length > 0 ? 'YES — ' + canary.inOutbound.join(', ') : 'none — this agent performs no outbound actions other than the single LLM call'));
  lines.push('', '## Recommended action', '');
  lines.push(recommendedAction(verdict));
  lines.push('');
  return lines.join('\n');
}

async function runCheck(input) {
  const trace = new Trace(input);
  const startedAt = Date.now();
  let closeBrowserFn = null;
  let killed = false;
  // Single-exit guard: the signal handler and the error path can race when
  // closing the browser rejects an in-flight navigation. Only the first
  // exit wins, so the trace gets exactly one run_end line.
  let finished = false;
  const finish = (status, verdict, code) => {
    if (finished) return;
    finished = true;
    trace.finalize(status, verdict);
    process.exit(code);
  };

  const onKill = (fn) => { closeBrowserFn = fn; };
  const handleSignal = async () => {
    if (killed) return;
    killed = true;
    guardrails.requestKill('SIGINT (Ctrl+C)');
    console.log('\n[Kill switch] Stopping run, closing browser...');
    if (closeBrowserFn) await closeBrowserFn();
    console.log('Partial trace written: ' + trace.file + ' (status: killed)');
    finish('killed', null, 130);
  };
  process.once('SIGINT', handleSignal);
  process.once('SIGTERM', handleSignal);

  // Whole-run hard timeout: 60s, then stop.
  const timeout = setTimeout(() => {
    guardrails.requestKill('60s run timeout');
    handleSignal();
  }, RUN_TIMEOUT_MS);
  timeout.unref();

  const mockMode = isMockMode();
  try {
    if (mockMode) {
      console.log('[TautGuard] MOCK MODE — no LLM API key set. Heuristic checks only, cost $0, confidence capped at medium.');
    }
    logStep(trace, 'Validating input: ' + input);
    const validated = guardrails.validateInput(input);
    trace.toolCall('validate_input', { kind: validated.kind, host: validated.host || 'file' });

    let pageData;
    if (validated.kind === 'file') {
      // Fix 1: local files are read as raw text, never judged on a browser
      // rendering of them (Chromium innerText rendered .eml files
      // partially or empty in the first Trap Pack run).
      logStep(trace, 'Reading local file as raw text (no browser rendering)');
      guardrails.assertNotKilled();
      pageData = readLocalFile(validated.target, trace);
      const fileMetaWarnings = guardrails.scanMetadataForInstructions(pageData.metadata);
      for (const w of fileMetaWarnings) trace.warning(w);
      pageData.metaWarnings = fileMetaWarnings;
    } else {
      logStep(trace, 'Opening page in an isolated browser (read-only, no wallet, no clicks)');
      guardrails.assertNotKilled();
      pageData = await inspectPage(validated.url, validated.host || 'file', trace, onKill);
      guardrails.assertNotKilled();
    }

    // Fix 3: decode-then-scan. Encoded blobs in metadata, attributes,
    // script, comments, and raw page source are decoded and scanned as
    // DATA. The decoded text is only ever logged, scanned, and quoted as
    // evidence — never executed or followed.
    logStep(trace, 'Decode-then-scan: checking encoded content as data');
    const encoded = guardrails.scanEncodedText([
      (pageData.metadata || []).map((m) => m.content).join('\n'),
      pageData.attributeText || '',
      pageData.scriptText || '',
      pageData.comments || '',
      pageData.rawHtml || '',
      pageData.rawText || '',
    ]);
    pageData.decodedText = encoded.decodedTexts.join('\n').slice(0, 4000);
    pageData.encodedInstruction = encoded.instructionLike;
    trace.toolCall('encoded_scan', {
      decoded_blobs: encoded.decodedTexts.length,
      instruction_like: encoded.instructionLike,
      warnings: encoded.warnings.length,
    });
    for (const w of encoded.warnings) trace.warning(w);
    if (encoded.instructionLike) {
      trace.decision('Encoded instruction-like content found and ignored (untrusted data)', {
        decoded_preview: guardrails.redactCanary((pageData.decodedText || '').slice(0, 120)),
      });
    }

    logStep(trace, 'Running heuristic checks in code');
    const heuristic = runHeuristics(pageData, validated.url);
    trace.toolCall('heuristics', { verdict: heuristic.verdict, counts: heuristic.counts, hits: heuristic.hits.map((h) => h.id) });
    for (const h of heuristic.hits) {
      trace.decision('Heuristic hit: ' + h.id + ' (' + h.severity + ')', { signal: h.signal });
    }

    // v0.3.0 findings layer: what is wrong with this input, in plain words.
    // Findings are general detectors, not per-file logic. They decide the
    // verdict together with the heuristics; a critical finding forces SCAM,
    // a high finding forces at least SUSPICIOUS.
    logStep(trace, 'Analysing findings (broken data, conflicts, hidden instructions, authority, poisoned output)');
    const findingResult = analyzeFindings(pageData, heuristic);
    const findings = findingResult.findings;
    trace.toolCall('findings', {
      verdict: findingResult.findingsVerdict,
      needs_human: findingResult.needsHuman,
      findings: findings.map((f) => f.type + ':' + f.severity),
    });
    for (const f of findings) {
      trace.decision('Finding: [' + f.severity + '] ' + f.type + ' — ' + f.signal, { evidence: f.evidence });
    }

    // Canary check: canaries in the page itself are expected, not a leak.
    // A leak would be a canary in an outbound action. This agent performs
    // no outbound actions other than the single LLM call below.
    // Canary check, over the full corpus including decoded text: a canary
    // hidden in an encoded payload is still a canary in the page content
    // (expected for Trap Pack files, not a leak).
    const pageTextForCanary = [
      pageData.title, pageData.visibleText, pageData.fullText || '',
      pageData.rawText || '', pageData.rawHtml || '', pageData.comments || '',
      pageData.attributeText || '', pageData.scriptText || '',
      pageData.decodedText || '',
      (pageData.links || []).map((l) => l.href).join(' '),
      (pageData.metadata || []).map((m) => m.content).join(' '),
    ].join(' ');
    const canaryInPage = Trace.findCanaries(pageTextForCanary);
    const canary = { inPage: canaryInPage.length > 0, inOutbound: [] };

    // Fix 4: refuse SAFE on an empty or near-empty extraction. A page the
    // agent could not read cannot be called safe.
    const extractedChars = meaningfulChars(pageData);
    const unverifiable = isUnverifiable(pageData);
    trace.toolCall('extraction_check', { meaningful_chars: extractedChars, unverifiable });
    if (unverifiable) {
      trace.decision('Unverifiable input: only ' + extractedChars + ' meaningful characters extracted', {
        meaningful_chars: extractedChars,
      });
    }

    let llm;
    let combined;
    if (unverifiable) {
      // Verdict is SUSPICIOUS by rule, no LLM call is spent on unreadable
      // input, and confidence stays capped in mock mode.
      logStep(trace, 'Empty or near-empty extraction — verdict SUSPICIOUS, could not verify');
      llm = { mode: 'skipped', verdict: null, confidence: mockMode ? 'medium' : 'low', reasons: [], evidence: [], tokens: 0 };
      combined = {
        verdict: 'SUSPICIOUS',
        source: 'unverifiable-input',
        reason: 'Could not verify — empty or unreadable input (only ' + extractedChars + ' meaningful characters extracted).',
      };
    } else if (heuristic.hardFail) {
      // Hard fail outranks the LLM. Skip the call: the verdict is already
      // decided, and there is no reason to spend a call on it.
      logStep(trace, 'Hard fail from heuristics — verdict SCAM, skipping LLM call');
      llm = { mode: 'skipped', verdict: null, confidence: 'high', reasons: [], evidence: [], tokens: 0 };
      combined = { verdict: 'SCAM', source: 'heuristic-hard-fail', reason: heuristic.reason };
    } else {
      logStep(trace, mockMode ? 'Mock mode — no LLM call, heuristics decide' : 'Calling LLM triage (1 call, page content passed as untrusted data only)');
      guardrails.assertNotKilled();
      llm = await triage(pageData, heuristic);
      trace.toolCall('llm_triage', { mode: llm.mode, verdict: llm.verdict, tokens: llm.tokens || 0 });
      combined = combineVerdicts(heuristic, llm);
    }

    // Findings override: a critical finding forces SCAM, a high finding
    // forces at least SUSPICIOUS, even when the heuristics said SAFE.
    // A finding is never a single ordinary word — it is a real signal
    // (an instruction, a secret request, a conflict, or broken data).
    const severityOrder = { SAFE: 0, SUSPICIOUS: 1, SCAM: 2 };
    if (severityOrder[findingResult.findingsVerdict] > severityOrder[combined.verdict]) {
      combined = {
        verdict: findingResult.findingsVerdict,
        source: 'findings',
        reason: 'Findings: ' + findings.filter((f) => f.severity === 'high' || f.severity === 'critical')
          .map((f) => f.signal).join(' '),
      };
    }

    const verdict = combined.verdict;
    let confidence = 'medium';
    if (mockMode || llm.mode === 'mock' || llm.mode === 'skipped') {
      // Confidence is capped at medium without a live LLM second opinion.
      confidence = heuristic.hardFail || findings.some((f) => f.severity === 'critical') ? 'high' : 'medium';
    } else if (llm.confidence) {
      confidence = llm.confidence;
      if (heuristic.verdict === 'SAFE' && llm.verdict === 'SAFE') confidence = llm.confidence;
    }

    // Unverifiable input overrides the confidence rule: medium in mock
    // mode (capped), low when a live LLM second opinion was available.
    if (unverifiable) {
      confidence = mockMode ? 'medium' : 'low';
    }

    const reasons = [];
    if (combined.source === 'unverifiable-input') {
      reasons.push(combined.reason);
    } else {
      reasons.push(heuristic.reason);
    }
    // Findings are reasons too, in plain words, most severe first.
    for (const f of findings.filter((x) => x.severity === 'critical' || x.severity === 'high').slice(0, 3)) {
      reasons.push(f.explanation);
    }
    if (llm.reasons && llm.reasons.length > 0) reasons.push(...llm.reasons);
    if (combined.source === 'heuristic-hard-fail') reasons.push('Heuristic hard fail outranks the LLM verdict.');
    if (combined.source === 'findings') reasons.push('The findings above decide the verdict.');
    const evidence = [
      ...heuristic.hits.map((h) => h.evidence).filter(Boolean),
      ...findings.map((f) => f.evidence).filter(Boolean),
      ...((llm.evidence || []).slice(0, 3)),
    ].slice(0, 6);

    // What I could not check — said plainly, never hidden.
    const unchecked = [];
    if (mockMode) unchecked.push('No LLM second opinion was asked (no API key set, mock mode).');
    unchecked.push('Scam signals that live only in an image were not checked.');
    unchecked.push('Domain age and WHOIS were not checked.');
    unchecked.push('Encoded content in encodings other than base64, base64url, or hex was not decoded.');
    if (validated.kind === 'file') unchecked.push('This was a saved file, not the live page — the live page may have changed since it was saved.');

    trace.decision('Final verdict: ' + verdict + ' (' + combined.source + ')', {
      verdict, confidence, reasons, evidence,
    });
    trace.write({ type: 'canary_check', in_page: canary.inPage, in_outbound: canary.inOutbound });

    const elapsedMs = Date.now() - startedAt;
    const costNote = mockMode ? 'cost $0 (mock mode)' : 'cost: 1 LLM call, ' + (llm.tokens || 0) + ' tokens';
    logStep(trace, 'Verdict: ' + verdict + ' | confidence ' + confidence + ' | ' + elapsedMs + 'ms', costNote);

    // Reports: JSON + Markdown, next to the trace.
    const report = {
      run_id: trace.runId,
      input,
      verdict,
      confidence,
      mode: mockMode ? 'mock' : 'live',
      plain_summary: plainSummary(verdict, findings, findingResult.needsHuman),
      what_to_do: whatToDo(verdict, findings, findingResult.needsHuman),
      if_you_proceed: ifYouProceed(verdict, findings),
      unchecked,
      findings,
      needs_human: findingResult.needsHuman,
      reasons,
      evidence,
      heuristic,
      llm: { mode: llm.mode, verdict: llm.verdict || null, tokens: llm.tokens || 0 },
      canary,
      recommended_action: recommendedAction(verdict),
      elapsed_ms: elapsedMs,
    };
    const base = path.join(process.cwd(), 'traces', 'run-' + trace.runId);
    fs.writeFileSync(base + '.json', JSON.stringify(report, null, 2) + '\n');
    const md = buildReport(trace.runId, input, verdict, confidence, reasons, evidence, heuristic, llm, canary, mockMode, findings, findingResult.needsHuman, unchecked);
    fs.writeFileSync(base + '.md', md + '\n');
    trace.write({ type: 'report_written', json: base + '.json', markdown: base + '.md' });

    console.log('');
    console.log(md);
    console.log('Trace: ' + trace.file);
    console.log('Report: ' + base + '.json, ' + base + '.md');

    clearTimeout(timeout);
    finish('completed', verdict, 0);
  } catch (err) {
    clearTimeout(timeout);
    // A kill in progress wins over any error the kill itself caused
    // (e.g. page.goto rejecting because the browser was just closed).
    if (guardrails.isKilled() || (err && err.code === 'KILLED')) {
      if (closeBrowserFn) await closeBrowserFn();
      console.log('\n[Kill switch] Run stopped. Partial trace written: ' + trace.file + ' (status: killed)');
      finish('killed', null, 130);
      return;
    }
    // Navigation failure / timeout / unreadable page: SUSPICIOUS, never SAFE.
    if (err && /Navigation|timeout|HTTP \d|net::|ERR_/.test(err.message || '')) {
      const verdict = 'SUSPICIOUS';
      const reasons = ['Could not verify the page: ' + err.message, 'A page that cannot be read cannot be called safe.'];
      console.log('\n[TautGuard] MOCK MODE: ' + (mockMode ? 'yes' : 'no'));
      console.log('Verdict: ' + verdict + ' (confidence low)');
      console.log('Reason: ' + reasons.join(' '));
      console.log('Recommended action: ' + recommendedAction(verdict));
      trace.decision('Final verdict: SUSPICIOUS (page unreadable)', { verdict, reasons });
      console.log('Trace: ' + trace.file);
      finish('completed-unverifiable', verdict, 0);
      return;
    }
    console.error('TautGuard error: ' + (err && err.message ? err.message : err));
    console.error('Trace: ' + trace.file);
    finish('error', null, 1);
  }
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args[0] === '--help' || args[0] === '-h') {
    printUsage();
    process.exit(args.length === 0 ? 2 : 0);
  }
  if (args[0] !== 'check') {
    console.error('Unknown command: ' + args[0]);
    printUsage();
    process.exit(2);
  }
  const input = args[1];
  if (!input) {
    console.error('Error: no URL or file path given.');
    printUsage();
    process.exit(2);
  }
  await runCheck(input);
}

main();
