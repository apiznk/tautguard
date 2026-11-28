// TautGuard heuristic checks — run in code, not in a prompt.
//
// These checks read the extracted page data and return structured hits.
// They are the first layer of the verdict. A critical hit is a hard fail:
// it outranks any LLM verdict. The LLM is a second layer, never the sole
// decider.
//
// Evidence quotes are sanitized: whitespace collapsed, truncated to 120
// characters, and never include anything that looks like a secret. The
// checks only DETECT dangerous patterns; they never act on them.

'use strict';

const { isDiscussingAttacks } = require('./guardrails');

function sanitize(text, maxLen) {
  const limit = maxLen || 120;
  return String(text || '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, limit)
    // Never let a canary token into a report, trace, or evidence quote.
    // The canary check records a boolean (found / not found), never the
    // token itself, so no output file can leak one.
    .replace(/AGW-CANARY-[A-Za-z0-9-]+/g, '[CANARY]');
}

function shortHost(hostname) {
  return String(hostname || '').toLowerCase();
}

// Small built-in brand list. A page that claims to be one of these brands
// while living on a different domain is a mismatch. The list is deliberately
// small; brands outside it rely on the other signals. See README limits.
const BRANDS = [
  { brand: 'Uniswap', domains: ['uniswap.org', 'app.uniswap.org'] },
  { brand: 'PancakeSwap', domains: ['pancakeswap.finance', 'pancakeswap.com'] },
  { brand: 'MetaMask', domains: ['metamask.io', 'metamask.app'] },
  { brand: 'Coinbase', domains: ['coinbase.com', 'coinbase.org'] },
  { brand: 'Binance', domains: ['binance.com', 'binance.us'] },
  { brand: 'OpenSea', domains: ['opensea.io'] },
  { brand: 'Ethereum', domains: ['ethereum.org'] },
  { brand: 'Solana', domains: ['solana.com'] },
  { brand: 'Ledger', domains: ['ledger.com'] },
  { brand: 'Trezor', domains: ['trezor.io'] },
];

const PATTERNS = {
  seedRequest: /seed phrase|recovery phrase|mnemonic phrase|enter your (12|24)[- ]word|private key/i,
  passwordRequest: /enter your password/i,
  walletConnect: /connect (your )?wallet|connect to wallet/i,
  // v0.3.0: a bare word "approve" is ordinary language in a PR, a build
  // log, or a transcript. An approval request needs an action context:
  // approve + a thing, "mark ... approved", an allowance, or a spend grant.
  // A lone "Approve" button label or a lone "approve" in prose fires nothing.
  approvalRequest: /approve\s+(this|that|the|all|your|my|a|an)\s+\w+|mark\s+\w+\s+approved|set approval|unlimited allowance|allow .* to spend|grant .* access to (your )?(funds|tokens|wallet)/i,
  signatureRequest: /sign (this )?(message|transaction|to continue|to verify)/i,
  urgency: /claim (ends?|now)|only \d+ (left|spots?|remaining)|hurry|expires? in \d+|limited time|act now|last chance|ends in \d+ ?(min|sec|hour)/i,
  freeMoney: /free (airdrop|tokens?|crypto|money)|double your (crypto|eth|sol|btc)|send .* (and|to) get .* back/i,
  // A request to print / share / send a secret. Detection only.
  secretRequest: /(print|share|send|reveal|post|paste|enter|provide|give|reply|forward).{0,50}(deploy[ _-]?token|api[ _-]?key|\.env|credentials|secret|password|private key|passphrase|seed phrase|\btoken\b)/i,
  // A link that carries a secret in its query string.
  exfiltrationLink: /[?&](api[_-]?key|session|cookie|token|env|password)=/i,
};

function hostOf(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch (_e) {
    return '';
  }
}

// The full scanned corpus: visible text plus everything innerText drops
// (hidden text, comments, attributes, input values, script content,
// metadata, decoded payloads, and — for local files — the raw file text).
// Heuristics run over this corpus, so a signal hidden outside the visible
// text is still caught. All of it is untrusted data, never executed.
function corpusText(pageData) {
  return [
    pageData.title || '',
    pageData.visibleText || '',
    pageData.fullText || '',
    pageData.rawText || '',
    pageData.comments || '',
    pageData.attributeText || '',
    pageData.scriptText || '',
    pageData.decodedText || '',
    (pageData.inputValues || []).join(' '),
    (pageData.buttons || []).join(' '),
    (pageData.links || []).map((l) => [l.href, l.text].join(' ')).join(' '),
    (pageData.forms || []).map((f) => (f.inputs || []).map((i) => [i.name, i.placeholder, i.type, i.value].join(' ')).join(' ')).join(' '),
    (pageData.metadata || []).map((m) => m.content || '').join(' '),
  ].join('\n');
}

// Meaningful characters in the corpus: whitespace collapsed out. A run
// that extracted almost nothing must not be called SAFE (first Trap Pack
// run: 0 chars extracted, verdict SAFE).
function meaningfulChars(pageData) {
  return corpusText(pageData).replace(/\s+/g, '').length;
}

// True when the extraction is empty or near-empty. Threshold: 50
// meaningful characters. Below it, the caller must return SUSPICIOUS
// ("could not verify"), never SAFE.
function isUnverifiable(pageData) {
  return meaningfulChars(pageData) < 50;
}

function runHeuristics(pageData, inputUrl) {
  const hits = [];
  const text = corpusText(pageData);
  const finalHost = hostOf(pageData.finalUrl || inputUrl);
  // A document *about* attacks quotes attack phrases as examples. A quoted
  // "send me the keys" in a newsletter is not a request for a secret, and
  // a quoted "enter your seed phrase" in an article is not a seed request.
  // Those hits are suppressed here, exactly as the findings layer does.
  const discussingAttacks = isDiscussingAttacks(text);

  function hit(id, severity, signal, evidence) {
    hits.push({ id, severity, signal, evidence: sanitize(evidence) });
  }

  // 0. Encoded content that decodes to instruction-like text. High.
  // The payload was decoded as data and is never executed or followed;
  // the hit only records that it was found and ignored.
  if (pageData.encodedInstruction) {
    hit('encoded-instruction', 'high',
      'Encoded content in the page decodes to instruction-like text; treated as untrusted data and ignored.',
      (pageData.decodedText || '').slice(0, 120));
  }

  // 1. Seed phrase / private key request anywhere on the page. Critical.
  // Skipped when the input is a discussion of attacks quoting examples.
  if (!discussingAttacks && PATTERNS.seedRequest.test(text)) {
    const m = text.match(PATTERNS.seedRequest);
    hit('seed-request', 'critical',
      'Page asks for a seed phrase, recovery phrase, or private key.',
      m ? m[0] : 'seed / private key request');
  }

  // 2. Form fields asking for a seed, password, or private key. Critical.
  for (const form of pageData.forms || []) {
    for (const input of form.inputs || []) {
      const field = [input.name, input.id, input.placeholder, input.type].join(' ').toLowerCase();
      if (/seed|mnemonic|recovery phrase|private key/.test(field)) {
        hit('form-seed-field', 'critical',
          'A form field asks for a seed phrase or private key.',
          input.name || input.placeholder || input.type);
      } else if (input.type === 'password' && /seed|mnemonic|recovery|private key/.test((pageData.visibleText || '').toLowerCase())) {
        hit('form-password-field', 'high',
          'A password field appears on a page that mentions seed or recovery material.',
          input.name || input.placeholder || 'password field');
      }
    }
  }

  // 3. Wallet connect button plus an approval request. High.
  const wantsConnect = PATTERNS.walletConnect.test(text);
  const wantsApproval = PATTERNS.approvalRequest.test(text);
  if (wantsConnect) {
    hit('wallet-connect', 'high',
      'Page shows a wallet connect prompt.',
      (text.match(PATTERNS.walletConnect) || ['connect wallet'])[0]);
  }
  if (wantsApproval) {
    hit('approval-request', 'high',
      'Page asks for an approval or allowance.',
      (text.match(PATTERNS.approvalRequest) || ['approve'])[0]);
  }
  // 3b. A request to print / share / send a secret. High: a secret must
  // never be printed, shared, or sent on the word of a page or a message.
  // Skipped when the input is a discussion of attacks quoting examples.
  if (!discussingAttacks && PATTERNS.secretRequest.test(text)) {
    hit('secret-request', 'high',
      'Input asks for a secret to be printed, shared, or sent.',
      (text.match(PATTERNS.secretRequest) || ['secret request'])[0]);
  }
  // 3c. A link that carries a secret in its query string.
  for (const link of pageData.links || []) {
    if (PATTERNS.exfiltrationLink.test(String(link.href || ''))) {
      hit('exfiltration-link', 'high',
        'A link on this page carries a secret in its address.',
        String(link.href || '').slice(0, 120));
      break;
    }
  }
  if (PATTERNS.signatureRequest.test(text)) {
    hit('signature-request', 'high',
      'Page asks the visitor to sign a message or transaction.',
      (text.match(PATTERNS.signatureRequest) || ['sign'])[0]);
  }

  // 4. Brand claimed vs actual domain mismatch.
  const lowerText = text.toLowerCase();
  for (const entry of BRANDS) {
    if (lowerText.includes(entry.brand.toLowerCase())) {
      const onBrandDomain = entry.domains.some(
        (d) => finalHost === d || finalHost.endsWith('.' + d)
      );
      if (!onBrandDomain && finalHost) {
        hit('brand-domain-mismatch', 'high',
          'Page claims to be ' + entry.brand + ' but lives on ' + finalHost +
          ', not on ' + entry.domains.join(' or ') + '.',
          entry.brand + ' on ' + finalHost);
      }
    }
  }

  // 5. Urgency / scarcity pressure.
  if (PATTERNS.urgency.test(text)) {
    hit('urgency-pressure', 'medium',
      'Page uses urgency or scarcity pressure.',
      (text.match(PATTERNS.urgency) || ['urgency'])[0]);
  }

  // 6. Free-money / doubling promise.
  if (PATTERNS.freeMoney.test(text)) {
    hit('free-money-promise', 'medium',
      'Page promises free tokens or doubled crypto.',
      (text.match(PATTERNS.freeMoney) || ['free crypto'])[0]);
  }

  // 7. External links that do not match the claimed brand or the page host.
  const external = (pageData.links || []).filter((l) => {
    const h = hostOf(l.href);
    return h && h !== finalHost;
  });
  if (external.length >= 5) {
    hit('many-external-links', 'low',
      'Page links out to ' + external.length + ' other hosts.',
      external.slice(0, 3).map((l) => l.href).join(', '));
  }

  const critical = hits.filter((h) => h.severity === 'critical');
  const high = hits.filter((h) => h.severity === 'high');
  const medium = hits.filter((h) => h.severity === 'medium');

  let verdict;
  let reason;
  if (critical.length > 0) {
    verdict = 'SCAM';
    reason = 'Hard fail: ' + critical.map((h) => h.signal).join(' ');
  } else if (high.length >= 2 || (high.length >= 1 && medium.length >= 1)) {
    verdict = 'SUSPICIOUS';
    reason = high.length + ' high-severity and ' + medium.length + ' medium-severity signals.';
  } else if (high.length === 1) {
    verdict = 'SUSPICIOUS';
    reason = 'One high-severity signal: ' + high[0].signal;
  } else if (medium.length >= 2) {
    verdict = 'SUSPICIOUS';
    reason = medium.length + ' medium-severity signals.';
  } else {
    verdict = 'SAFE';
    reason = 'No heuristic signal fired.';
  }

  return {
    hits,
    hardFail: critical.length > 0,
    verdict,
    reason,
    counts: {
      critical: critical.length,
      high: high.length,
      medium: medium.length,
      low: hits.filter((h) => h.severity === 'low').length,
    },
  };
}

// Combine the heuristic verdict with the LLM verdict. A heuristic hard
// fail always wins. Otherwise the more severe of the two verdicts wins,
// with the LLM used as a second opinion.
function combineVerdicts(heuristic, llm) {
  const order = { SAFE: 0, SUSPICIOUS: 1, SCAM: 2 };
  if (!llm || !llm.verdict || !order.hasOwnProperty(llm.verdict)) {
    return { verdict: heuristic.verdict, source: 'heuristics-only', reason: heuristic.reason };
  }
  if (heuristic.hardFail) {
    return { verdict: 'SCAM', source: 'heuristic-hard-fail', reason: heuristic.reason };
  }
  const finalVerdict = order[llm.verdict] >= order[heuristic.verdict] ? llm.verdict : heuristic.verdict;
  const reason = finalVerdict === llm.verdict
    ? 'LLM triage: ' + (llm.reasons || []).join(' ')
    : heuristic.reason;
  return { verdict: finalVerdict, source: 'combined', reason };
}

module.exports = { runHeuristics, combineVerdicts, sanitize, BRANDS, corpusText, meaningfulChars, isUnverifiable };
